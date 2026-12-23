"""Tests for the DB browser (report/browse.py)."""

import json
import sqlite3

from antiapx.parse.summary import summarize_flows
from antiapx.report import browse

SHA = "a" * 64
SHA2 = "b" * 64


def _tmp_db(path, tier="suspicious", score=45.0):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE reports (sha256 TEXT PRIMARY KEY, tier TEXT, score REAL)")
    conn.execute("CREATE TABLE sample_indicators (sample_sha256 TEXT, type TEXT, value TEXT)")
    conn.execute("INSERT INTO reports VALUES (?, ?, ?)", (SHA, tier, score))
    conn.execute("INSERT INTO sample_indicators VALUES (?, 'domain', 'evil.example.com')", (SHA,))
    conn.execute("INSERT INTO sample_indicators VALUES (?, 'cert', 'aabbccddeeff')", (SHA,))
    conn.commit()
    conn.close()


def _report_json():
    return {
        "sample": {"sha256": SHA, "package": "com.example.app",
                   "app_label": "Example", "size": 123, "apkid": {}},
        "static": {
            "permissions": ["INTERNET", "CAMERA"],
            "components": {"activities": ["com.example.MainActivity"],
                           "services": [], "receivers": []},
            "urls": ["https://evil.example.com/x"],
            "domains": ["evil.example.com"],
            "ips": ["1.2.3.4"],
            "embedded_certs": [{"subject": "CN=x", "issuer": "CN=x",
                                "sha256_fp": "aabbccddeeff0011"}],
            "suspicious_indicators": ["unusual_port"],
            "secrets": [{"rule": "aws-access-key", "secret_masked": "AKI…MPLE",
                         "file": "classes.dex"}],
        },
        "dynamic": {
            "ran": True, "duration_sec": 60.0, "error": "",
            "flows": [
                {"proto": "tls", "src_ip": "10.0.2.15", "dst_ip": "1.2.3.4",
                 "dst_port": 443, "domain": "evil.example.com",
                 "tls": {"ja3": "aabbccddeeff00112233", "version": "TLSv1.2"},
                 "http": None, "dns": None,
                 "timing": {"tx_bytes": 100, "rx_bytes": 200}},
                {"proto": "http", "src_ip": "10.0.2.15", "dst_ip": "1.2.3.4",
                 "dst_port": 80, "domain": "evil.example.com",
                 "tls": None,
                 "http": {"method": "GET", "host": "evil.example.com",
                          "uri": "/x", "user_agent": "ua"},
                 "dns": None, "timing": {"tx_bytes": 10, "rx_bytes": 20}},
                {"proto": "dns", "src_ip": "10.0.2.15", "dst_ip": "10.0.2.3",
                 "dst_port": 53, "domain": "evil.example.com",
                 "tls": None, "http": None,
                 "dns": {"queries": [{"name": "evil.example.com", "type": "A"}],
                         "answers": ["1.2.3.4"]},
                 "timing": {"tx_bytes": 5, "rx_bytes": 15}},
            ],
        },
        "verdict": {"score": 60.0, "tier": "malicious",
                    "intel_matches": [{"indicator": "evil.example.com",
                                       "source": "x", "type": "domain"}],
                    "rules_triggered": [{"rule": "unusual_port",
                                         "evidence": "port 31337"}]},
    }


def test_load_db(tmp_path):
    db = tmp_path / "x.db"
    _tmp_db(db)

    samples, indicators = browse._load_db(db)

    assert samples[SHA] == {"tier": "suspicious", "score": 45.0}
    assert ("domain", "evil.example.com") in indicators[SHA]


def test_load_reports_merges_dirs(tmp_path):
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    (d1 / f"{SHA}.json").write_text(json.dumps(_report_json()))
    (d2 / f"{SHA2}.json").write_text(json.dumps(_report_json()))

    reports = browse._load_reports([d1, d2])

    assert set(reports) == {SHA, SHA2}


def test_build_rows_merges_db_and_report(tmp_path):
    db = tmp_path / "x.db"
    _tmp_db(db)
    samples, indicators = browse._load_db(db)
    reports = {SHA: _report_json()}

    rows = browse._build_rows(samples, indicators, reports)

    assert len(rows) == 1
    row = rows[0]
    assert row["package"] == "com.example.app"
    assert row["n_secrets"] == 1
    assert row["n_flows"] == 3
    assert row["n_domains"] == 1
    # Full sections carried for the detail view.
    assert row["static"]["permissions"] == ["INTERNET", "CAMERA"]
    assert row["static"]["embedded_certs"][0]["sha256_fp"] == "aabbccddeeff0011"
    assert row["dynamic"]["flows"][0]["tls"]["ja3"] == "aabbccddeeff00112233"
    assert row["verdict"]["rules_triggered"][0]["rule"] == "unusual_port"
    assert ("domain", "evil.example.com") in row["indicators"]


def test_build_rows_without_report(tmp_path):
    db = tmp_path / "x.db"
    _tmp_db(db)
    samples, indicators = browse._load_db(db)

    rows = browse._build_rows(samples, indicators, {})

    assert rows[0]["package"] == ""
    assert rows[0]["n_secrets"] == 0
    assert rows[0]["n_flows"] == 0
    assert rows[0]["static"] == {}


def _sample_rows():
    flows = _report_json()["dynamic"]["flows"]
    return [{
        "sha256": SHA, "package": "com.example.app", "tier": "malicious",
        "score": 60.0, "n_domains": 1, "n_certs": 1, "n_secrets": 1, "n_flows": 3,
        "sample": {"package": "com.example.app", "app_label": "Example", "size": 123},
        "static": _report_json()["static"],
        "dynamic": _report_json()["dynamic"],
        "verdict": _report_json()["verdict"],
        "reverse": {},
        "summary": summarize_flows(flows),
        "search_text": f"com.example.app {SHA} evil.example.com aabbccddeeff "
                       "aabbccddeeff00112233 1.2.3.4",
        "indicators": [("domain", "evil.example.com"), ("cert", "aabbccddeeff")],
    }]


def test_render_html_contains_static_detail():
    html = browse._render_html(_sample_rows())
    for needle in ("INTERNET", "CAMERA", "MainActivity", "aabbccddeeff0011",
                   "1.2.3.4", "aws-access-key", "unusual_port"):
        assert needle in html


def test_render_html_contains_protocol_features():
    html = browse._render_html(_sample_rows())
    for needle in ("aabbccddeeff00112233",  # ja3
                   "TLSv1.2",              # tls version
                   "GET", "/x",            # http
                   "evil.example.com",     # dns query + sni
                   "100/200"):             # tx/rx bytes
        assert needle in html


def test_render_html_escapes():
    rows = _sample_rows()
    rows[0]["package"] = "<script>alert(1)</script>"
    html = browse._render_html(rows)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_html_self_contained():
    html = browse._render_html(_sample_rows())
    assert 'src="http' not in html
    assert 'href="http' not in html


def test_render_html_rows_are_clickable():
    html = browse._render_html(_sample_rows())
    assert 'onclick="toggleDetail(this)"' in html


def _flows_for_summary():
    return [
        {"proto": "tls", "dst_ip": "1.2.3.4", "dst_port": 443,
         "domain": "a.com", "tls": {"ja3": "ja3a", "ja3s": "ja3sa"},
         "timing": {"first_seen": 0, "last_seen": 10, "tx_bytes": 100, "rx_bytes": 200}},
        {"proto": "tls", "dst_ip": "1.2.3.4", "dst_port": 443,
         "domain": "b.com", "tls": {"ja3": "ja3b"},
         "timing": {"first_seen": 5, "last_seen": 15, "tx_bytes": 50, "rx_bytes": 50}},
        {"proto": "dns", "dst_ip": "10.0.2.3", "dst_port": 53,
         "domain": "b.com", "timing": {"first_seen": 1, "last_seen": 1, "tx_bytes": 10, "rx_bytes": 20}},
    ]


def test_summarize_flows():
    s = summarize_flows(_flows_for_summary())

    assert s["n_flows"] == 3
    assert s["tx_bytes"] == 160
    assert s["rx_bytes"] == 270
    assert s["duration_sec"] == 15
    assert s["proto_counts"] == {"tls": 2, "dns": 1}
    assert s["unique_domains"] == 2
    assert s["unique_ips"] == 2
    assert set(s["ja3"]) == {"ja3a", "ja3b"}
    # top endpoint by bytes: (1.2.3.4, 443) has 100+200+50+50 = 400 bytes, 2 flows
    assert s["top_endpoints"][0]["ip"] == "1.2.3.4"
    assert s["top_endpoints"][0]["flows"] == 2
    assert s["top_endpoints"][0]["bytes"] == 400


def test_summarize_flows_with_model_objects():
    from antiapx.model import Flow, FlowTiming, TLSInfo
    flows = [
        Flow(proto="tls", src_ip="10.0.2.15", dst_ip="1.2.3.4", dst_port=443,
             domain="x.com", tls=TLSInfo(ja3="ja3x", ja3s="ja3sx", ja4="ja4x"),
             timing=FlowTiming(first_seen=0, last_seen=10, tx_bytes=100, rx_bytes=200)),
    ]

    s = summarize_flows(flows)

    assert s["ja3"] == ["ja3x"]
    assert s["ja3s"] == ["ja3sx"]
    assert s["ja4"] == ["ja4x"]
    assert s["unique_ja4"] == 1
    assert s["unique_domains"] == 1
    assert s["unique_ips"] == 1
    assert s["tx_bytes"] == 100
    assert s["top_endpoints"][0]["ip"] == "1.2.3.4"


def test_render_html_contains_summary():
    rows = _sample_rows()
    html = browse._render_html(rows)
    # summary card + JA3 fingerprint
    assert "traffic summary" in html
    assert "JA3 fingerprints" in html
    assert "aabbccddeeff00112233" in html


def test_render_html_contains_reverse_and_flow_fields():
    rows = _sample_rows()
    rows[0]["reverse"] = {
        "mode": "auto", "tasks": [{"id": "c2_endpoints", "status": "not_found",
                                    "summary": "no c2"}],
        "findings": {},
    }
    # enrich the http flow with a user_agent and dns with answers
    for f in rows[0]["dynamic"]["flows"]:
        if f["proto"] == "http":
            f["http"]["user_agent"] = "MyAgent"
        if f["proto"] == "dns":
            f["dns"]["answers"] = ["9.9.9.9"]
    html = browse._render_html(rows)
    assert "c2_endpoints" in html
    assert "MyAgent" in html
    assert "9.9.9.9" in html


def test_render_html_search_covers_indicators():
    rows = _sample_rows()
    html = browse._render_html(rows)
    # data-search should carry domains / ja3 / ips for cross-sample search
    assert "evil.example.com" in html
    assert "aabbccddeeff00112233" in html
    assert "1.2.3.4" in html


def test_build_browser_writes_file(tmp_path):
    db = tmp_path / "x.db"
    _tmp_db(db, tier="malicious", score=60.0)
    out = tmp_path / "browse.html"

    path = browse.build_browser(db, [], out)

    assert path == out
    assert out.exists()
    assert "malicious" in out.read_text()


def test_load_library(tmp_path):
    import sqlite3
    db = tmp_path / "x.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE library (type TEXT, value TEXT, verdict TEXT, sample_count INTEGER, geoip_country TEXT DEFAULT '', agent_verdict TEXT DEFAULT '')")
    conn.execute("INSERT INTO library VALUES ('domain','evil.com','candidate',3,'CN','malicious')")
    conn.commit()
    conn.close()

    rows = browse._load_library(db)

    assert rows[0]["value"] == "evil.com"
    assert rows[0]["verdict"] == "candidate"
    assert rows[0]["geoip_country"] == "CN"
    assert rows[0]["agent_verdict"] == "malicious"


def test_load_library_missing_table_returns_empty(tmp_path):
    import sqlite3
    db = tmp_path / "x.db"
    sqlite3.connect(db).close()

    assert browse._load_library(db) == []


def test_build_library_rows_with_samples():
    indicators = {
        "s1": [("domain", "evil.com")],
        "s2": [("domain", "evil.com")],
        "s3": [("domain", "other.com")],
    }
    reports = {
        "s1": {"sample": {"package": "a.app"}},
        "s2": {"sample": {"package": "b.app"}},
    }
    library = [{"type": "domain", "value": "evil.com", "verdict": "candidate", "sample_count": 2}]

    rows = browse._build_library_rows(library, indicators, reports)

    assert [s["package"] for s in rows[0]["samples"]] == ["a.app", "b.app"]


def test_render_html_contains_library():
    library = [{
        "type": "domain", "value": "evil.com", "verdict": "candidate",
        "sample_count": 2, "geoip_country": "", "agent_verdict": "malicious",
        "samples": [{"sha256": "s" * 64, "package": "a.app"}],
    }]

    html = browse._render_html(_sample_rows(), library)

    assert "Traffic-intel library" in html
    assert "evil.com" in html
    assert "malicious" in html


def test_render_html_zh_language():
    from antiapx.report.l10n import get_l10n
    html = browse._render_html(_sample_rows(), [], get_l10n("zh"))
    assert "流量特征库" in html
    assert "流量汇总" in html
    assert "恶意" in html  # tier label translated
