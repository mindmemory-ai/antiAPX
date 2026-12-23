"""Tests for the report writer and SQLite index."""

import json
import sqlite3
from dataclasses import asdict

from antiapx.model import (
    DNSInfo,
    DynamicResult,
    Flow,
    FlowTiming,
    HTTPInfo,
    IntelMatch,
    Report,
    RuleTrigger,
    SampleInfo,
    StaticResult,
    TLSCert,
    TLSInfo,
    Verdict,
)
from antiapx.report.writer import index_report, write_report


def _populated_report() -> Report:
    server_cert = TLSCert(
        subject="CN=example.com",
        issuer="CN=Example CA",
        sha256_fp="aabbccddeeff00112233445566778899",
        not_before="2026-01-01T00:00:00Z",
        not_after="2027-01-01T00:00:00Z",
    )
    flow = Flow(
        proto="tls",
        src_ip="10.0.2.15",
        dst_ip="1.2.3.4",
        dst_port=443,
        domain="example.com",
        tls=TLSInfo(
            server_cert=server_cert,
            ja3="ja3-fingerprint",
            ja3s="ja3s-fingerprint",
            version="TLSv1.3",
        ),
        http=HTTPInfo(
            method="GET",
            host="example.com",
            uri="/index.html",
            user_agent="antiAPX/0.1",
        ),
        dns=DNSInfo(
            queries=[{"name": "example.com", "type": "A"}],
            answers=["1.2.3.4"],
        ),
        timing=FlowTiming(first_seen=0, last_seen=100, tx_bytes=128, rx_bytes=1024),
    )
    return Report(
        sample=SampleInfo(
            sha256="a" * 64,
            sha1="sha1-value",
            md5="md5-value",
            size=123456,
            package="com.example.app",
            app_label="Example App",
            apkid={"packer": "none"},
        ),
        static=StaticResult(
            permissions=["INTERNET"],
            components={"activities": [], "services": [], "receivers": []},
            urls=["https://example.com/index.html"],
            domains=["example.com"],
            ips=["1.2.3.4"],
            embedded_certs=[server_cert],
            suspicious_indicators=["hardcoded_ip"],
        ),
        dynamic=DynamicResult(ran=True, duration_sec=3.5, flows=[flow]),
        verdict=Verdict(
            score=15.0,
            tier="suspicious",
            intel_matches=[IntelMatch(indicator="example.com", source="feed", type="domain")],
            rules_triggered=[RuleTrigger(rule="self_signed_cert", evidence="cert is self-signed")],
        ),
    )


def test_write_report_roundtrip(tmp_path):
    report = _populated_report()

    path = write_report(report, tmp_path)

    assert path == tmp_path / f"{report.sample.sha256}.json"
    assert path.exists()
    assert json.loads(path.read_text()) == asdict(report)


def test_index_report_upsert(tmp_path):
    report = _populated_report()
    db_path = tmp_path / "reports.db"

    index_report(report, db_path)
    index_report(report, db_path)

    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT sha256, tier, score FROM reports").fetchall()
    assert len(rows) == 1
    assert rows[0] == (report.sample.sha256, report.verdict.tier, report.verdict.score)

    cols = {row[1]: row for row in conn.execute("PRAGMA table_info(reports)").fetchall()}
    assert "sha256" in cols and cols["sha256"][5] == 1  # primary key
    assert "tier" in cols
    assert "score" in cols


def test_indicators_indexes_ja3():
    from antiapx.report.writer import _indicators

    report = _populated_report()
    pairs = _indicators(report)

    assert ("ja3", "ja3-fingerprint") in pairs
