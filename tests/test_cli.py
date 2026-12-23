"""Tests for the `antiapx` CLI."""

import json
from pathlib import Path

from antiapx.cli import main

FIXTURE_APK = Path(__file__).parent / "fixtures" / "sample.apk"


def test_cli_scan_help():
    assert main(["--help"]) == 0
    # `scan` requires an <input> positional; missing it is a usage error.
    assert main(["scan"]) != 0


def test_cli_version():
    assert main(["--version"]) == 0


def test_cli_scan_json_output(tmp_path, capsys):
    out = tmp_path / "reports"
    db = tmp_path / "reports.db"

    rc = main([
        "scan", str(FIXTURE_APK),
        "--no-dynamic",
        "--out", str(out),
        "--db", str(db),
        "--json",
    ])

    assert rc == 0
    paths = json.loads(capsys.readouterr().out.strip())
    assert len(paths) == 1
    assert paths[0].endswith(".json")


def test_cli_lookup(tmp_path, capsys):
    from antiapx.intel.repo import ReputationDB

    db = tmp_path / "reports.db"
    repo = ReputationDB(str(db))
    repo.add("domain", "evil.example.com", "test", "malicious")

    rc = main(["lookup", "domain", "evil.example.com", "--db", str(db)])

    assert rc == 0
    output = capsys.readouterr().out
    assert "evil.example.com" in output
    assert "malicious" in output


def test_cli_ingest_rejects_unknown_source():
    # argparse rejects an invalid source choice -> non-zero exit.
    assert main(["ingest", "not-a-source"]) != 0


def test_cli_pcap(tmp_path, capsys):
    db = tmp_path / "reports.db"
    pcap = Path(__file__).parent / "fixtures" / "sample.pcap"

    rc = main(["pcap", str(pcap), "--db", str(db), "--json"])

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert "tier" in out and "score" in out


def test_cli_report(tmp_path, capsys):
    out = tmp_path / "reports"
    db = tmp_path / "reports.db"

    main(["scan", str(FIXTURE_APK), "--no-dynamic", "--out", str(out), "--db", str(db)])

    rc = main(["report", "--db", str(db)])
    assert rc == 0
    assert "clean" in capsys.readouterr().out

    rc = main(["report", "--db", str(db), "--indicator", "evil.example.com"])
    assert rc == 0
    assert len(capsys.readouterr().out.strip().splitlines()) == 1


def test_cli_scan_dexpose_flag(tmp_path):
    fake = tmp_path / "fake-dexpose"
    fake.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' '[{\"apk\":\"x.apk\",\"source\":\"classes.dex\","
        "\"pattern\":\"aws-access-token\",\"match\":\"AKIAIOSFODNN7EXAMPLE\"}]'\n"
    )
    fake.chmod(0o755)

    out = tmp_path / "reports"
    db = tmp_path / "reports.db"

    rc = main([
        "scan", str(FIXTURE_APK),
        "--no-dynamic", "--no-index",
        "--dexpose", str(fake),
        "--out", str(out), "--db", str(db),
    ])

    assert rc == 0
    report = json.loads(next(out.glob("*.json")).read_text())
    assert any(s["rule"] == "aws-access-token" for s in report["static"]["secrets"])


def test_cli_dynamic_all_flag(tmp_path, monkeypatch):
    from antiapx import cli
    captured = {}

    def fake_scan(input_path, **kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(cli, "scan", fake_scan)

    rc = main([
        "scan", str(FIXTURE_APK),
        "--dynamic-all",
        "--out", str(tmp_path / "reports"),
        "--db", str(tmp_path / "reports.db"),
    ])

    assert rc == 0
    assert captured["dynamic_all"] is True


def test_cli_browse(tmp_path, monkeypatch):
    from antiapx import cli
    captured = {}

    def fake_build(db_path, report_dirs, out_path, *, lang="en"):
        captured["db"] = db_path
        captured["dirs"] = report_dirs
        captured["out"] = out_path
        captured["lang"] = lang
        out_path.write_text("html")
        return out_path

    monkeypatch.setattr(cli, "build_browser", fake_build)

    out = tmp_path / "browse.html"
    rc = main([
        "browse", "--db", str(tmp_path / "x.db"),
        "--reports", str(tmp_path / "r1"), "--reports", str(tmp_path / "r2"),
        "--out", str(out),
    ])

    assert rc == 0
    assert captured["db"] == tmp_path / "x.db"
    assert captured["dirs"] == [tmp_path / "r1", tmp_path / "r2"]
    assert captured["out"] == out


def test_cli_browse_missing_db(tmp_path):
    rc = main([
        "browse", "--db", str(tmp_path / "nope.db"),
        "--out", str(tmp_path / "b.html"),
    ])
    assert rc != 0


def test_cli_library(tmp_path, capsys):
    import sqlite3
    db = tmp_path / "lib.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE sample_indicators (sample_sha256 TEXT, type TEXT, value TEXT)")
    conn.executemany("INSERT INTO sample_indicators VALUES (?,?,?)", [
        ("s1", "domain", "a.com"), ("s2", "domain", "a.com"),
        ("s1", "ip", "1.2.3.4"),
    ])
    conn.commit()
    conn.close()

    assert main(["library", "build", "--db", str(db)]) == 0
    capsys.readouterr()

    assert main(["library", "list", "--db", str(db), "--verdict", "candidate", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert any(r["value"] == "a.com" for r in out)


def test_cli_app_config_sets_claude(tmp_path, monkeypatch):
    import json
    from antiapx.intel import judge

    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"claude": "/custom/claude"}))

    captured = {}
    def fake_judge(db_path, *, claude="claude", timeout=300, max_domains=50, verdict="candidate"):
        captured["claude"] = claude
        return 0
    monkeypatch.setattr(judge, "judge_domains", fake_judge)

    rc = main([
        "--app-config", str(cfg),
        "library", "judge", "--db", str(tmp_path / "x.db"),
    ])

    assert rc == 0
    assert captured["claude"] == "/custom/claude"


def test_cli_signature(tmp_path):
    rc = main([
        "signature", str(FIXTURE_APK),
        "--name", "Android.Trojan.Test",
        "--out-dir", str(tmp_path),
    ])

    assert rc == 0
    assert (tmp_path / "Android.Trojan.Test.hdb").exists()
    assert (tmp_path / "Android.Trojan.Test.ndb").exists()
    assert "Android.Trojan.Test:0:*:" in (tmp_path / "Android.Trojan.Test.ndb").read_text()
