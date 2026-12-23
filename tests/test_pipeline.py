"""Tests for the end-to-end scan pipeline (Task 10)."""

import json
import zipfile
from pathlib import Path

from antiapx import pipeline
from antiapx.intel.repo import ReputationDB
from antiapx.model import DynamicResult
from antiapx.pipeline import analyze_pcap, scan

FIXTURE_APK = Path(__file__).parent / "fixtures" / "sample.apk"
FIXTURE_PCAP = Path(__file__).parent / "fixtures" / "sample.pcap"


def test_scan_single_apk_static_only(tmp_path):
    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"

    reports = scan(FIXTURE_APK, dynamic=False, out_dir=out_dir, db_path=db_path)

    assert len(reports) == 1
    data = json.loads(reports[0].read_text())
    assert data["dynamic"]["ran"] is False


def test_scan_writes_observed_indicators(tmp_path):
    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"

    scan(FIXTURE_APK, dynamic=False, out_dir=out_dir, db_path=db_path)

    db = ReputationDB(str(db_path))
    rows = db.lookup("domain", "evil.example.com")
    assert any(r["source"] == "self" and r["verdict"] == "observed" for r in rows)


def test_scan_zip_skips_non_apk(tmp_path):
    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(FIXTURE_APK, "app.apk")
        zf.writestr("notes.txt", "this is definitely not an APK\n")

    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"

    reports = scan(zip_path, dynamic=False, out_dir=out_dir, db_path=db_path)

    assert len(reports) == 1


def test_scan_dedupes_by_sha256(tmp_path):
    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(FIXTURE_APK, "one.apk")
        zf.write(FIXTURE_APK, "two.apk")

    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"

    reports = scan(zip_path, dynamic=False, out_dir=out_dir, db_path=db_path)

    assert len(reports) == 1


def test_scan_parallel_pool(tmp_path):
    # Two entries + pool=2 exercises the ProcessPoolExecutor static path;
    # same sha256 collapses to one report.
    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(FIXTURE_APK, "one.apk")
        zf.write(FIXTURE_APK, "two.apk")

    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"

    reports = scan(zip_path, dynamic=False, out_dir=out_dir, db_path=db_path, pool=2)

    assert len(reports) == 1


def test_scan_creates_out_dir_before_dynamic(tmp_path, monkeypatch):
    # The emulator's -tcpdump will not create parent directories, so scan()
    # must mkdir out_dir before run_dynamic writes <sha256>.pcap into it.
    out_dir = tmp_path / "deep" / "nested" / "reports"
    db_path = tmp_path / "reports.db"

    state = {}

    def fake_run_dynamic(apk, avd, pcap, duration_sec, **kwargs):
        state["out_dir_exists"] = out_dir.exists()
        state["pcap_parent"] = pcap.parent
        return DynamicResult(ran=True, duration_sec=1.0, flows=[])

    monkeypatch.setattr(pipeline, "should_run_dynamic", lambda *a, **k: True)
    monkeypatch.setattr(pipeline, "_pick_avd", lambda emulator="emulator": "avd")
    monkeypatch.setattr(pipeline, "run_dynamic", fake_run_dynamic)

    scan(FIXTURE_APK, dynamic=True, out_dir=out_dir, db_path=db_path)

    assert state["out_dir_exists"] is True
    assert state["pcap_parent"] == out_dir


def test_scan_gate_skips_dynamic_when_false(tmp_path, monkeypatch):
    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"
    state = {"ran": False}

    def fake_run_dynamic(apk, avd, pcap, duration_sec, **kwargs):
        state["ran"] = True
        return DynamicResult(ran=True, duration_sec=1.0, flows=[])

    monkeypatch.setattr(pipeline, "should_run_dynamic", lambda *a, **k: False)
    monkeypatch.setattr(pipeline, "run_dynamic", fake_run_dynamic)

    scan(FIXTURE_APK, dynamic=True, out_dir=out_dir, db_path=db_path)

    assert state["ran"] is False


def test_scan_dynamic_all_bypasses_gate(tmp_path, monkeypatch):
    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"
    state = {"ran": False}

    def fake_run_dynamic(apk, avd, pcap, duration_sec, **kwargs):
        state["ran"] = True
        return DynamicResult(ran=True, duration_sec=1.0, flows=[])

    monkeypatch.setattr(pipeline, "should_run_dynamic", lambda *a, **k: False)
    monkeypatch.setattr(pipeline, "_pick_avd", lambda emulator="emulator": "avd")
    monkeypatch.setattr(pipeline, "run_dynamic", fake_run_dynamic)

    scan(FIXTURE_APK, dynamic=True, dynamic_all=True, out_dir=out_dir, db_path=db_path)

    assert state["ran"] is True


def test_analyze_pcap(tmp_path):
    db = ReputationDB(tmp_path / "pcap.db")

    verdict = analyze_pcap(FIXTURE_PCAP, db)

    assert verdict.tier in ("clean", "suspicious", "malicious")
    assert isinstance(verdict.score, float)


def test_scan_threads_dexpose_parallel(tmp_path):
    fake = tmp_path / "fake-dexpose"
    fake.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' '[{\"apk\":\"x.apk\",\"source\":\"classes.dex\","
        "\"pattern\":\"aws-access-token\",\"match\":\"AKIAIOSFODNN7EXAMPLE\"}]'\n"
    )
    fake.chmod(0o755)

    zip_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(FIXTURE_APK, "one.apk")
        zf.write(FIXTURE_APK, "two.apk")

    out_dir = tmp_path / "reports"
    db_path = tmp_path / "reports.db"

    reports = scan(zip_path, dynamic=False, out_dir=out_dir, db_path=db_path,
                   pool=2, dexpose=str(fake))

    assert len(reports) == 1
    data = json.loads(reports[0].read_text())
    assert any(s["rule"] == "aws-access-token" for s in data["static"]["secrets"])


def test_enrich_flows_geoip():
    from antiapx.model import Flow, FlowTiming

    class FakeGeoIP:
        def country(self, ip):
            return "US" if ip == "8.8.8.8" else None

    flows = [
        Flow(proto="tls", src_ip="10.0.2.15", dst_ip="8.8.8.8", dst_port=443,
             timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=0, rx_bytes=0)),
        Flow(proto="tls", src_ip="10.0.2.15", dst_ip="1.2.3.4", dst_port=443,
             timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=0, rx_bytes=0)),
    ]

    pipeline._enrich_flows_geoip(flows, FakeGeoIP())

    assert flows[0].country == "US"
    assert flows[1].country is None
