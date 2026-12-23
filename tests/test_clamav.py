"""Tests for ClamAV scanning (static/clamav.py)."""

from antiapx.static.clamav import _family, scan_clamav


def _fake_clamscan(tmp_path, body):
    fake = tmp_path / "fake-clamscan"
    fake.write_text(f"#!/bin/sh\n{body}\n")
    fake.chmod(0o755)
    return fake


def test_scan_clamav_parses_detection(tmp_path):
    fake = _fake_clamscan(
        tmp_path,
        "printf '%s\\n' '/x.apk: Android.Trojan.GinMaster.6b4c8 FOUND' "
        "'/x.apk!/classes.dex: Android.Adware.Revmob.123 FOUND'",
    )

    findings = scan_clamav(tmp_path / "x.apk", clamscan_bin=str(fake))

    assert [f.signature for f in findings] == [
        "Android.Trojan.GinMaster.6b4c8",
        "Android.Adware.Revmob.123",
    ]
    assert findings[0].family == "Android.Trojan.GinMaster"
    assert findings[0].file == "/x.apk"
    assert findings[1].family == "Android.Adware.Revmob"


def test_scan_clamav_clean_returns_empty(tmp_path):
    fake = _fake_clamscan(tmp_path, "printf '%s\\n' '/x.apk: OK'")

    assert scan_clamav(tmp_path / "x.apk", clamscan_bin=str(fake)) == []


def test_scan_clamav_missing_binary_returns_empty(tmp_path):
    assert scan_clamav(tmp_path / "x.apk", clamscan_bin="/nonexistent/clamscan") == []


def test_family_strips_variant():
    assert _family("Android.Trojan.GinMaster.6b4c8") == "Android.Trojan.GinMaster"
    assert _family("Android.Adware.Revmob.123") == "Android.Adware.Revmob"
    assert _family("Android.Trojan.Agent") == "Android.Trojan.Agent"
