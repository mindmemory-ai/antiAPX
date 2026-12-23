"""Tests for ClamAV signature generation (static/signature.py)."""

from pathlib import Path

from antiapx.static.signature import extract_signatures, write_signature_db

FIXTURE_APK = Path(__file__).parent / "fixtures" / "sample.apk"


def test_extract_signatures_fixture():
    sig = extract_signatures(FIXTURE_APK, "Android.Trojan.Test")

    # .hdb: MD5:size:name
    assert len(sig["hdb"]) == 1
    md5, size, name = sig["hdb"][0].split(":")
    assert len(md5) == 32
    assert int(size) > 0
    assert name == "Android.Trojan.Test"

    # .ndb: name:0:*:hex — package, URL and domain all present.
    for s in ("com.example.antiapx", "http://evil.example.com", "evil.example.com"):
        assert f"Android.Trojan.Test:0:*:{s.encode('utf-8').hex()}" in sig["ndb"]


def test_extract_signatures_corrupt_apk(tmp_path):
    garbage = tmp_path / "g.apk"
    garbage.write_bytes(b"definitely not an APK")

    assert extract_signatures(garbage, "X") == {"hdb": [], "ndb": []}


def test_write_signature_db(tmp_path):
    written = write_signature_db([FIXTURE_APK], "Android.Trojan.Test", tmp_path)

    hdb = tmp_path / "Android.Trojan.Test.hdb"
    ndb = tmp_path / "Android.Trojan.Test.ndb"
    assert hdb in written and ndb in written
    assert hdb.exists() and ndb.exists()
    assert "Android.Trojan.Test:0:*:" in ndb.read_text()
