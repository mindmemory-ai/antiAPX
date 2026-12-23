"""Tests for static sample inspection (hashing, package metadata, packer)."""

import hashlib

from antiapx.static.sample import inspect_sample

# Binary payload so hashing exercises non-ASCII bytes too.
KNOWN_BYTES = b"antiAPX sample inspection payload\n\x00\x01\x02\xff\xfe"


def test_inspect_sample_hashes_and_package(tmp_path):
    apk_path = tmp_path / "sample.bin"
    apk_path.write_bytes(KNOWN_BYTES)

    info = inspect_sample(apk_path)

    assert info.sha256 == hashlib.sha256(KNOWN_BYTES).hexdigest()
    assert info.sha1 == hashlib.sha1(KNOWN_BYTES).hexdigest()
    assert info.md5 == hashlib.md5(KNOWN_BYTES).hexdigest()
    assert info.size == len(KNOWN_BYTES)
    # Non-APK input: package extraction must degrade to None, not raise.
    assert info.package is None


def test_inspect_sample_non_zip_does_not_raise(tmp_path):
    apk_path = tmp_path / "not_an_apk.txt"
    apk_path.write_text("this is definitely not an APK\n")

    info = inspect_sample(apk_path)

    assert info.package is None
    assert info.app_label is None
    assert info.apkid == {}
