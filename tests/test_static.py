"""Tests for static network extraction (strings + androguard engine)."""

import logging
from pathlib import Path

from antiapx.model import SecretFinding, StaticResult
from antiapx.static import engine as static_engine
from antiapx.static.engine import extract_static
from antiapx.static.extract import extract_strings
from antiapx.static.secrets import _mask, scan_secrets

FIXTURE_APK = Path(__file__).parent / "fixtures" / "sample.apk"


def test_extract_strings_regex():
    blob = b"http://evil.example.com https://x.com/a 1.2.3.4:8080"

    urls = extract_strings(blob)

    assert urls == ["http://evil.example.com", "https://x.com/a"]


def test_extract_static_fixture():
    result = extract_static(FIXTURE_APK)

    assert "INTERNET" in result.permissions
    assert "com.example.antiapx.MainActivity" in result.components["activities"]
    # The fixture DEX carries a deliberate URL constant for extraction.
    assert "http://evil.example.com" in result.urls
    # Domains derive from URL hosts only (standalone string "domains" are noise);
    # IPs are not extracted statically (version strings are indistinguishable).
    assert result.domains == ["evil.example.com"]
    assert result.ips == []


def test_url_hosts_skips_format_strings():
    hosts = static_engine._url_hosts([
        "http://%s/%s",
        "http://evil.example.com/a",
        "http://%s%s",
    ])

    assert hosts == ["evil.example.com"]


def test_extract_static_corrupt_apk_returns_empty(tmp_path):
    garbage = tmp_path / "corrupt.apk"
    garbage.write_bytes(b"\x00\x01\x02\xff this is definitely not an APK")

    result = extract_static(garbage)

    assert result == StaticResult()


def test_extract_static_corrupt_apk_logs_warning(tmp_path, caplog):
    garbage = tmp_path / "corrupt.apk"
    garbage.write_bytes(b"\x00\x01\x02\xff this is definitely not an APK")

    with caplog.at_level(logging.WARNING):
        result = static_engine.extract_static(garbage)

    assert result == StaticResult()
    assert any("static extraction failed" in r.message for r in caplog.records)


def test_embedded_cert_fingerprint_plain_hex():
    result = extract_static(FIXTURE_APK)

    assert result.embedded_certs
    for cert in result.embedded_certs:
        # Plain lowercase hex, not the colon-separated form.
        assert ":" not in cert.sha256_fp
        assert len(cert.sha256_fp) == 64
        int(cert.sha256_fp, 16)  # raises ValueError if not valid hex


def _fake_dexpose(tmp_path, body: str):
    fake = tmp_path / "fake-dexpose"
    fake.write_text(f"#!/bin/sh\n{body}\n")
    fake.chmod(0o755)
    return fake


def test_scan_secrets_parses_fake_dexpose(tmp_path):
    fake = _fake_dexpose(
        tmp_path,
        "printf '%s\\n' '[{\"apk\":\"x.apk\",\"source\":\"classes.dex\","
        "\"pattern\":\"aws-access-token\",\"match\":\"AKIAIOSFODNN7EXAMPLE\"}]'",
    )

    findings = scan_secrets(tmp_path / "whatever.apk", dexpose_bin=str(fake))

    assert findings == [
        SecretFinding(
            rule="aws-access-token",
            secret="AKIAIOSFODNN7EXAMPLE",
            secret_masked="AKI…MPLE",
            file="classes.dex",
        )
    ]


def test_scan_secrets_missing_binary_returns_empty(tmp_path):
    assert scan_secrets(tmp_path / "x.apk", dexpose_bin="/nonexistent/dexpose") == []


def test_scan_secrets_nonzero_exit_returns_empty(tmp_path):
    # A non-(0,1) exit code is a real error (e.g. "not an APK"), not findings.
    fake = _fake_dexpose(tmp_path, "exit 2")
    assert scan_secrets(tmp_path / "x.apk", dexpose_bin=str(fake)) == []


def test_scan_secrets_exit_one_returns_findings(tmp_path):
    # dexpose exits 1 to signal "findings present" (CI-friendly); the JSON on
    # stdout is the real result, not a failure.
    fake = _fake_dexpose(
        tmp_path,
        "printf '%s\\n' '[{\"apk\":\"x.apk\",\"source\":\"classes.dex\","
        "\"pattern\":\"aws-access-token\",\"match\":\"AKIAIOSFODNN7EXAMPLE\"}]'\n"
        "exit 1",
    )

    findings = scan_secrets(tmp_path / "x.apk", dexpose_bin=str(fake))

    assert [f.rule for f in findings] == ["aws-access-token"]


def test_scan_secrets_bad_json_returns_empty(tmp_path):
    fake = _fake_dexpose(tmp_path, "printf 'not json\\n'")
    assert scan_secrets(tmp_path / "x.apk", dexpose_bin=str(fake)) == []


def test_scan_secrets_invalid_utf8_returns_empty(tmp_path):
    fake = _fake_dexpose(tmp_path, "printf '\\377\\376'")
    assert scan_secrets(tmp_path / "x.apk", dexpose_bin=str(fake)) == []


def test_scan_secrets_skips_bad_rows(tmp_path):
    fake = _fake_dexpose(
        tmp_path,
        "printf '%s\\n' '[{\"apk\":\"x.apk\",\"source\":\"classes.dex\","
        "\"pattern\":\"aws-access-token\",\"match\":\"AKIAIOSFODNN7EXAMPLE\"},"
        "{\"no\":\"match\"}, \"not-a-dict\"]'",
    )

    findings = scan_secrets(tmp_path / "x.apk", dexpose_bin=str(fake))

    assert [f.rule for f in findings] == ["aws-access-token"]


def test_mask_short_and_long():
    assert _mask("short") == "***"                      # len <= 8 -> fully masked
    assert _mask("AKIAIOSFODNN7EXAMPLE") == "AKI…MPLE"  # first 3 + … + last 4


def test_extract_static_populates_secrets(tmp_path):
    fake = _fake_dexpose(
        tmp_path,
        "printf '%s\\n' '[{\"apk\":\"x.apk\",\"source\":\"classes.dex\","
        "\"pattern\":\"aws-access-token\",\"match\":\"AKIAIOSFODNN7EXAMPLE\"}]'",
    )

    result = extract_static(FIXTURE_APK, dexpose=str(fake))

    assert result.secrets
    assert result.secrets[0].rule == "aws-access-token"
    assert result.secrets[0].secret == "AKIAIOSFODNN7EXAMPLE"
