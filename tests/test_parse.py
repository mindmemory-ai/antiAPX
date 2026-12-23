"""Tests for pcap -> flow normalization (Task 6)."""

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from antiapx.parse.pcap import _extract_tls, _parse_cert, parse_pcap

SAMPLE = Path(__file__).resolve().parent / "fixtures" / "sample.pcap"


def _flows():
    return parse_pcap(SAMPLE)


def _flow(proto: str):
    for flow in _flows():
        if flow.proto == proto:
            return flow
    raise AssertionError(f"no flow with proto={proto!r}")


def test_parse_pcap_tls():
    flow = _flow("tls")
    assert flow.domain == "evil.example.com"
    assert flow.tls is not None
    assert flow.tls.server_cert is not None
    assert flow.tls.server_cert.sha256_fp
    assert flow.tls.ja3
    assert flow.tls.ja4 == "t12d140800_1257f90867e7_36cef8aed422"
    assert flow.tls.ja4_r


def test_parse_pcap_http_only():
    flow = _flow("http")
    assert flow.http is not None
    assert flow.http.host == "x.example.com"
    assert flow.tls is None


def test_parse_pcap_dns():
    flow = _flow("dns")
    assert flow.dns is not None
    names = [q.get("name") for q in flow.dns.queries]
    assert "example.com" in names
    assert flow.domain == "example.com"


def test_parse_cert_returns_none_without_cert():
    assert _parse_cert(None) is None
    assert _parse_cert("") is None


def test_parse_cert_truncated_hex_returns_none():
    # Truncated/non-hex cert hex must not raise (bytes.fromhex is guarded).
    assert _parse_cert("00") is None
    assert _parse_cert("zz") is None


def test_extract_tls_handles_null_and_non_dict_records():
    # A TLS flow whose tls.record is null (or contains a null entry) must not
    # raise — real captures (e.g. a busy app store) hit this.
    assert _extract_tls([{"tls": {"tls.record": None}}]) == (None, None)
    assert _extract_tls([{"tls": {"tls.record": [None, 3]}}]) == (None, None)


def test_extract_tls_handles_cert_chain_and_multi_handshake_type():
    # Real captures bundle several handshake messages into one record
    # (tls.handshake.type = "2,11,12,14") and carry the full cert chain as a
    # list. The leaf cert must still be extracted.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2027, 1, 1))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    colon_hex = ":".join(f"{b:02x}" for b in der)

    layers = [{
        "tls": {
            "tls.record": {
                "tls.handshake": {
                    "tls.handshake.type": "2,11,12,14",
                    "tls.handshake.certificate": [colon_hex, colon_hex],
                }
            }
        }
    }]

    tls, _ = _extract_tls(layers)

    assert tls is not None and tls.server_cert is not None
    assert tls.server_cert.sha256_fp == cert.fingerprint(hashes.SHA256()).hex()


def test_parse_cert_valid_returns_plain_hex_fingerprint():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2027, 1, 1))
        .sign(key, hashes.SHA256())
    )
    der_hex = cert.public_bytes(serialization.Encoding.DER).hex()

    parsed = _parse_cert(der_hex)

    assert parsed is not None
    assert parsed.sha256_fp == cert.fingerprint(hashes.SHA256()).hex()
    assert ":" not in parsed.sha256_fp
