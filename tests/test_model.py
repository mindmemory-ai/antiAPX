import json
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
    SecretFinding,
    StaticResult,
    TLSCert,
    TLSInfo,
    Verdict,
)


def test_report_roundtrips_via_asdict():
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
    report = Report(
        sample=SampleInfo(
            sha256="sha256-value",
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

    d = asdict(report)

    assert set(d.keys()) == {"sample", "static", "dynamic", "verdict", "reverse"}

    serialized = json.dumps(d)
    for key in ("sample", "static", "dynamic", "verdict", "reverse"):
        assert f'"{key}":' in serialized

    # Nested value survives the dict round-trip...
    assert d["dynamic"]["flows"][0]["tls"]["server_cert"]["sha256_fp"] == "aabbccddeeff00112233445566778899"

    # ...and the JSON round-trip.
    reloaded = json.loads(serialized)
    assert (
        reloaded["dynamic"]["flows"][0]["tls"]["server_cert"]["sha256_fp"]
        == "aabbccddeeff00112233445566778899"
    )


def test_defaults():
    flow = Flow(
        proto="tcp",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        dst_port=80,
        timing=FlowTiming(first_seen=0, last_seen=0, tx_bytes=0, rx_bytes=0),
    )

    assert flow.tls is None
    assert flow.http is None
    assert flow.dns is None
    assert flow.domain is None


def test_secret_finding_and_static_secrets():
    finding = SecretFinding(
        rule="aws-access-token",
        secret="AKIAIOSFODNN7EXAMPLE",
        secret_masked="AKI…MPLE",
        file="classes.dex",
    )

    assert asdict(finding) == {
        "rule": "aws-access-token",
        "secret": "AKIAIOSFODNN7EXAMPLE",
        "secret_masked": "AKI…MPLE",
        "file": "classes.dex",
    }
    assert StaticResult().secrets == []
