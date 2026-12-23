"""Tests for the analysis engine (Task 8): intel match + rules + scoring."""

from antiapx.analyze.engine import analyze, tier_for_score, _collect_indicators
from antiapx.analyze.rules import apply_rules
from antiapx.intel.repo import ReputationDB
from antiapx.model import (
    DynamicResult,
    Flow,
    FlowTiming,
    SecretFinding,
    StaticResult,
    TLSCert,
    TLSInfo,
)


def _timing(first=0, tx=0, rx=0):
    return FlowTiming(first_seen=first, last_seen=first + 1, tx_bytes=tx, rx_bytes=rx)


def _tls_flow(
    *,
    domain="example.com",
    subject="CN=example.com",
    issuer="CN=Example CA",
    fp="aabbccddeeff00112233445566778899",
    dst_ip="1.2.3.4",
    port=443,
    first=0,
    tx=0,
    rx=0,
):
    return Flow(
        proto="tls",
        src_ip="10.0.2.15",
        dst_ip=dst_ip,
        dst_port=port,
        domain=domain,
        tls=TLSInfo(
            server_cert=TLSCert(subject=subject, issuer=issuer, sha256_fp=fp)
        ),
        timing=_timing(first=first, tx=tx, rx=rx),
    )


def test_intel_match_weights(tmp_path):
    db = ReputationDB(tmp_path / "intel.db")
    db.add("domain", "evil.example.com", "test", "malicious")

    static = StaticResult(domains=["evil.example.com"])
    dynamic = DynamicResult(ran=False, duration_sec=0.0)

    verdict = analyze(static, dynamic, db)

    assert any(m.indicator == "evil.example.com" for m in verdict.intel_matches)
    assert verdict.score >= 30
    assert verdict.tier in ("suspicious", "malicious")


def test_observed_verdict_not_counted_as_intel(tmp_path):
    db = ReputationDB(tmp_path / "obs.db")
    db.add("domain", "seen.example.com", "self", "observed")

    static = StaticResult(domains=["seen.example.com"])
    verdict = analyze(static, DynamicResult(ran=False, duration_sec=0.0), db)

    assert verdict.intel_matches == []
    assert verdict.score == 0.0


def test_self_signed_cert_rule(tmp_path):
    db = ReputationDB(tmp_path / "self.db")

    flow = _tls_flow(subject="CN=example.com", issuer="CN=example.com")
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "self_signed_cert" for r in rules)


def test_empty_flows_returns_clean(tmp_path):
    db = ReputationDB(tmp_path / "empty.db")

    verdict = analyze(
        StaticResult(), DynamicResult(ran=False, duration_sec=0.0), db
    )

    assert verdict.tier == "clean"
    assert verdict.score == 0
    assert verdict.intel_matches == []
    assert verdict.rules_triggered == []


def test_tier_boundaries():
    # Pinned thresholds: >= 60 malicious, >= 30 suspicious, else clean.
    assert tier_for_score(59) == "suspicious"
    assert tier_for_score(60) == "malicious"
    assert tier_for_score(29) == "clean"
    assert tier_for_score(30) == "suspicious"


def test_geoip_noop_without_db(tmp_path):
    db = ReputationDB(tmp_path / "geo.db")

    # A US-looking IP paired with a domain that would imply a GeoIP mismatch
    # if a GeoIP DB existed; v1 has none, so the rule must never fire.
    flow = _tls_flow(domain="example.com", dst_ip="8.8.8.8")
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert all(r.rule != "geoip_mismatch" for r in rules)


def test_tls_flow_without_cert_is_not_self_signed(tmp_path):
    db = ReputationDB(tmp_path / "nocert.db")

    # TLS 1.3 hides the certificate from passive capture; a ClientHello-only
    # flow has server_cert=None and must NOT be flagged as self-signed.
    flow = Flow(
        proto="tls",
        src_ip="10.0.2.15",
        dst_ip="1.2.3.4",
        dst_port=443,
        domain="example.com",
        tls=TLSInfo(server_cert=None, version="TLS 1.3"),
        timing=_timing(),
    )
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert all(r.rule != "self_signed_cert" for r in rules)


def test_intel_scores_unique_indicators_not_rows(tmp_path):
    db = ReputationDB(tmp_path / "unique.db")
    # One indicator in two feeds -> two rows, but a single +30 hit.
    db.add("domain", "evil.example.com", "feed_a", "malicious")
    db.add("domain", "evil.example.com", "feed_b", "malicious")

    static = StaticResult(domains=["evil.example.com"])
    dynamic = DynamicResult(ran=False, duration_sec=0.0)

    verdict = analyze(static, dynamic, db)

    assert len(verdict.intel_matches) == 2  # every per-source row is kept
    assert verdict.score == 30  # one unique indicator, not +60
    assert verdict.tier == "suspicious"


def test_collect_indicators_skips_dns_resolver_ip():
    dns_flow = Flow(
        proto="dns", src_ip="1.1.1.1", dst_ip="10.0.2.3", dst_port=53,
        domain="example.com",
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=0, rx_bytes=0),
    )
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[dns_flow])

    pairs = _collect_indicators(StaticResult(), dynamic)

    assert ("domain", "example.com") in pairs
    assert ("ip", "10.0.2.3") not in pairs  # DNS resolver IP is noise


def test_collect_indicators_indexes_domain_and_ip():
    flow = _tls_flow(domain="example.com", dst_ip="1.2.3.4")
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    pairs = _collect_indicators(StaticResult(), dynamic)

    assert ("domain", "example.com") in pairs
    assert ("ip", "1.2.3.4") in pairs  # resolved destination IP is also indexed


def test_collect_indicators_keeps_direct_ip_flow():
    flow = _tls_flow(domain=None, dst_ip="1.2.3.4")
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    pairs = _collect_indicators(StaticResult(), dynamic)

    assert ("ip", "1.2.3.4") in pairs


def test_collect_indicators_keeps_ja3_ja4():
    flow = Flow(
        proto="tls",
        src_ip="10.0.2.15",
        dst_ip="1.2.3.4",
        dst_port=443,
        domain="example.com",
        tls=TLSInfo(ja3="ja3fp", ja4="ja4fp"),
        timing=_timing(),
    )
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    pairs = _collect_indicators(StaticResult(), dynamic)

    assert ("ja3", "ja3fp") in pairs
    assert ("ja4", "ja4fp") in pairs


def test_beaconing_rule(tmp_path):
    db = ReputationDB(tmp_path / "beacon.db")

    # 5 flows to the same endpoint with near-equal inter-arrival gaps.
    flows = [
        _tls_flow(dst_ip="9.9.9.9", port=443, first=i * 60)
        for i in range(5)
    ]
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=flows)

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "beaconing" for r in rules)


def test_connect_and_teardown_rule(tmp_path):
    db = ReputationDB(tmp_path / "ct.db")

    # 10 distinct short connections, each well under the byte threshold.
    flows = [
        _tls_flow(dst_ip=f"10.0.0.{i}", port=443, first=i, tx=10, rx=20)
        for i in range(10)
    ]
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=flows)

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "connect_and_teardown" for r in rules)


def test_unusual_port_rule(tmp_path):
    db = ReputationDB(tmp_path / "up.db")

    flow = _tls_flow(port=31337)
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "unusual_port" for r in rules)


def test_hardcoded_ip_direct_flow(tmp_path):
    db = ReputationDB(tmp_path / "hcip2.db")

    flow = _tls_flow(domain=None)
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "hardcoded_ip" for r in rules)


def test_hardcoded_ip_ignores_dns_flows(tmp_path):
    db = ReputationDB(tmp_path / "hcip3.db")

    dns_flow = Flow(
        proto="dns",
        src_ip="1.1.1.1",
        dst_ip="2.2.2.2",
        dst_port=53,
        domain=None,
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=0, rx_bytes=0),
    )
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[dns_flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert not any(r.rule == "hardcoded_ip" for r in rules)


def test_dns_flows_do_not_trigger_connection_rules(tmp_path):
    # A single DNS lookup must not fire unusual_port (port 53), beaconing, or
    # connect_and_teardown — these are connection heuristics, not DNS.
    db = ReputationDB(tmp_path / "dnsconn.db")
    dns_flow = Flow(
        proto="dns",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.4",
        dst_port=53,
        domain="example.com",
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=57, rx_bytes=84),
    )
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[dns_flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert not any(
        r.rule in ("unusual_port", "beaconing", "connect_and_teardown")
        for r in rules
    )


def test_newly_observed_fires_on_first_sighting(tmp_path):
    # A cert never seen before is the MOST newly-observed case and must fire.
    db = ReputationDB(tmp_path / "firstseen.db")  # empty DB
    flow = _tls_flow(fp="aabbccddeeff00112233445566778899")
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "newly_observed_cert" for r in rules)


def test_doh_evasion_rule(tmp_path):
    db = ReputationDB(tmp_path / "doh.db")

    static = StaticResult(suspicious_indicators=["doh_endpoint"])
    rules = apply_rules(static, DynamicResult(ran=False, duration_sec=0.0), db)

    assert any(r.rule == "doh_evasion" for r in rules)


def test_many_unique_domains_rule(tmp_path):
    db = ReputationDB(tmp_path / "dga.db")

    flows = [_tls_flow(domain=f"d{i}.example.com") for i in range(10)]
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=flows)
    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "many_unique_domains" for r in rules)


def test_newly_observed_cert_rule(tmp_path):
    clock = [1_700_000_000.0]
    db = ReputationDB(tmp_path / "cert.db", now=lambda: clock[0])
    db.add("cert", "aabbccddeeff00112233445566778899", "test", "malicious")

    flow = _tls_flow(fp="aabbccddeeff00112233445566778899")
    dynamic = DynamicResult(ran=True, duration_sec=1.0, flows=[flow])

    rules = apply_rules(StaticResult(), dynamic, db)

    assert any(r.rule == "newly_observed_cert" for r in rules)


def test_hardcoded_secret_rule_fires(tmp_path):
    db = ReputationDB(tmp_path / "hs.db")
    static = StaticResult(secrets=[
        SecretFinding(rule="aws-access-token", secret="AKIAIOSFODNN7EXAMPLE",
                      secret_masked="AKI…MPLE")
    ])

    rules = apply_rules(static, DynamicResult(ran=False, duration_sec=0.0), db)

    assert any(r.rule == "hardcoded_secret" for r in rules)


def test_hardcoded_secret_weight_in_score(tmp_path):
    db = ReputationDB(tmp_path / "hs2.db")
    static = StaticResult(secrets=[
        SecretFinding(rule="aws-access-token", secret="AKIAIOSFODNN7EXAMPLE",
                      secret_masked="AKI…MPLE")
    ])

    verdict = analyze(static, DynamicResult(ran=False, duration_sec=0.0), db)

    assert verdict.score == 15.0
    assert any(r.rule == "hardcoded_secret" for r in verdict.rules_triggered)
