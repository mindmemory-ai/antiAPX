"""Tests for configurable scoring (rule weights + tier thresholds)."""

import json

from antiapx.analyze.config import ScoringConfig, load_scoring_config
from antiapx.analyze.engine import analyze, tier_for_score
from antiapx.intel.repo import ReputationDB
from antiapx.model import DynamicResult, Flow, FlowTiming, StaticResult


def test_load_scoring_config_parses_json(tmp_path):
    p = tmp_path / "scoring.json"
    p.write_text(json.dumps({
        "intel_match_weight": 40,
        "malicious_threshold": 80,
        "suspicious_threshold": 40,
        "rule_weights": {"unusual_port": 20, "bogus_rule": 99},
    }))

    cfg = load_scoring_config(p)

    assert cfg.intel_match_weight == 40
    assert cfg.malicious_threshold == 80
    assert cfg.suspicious_threshold == 40
    assert cfg.rule_weights["unusual_port"] == 20
    assert cfg.rule_weights["self_signed_cert"] == 30  # default preserved
    assert cfg.rule_weights["bogus_rule"] == 99  # unknown rules kept (harmless)


def test_load_scoring_config_missing_and_invalid(tmp_path):
    assert load_scoring_config(tmp_path / "nope.json") is None

    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert load_scoring_config(bad) is None


def test_tier_for_score_custom_thresholds():
    assert tier_for_score(50, malicious_threshold=40, suspicious_threshold=20) == "malicious"
    assert tier_for_score(30, malicious_threshold=80, suspicious_threshold=40) == "clean"


def test_analyze_uses_custom_weights(tmp_path):
    db = ReputationDB(tmp_path / "x.db")
    cfg = ScoringConfig(rule_weights={"unusual_port": 100})

    flow = Flow(
        proto="tls", src_ip="10.0.2.15", dst_ip="1.2.3.4", dst_port=31337,
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=10, rx_bytes=20),
    )
    dynamic = DynamicResult(ran=True, duration_sec=0.0, flows=[flow])

    verdict = analyze(StaticResult(), dynamic, db, config=cfg)

    # unusual_port fires; its weight is overridden to 100.
    assert verdict.score == 100.0


def test_analyze_uses_custom_thresholds(tmp_path):
    db = ReputationDB(tmp_path / "x.db")
    # Lower the malicious threshold so a single 30-weight rule is malicious.
    cfg = ScoringConfig(malicious_threshold=20, suspicious_threshold=10)

    # newly_observed_cert fires on a first-seen cert (empty DB) — weight 30.
    from antiapx.model import TLSCert, TLSInfo
    flow = Flow(
        proto="tls", src_ip="10.0.2.15", dst_ip="1.2.3.4", dst_port=443,
        domain="example.com",
        tls=TLSInfo(server_cert=TLSCert(subject="CN=x", issuer="CN=x",
                                         sha256_fp="aabbccddeeff0011")),
        timing=FlowTiming(first_seen=0, last_seen=1, tx_bytes=10, rx_bytes=20),
    )
    dynamic = DynamicResult(ran=True, duration_sec=0.0, flows=[flow])

    verdict = analyze(StaticResult(), dynamic, db, config=cfg)

    assert verdict.tier == "malicious"
