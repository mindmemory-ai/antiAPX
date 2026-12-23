"""Tests for the static pre-filter gate (spec §5.4)."""

from antiapx.intel.repo import ReputationDB
from antiapx.model import SecretFinding, StaticResult
from antiapx.static.gate import should_run_dynamic


def test_gate_intel_hit(tmp_path):
    db = ReputationDB(tmp_path / "gate.db")
    db.add("domain", "evil.example.com", "test", "malicious")

    static = StaticResult(domains=["evil.example.com"])

    assert should_run_dynamic(static, db) is True


def test_gate_benign(tmp_path):
    static = StaticResult()
    db = ReputationDB(tmp_path / "gate.db")

    assert should_run_dynamic(static, db) is False


def test_gate_packer_with_internet(tmp_path):
    static = StaticResult(permissions=["INTERNET"])
    db = ReputationDB(tmp_path / "gate.db")

    assert should_run_dynamic(static, db, apkid={"packer": "x"}) is True


def test_gate_secret_present(tmp_path):
    db = ReputationDB(tmp_path / "gate.db")
    static = StaticResult(secrets=[
        SecretFinding(rule="aws-access-token", secret="AKIAIOSFODNN7EXAMPLE",
                      secret_masked="AKI…MPLE")
    ])

    assert should_run_dynamic(static, db) is True
