"""Tests for the reverse-engineering report schema, validator, and agent loop."""

from pathlib import Path

from antiapx.model import SampleInfo, StaticResult
from antiapx.reverse import agent as agent_module
from antiapx.reverse.tasks import DEFAULT_TASKS, auto_reverse, load_tasks
from antiapx.reverse.validate import parse_json_lenient, validate_reverse


def _sample():
    return SampleInfo(
        sha256="a" * 64, sha1="b" * 40, md5="c" * 32, size=1,
        package="com.example.app", app_label="App", apkid={},
    )


# --- validator ---------------------------------------------------------------

def test_validate_reverse_valid():
    data = {
        "schema_version": "1.0",
        "mode": "auto",
        "tasks": [{"id": "unpack", "status": "not_found", "summary": "x", "evidence": ["e1"]}],
        "findings": {
            "c2_endpoints": [{"host": "a.com", "ip": "", "port": 443, "protocol": "https"}],
            "anti_analysis": ["emulator_detection"],
            "protocols": [{"name": "tls", "description": "d"}],
        },
    }
    assert validate_reverse(data) == []


def test_validate_reverse_invalid():
    errors = validate_reverse({"schema_version": "2.0", "mode": "bogus", "tasks": "nope"})
    assert any("schema_version" in e for e in errors)
    assert any("mode" in e for e in errors)
    assert any("tasks" in e for e in errors)

    errors = validate_reverse({
        "schema_version": "1.0", "mode": "auto",
        "findings": {"c2_endpoints": [{"port": "443"}]},
    })
    assert any("port" in e for e in errors)

    assert validate_reverse("not-a-dict") == ["reverse: expected a JSON object"]


# --- lenient parsing ---------------------------------------------------------

def test_parse_json_lenient():
    assert parse_json_lenient('{"a": 1}') == {"a": 1}
    assert parse_json_lenient('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_lenient('result is: {"a": 1} (done)') == {"a": 1}
    assert parse_json_lenient("no json here") is None
    assert parse_json_lenient(None) is None


# --- auto mode ---------------------------------------------------------------

def test_auto_reverse_projects_static():
    sample = SampleInfo(
        sha256="a", sha1="b", md5="c", size=1, package="com.x",
        app_label="x", apkid={"packer": "DexGuard"},
    )
    static = StaticResult(domains=["evil.example.com"])

    rev = auto_reverse(sample, static)

    assert rev.mode == "auto"
    assert rev.schema_version == "1.0"
    # Auto mode does not determine C2 endpoints or unpack anything.
    assert rev.findings.c2_endpoints == []
    unpack = next(t for t in rev.tasks if t.id == "unpack")
    assert unpack.status == "skipped" and "DexGuard" in unpack.summary


# --- agent loop --------------------------------------------------------------

_VALID = (
    '{"schema_version": "1.0", "mode": "agent", '
    '"tasks": [{"id": "unpack", "status": "not_found", "summary": "no packer"}], '
    '"findings": {"c2_endpoints": [], "anti_analysis": [], "protocols": []}}'
)


def test_run_agent_reverse_valid(monkeypatch):
    monkeypatch.setattr(agent_module, "_run_claude", lambda c, p, t: _VALID)

    result = agent_module.run_agent_reverse(
        Path("x.apk"), _sample(), StaticResult(), DEFAULT_TASKS,
    )

    assert result.mode == "agent"
    assert result.agent.get("config_sha256")
    assert not result.agent.get("validation_failed")


def test_run_agent_reverse_corrects_invalid_output(monkeypatch):
    responses = iter([
        '{"mode": "agent"}',  # missing schema_version/tasks/findings
        _VALID,
    ])
    monkeypatch.setattr(agent_module, "_run_claude", lambda c, p, t: next(responses))

    result = agent_module.run_agent_reverse(
        Path("x.apk"), _sample(), StaticResult(), DEFAULT_TASKS, max_retries=2,
    )

    assert result.mode == "agent"
    assert not result.agent.get("validation_failed")


def test_run_agent_reverse_gives_up_after_retries(monkeypatch):
    monkeypatch.setattr(agent_module, "_run_claude", lambda c, p, t: "no json at all")

    result = agent_module.run_agent_reverse(
        Path("x.apk"), _sample(), StaticResult(), DEFAULT_TASKS, max_retries=2,
    )

    assert result.agent.get("validation_failed") is True


def test_run_agent_reverse_survives_malformed_data(monkeypatch):
    # Parseable but malformed (findings/tasks are wrong types) must not crash.
    monkeypatch.setattr(
        agent_module, "_run_claude",
        lambda c, p, t: '{"mode": "agent", "findings": "oops", "tasks": {"id": 1}}',
    )

    result = agent_module.run_agent_reverse(
        Path("x.apk"), _sample(), StaticResult(), DEFAULT_TASKS, max_retries=1,
    )

    assert result.mode == "agent"
    assert result.agent.get("validation_failed") is True


def test_run_agent_reverse_survives_missing_claude(monkeypatch):
    def raise_fnf(*a, **k):
        raise FileNotFoundError("claude")

    monkeypatch.setattr(agent_module.subprocess, "run", raise_fnf)

    result = agent_module.run_agent_reverse(
        Path("x.apk"), _sample(), StaticResult(), DEFAULT_TASKS, max_retries=1,
    )

    assert result.agent.get("validation_failed") is True


def test_load_tasks_default():
    assert load_tasks(None) == DEFAULT_TASKS


def test_load_tasks_invalid_config_uses_defaults(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{ not valid json")
    assert load_tasks(bad) == DEFAULT_TASKS

    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"tasks": [{"id": 1}]}')  # non-str id → filtered out
    assert load_tasks(wrong) == DEFAULT_TASKS
