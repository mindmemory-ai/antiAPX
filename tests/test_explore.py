"""Tests for agent-driven UI exploration (design doc §5)."""

from pathlib import Path

from antiapx.dynamic import explore as explore_module
from antiapx.dynamic.explore import (
    Action,
    ClaudeDecider,
    RuleBasedDecider,
    UIElement,
    UIState,
    _parse_action,
    _parse_bounds,
    _parse_hierarchy,
    network_signals,
)

SAMPLE_PCAP = Path(__file__).parent / "fixtures" / "sample.pcap"

SAMPLE_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="Login" resource-id="com.app:id/login" class="android.widget.Button"
        package="com.app" clickable="true" bounds="[0,0][100,50]" />
  <node index="1" text="Welcome" resource-id="" class="android.widget.TextView"
        package="com.app" clickable="false" bounds="[0,50][100,100]" />
</hierarchy>"""


def test_parse_bounds():
    assert _parse_bounds("[0,0][100,200]") == (0, 0, 100, 200)
    assert _parse_bounds("[10,20][300,400]") == (10, 20, 300, 400)
    assert _parse_bounds("garbage") == (0, 0, 0, 0)


def test_parse_hierarchy():
    elements = _parse_hierarchy(SAMPLE_XML)

    assert len(elements) == 2
    login = elements[0]
    assert login.text == "Login"
    assert login.resource_id == "com.app:id/login"
    assert login.clickable is True
    assert login.center == (50, 25)


def test_ui_state_clickable_and_summary():
    state = UIState(elements=_parse_hierarchy(SAMPLE_XML))

    assert [e.text for e in state.clickable] == ["Login"]
    assert "Login @ (50, 25)" in state.summary()


def test_rule_based_decider_taps_in_order_then_done():
    decider = RuleBasedDecider()
    state = UIState(elements=[
        UIElement(text="A", clickable=True, bounds=(0, 0, 100, 100)),
        UIElement(text="B", clickable=True, bounds=(0, 100, 100, 200)),
    ])

    first = decider(state, [], [])
    assert (first.kind, first.x, first.y) == ("tap", 50, 50)

    second = decider(state, [state], [])
    assert (second.kind, second.x, second.y) == ("tap", 50, 150)

    # Once every element is clicked, it backs out (up to MAX_BACK) then stops.
    assert decider(state, [state, state], []).kind == "back"
    assert decider(state, [state, state, state], []).kind == "back"
    assert decider(state, [state, state, state, state], []).kind == "back"
    assert decider(state, [state] * 5, []).kind == "done"


def test_parse_action_json():
    assert _parse_action('{"kind": "tap", "x": 10, "y": 20}') == Action(
        kind="tap", x=10, y=20
    )
    assert _parse_action('```json\n{"kind": "text", "text": "hi"}\n```') == Action(
        kind="text", text="hi"
    )
    assert _parse_action('{"kind": "back"}') == Action(kind="back")
    assert _parse_action("not json at all") == Action(kind="done")
    assert _parse_action('{"kind": "explode"}') == Action(kind="done")
    # Malformed-but-common LLM outputs must degrade, not raise.
    assert _parse_action('{"kind": "tap", "x": null, "y": 10}') == Action(kind="done")
    assert _parse_action('[1, 2, 3]') == Action(kind="done")
    assert _parse_action('{"kind": "tap", "x": "abc", "y": 10}') == Action(kind="done")


def test_network_signals():
    # Exercises the fast tshark -T fields path against the real fixture pcap,
    # which carries a DNS query (example.com) and a TLS flow (SNI evil.example.com).
    signals = network_signals(SAMPLE_PCAP)

    assert signals is not None
    assert "domain:example.com" in signals
    assert "domain:evil.example.com" in signals


def test_explore_loop_stops_on_done(monkeypatch):
    state = UIState()
    calls = []

    monkeypatch.setattr(explore_module, "observe", lambda adb: state)
    monkeypatch.setattr(explore_module, "execute", lambda adb, a: calls.append("execute"))

    actions = explore_module.explore(
        "adb", lambda s, h, r: Action(kind="done"), max_steps=10
    )

    assert actions == [Action(kind="done")]
    assert calls == []  # stopped on done, no execute


def test_explore_loop_runs_until_budget(monkeypatch):
    state = UIState()

    monkeypatch.setattr(explore_module, "observe", lambda adb: state)
    monkeypatch.setattr(explore_module, "execute", lambda adb, a: None)

    actions = explore_module.explore(
        "adb", lambda s, h, r: Action(kind="tap", x=1, y=2),
        max_steps=3, settle_sec=0.0,
    )

    assert len(actions) == 3
    assert all(a.kind == "tap" for a in actions)


def test_explore_loop_computes_reward(monkeypatch):
    state = UIState()
    monkeypatch.setattr(explore_module, "observe", lambda adb: state)
    monkeypatch.setattr(explore_module, "execute", lambda adb, a: None)

    seq = [set(), {"domain:x.com"}]

    def fake_signals(pcap):
        return seq.pop(0) if seq else {"domain:x.com"}

    monkeypatch.setattr(explore_module, "network_signals", fake_signals)

    rewards = []

    def decider(s, h, r):
        rewards.append(list(r))
        return Action(kind="done") if h else Action(kind="tap", x=0, y=0)

    explore_module.explore(
        "adb", decider, max_steps=5, settle_sec=0.0, pcap_path="x.pcap"
    )

    # First decision has no reward yet; the second sees the newly-triggered signal.
    assert rewards[0] == []
    assert rewards[1] == ["domain:x.com"]


def test_explore_stops_when_app_exits(monkeypatch):
    state = UIState()
    monkeypatch.setattr(explore_module, "observe", lambda adb: state)
    monkeypatch.setattr(explore_module, "execute", lambda adb, a: None)

    checks = {"n": 0}

    def is_alive():
        checks["n"] += 1
        return checks["n"] < 3  # alive twice, then reports the app died

    actions = explore_module.explore(
        "adb", lambda s, h, r: Action(kind="tap", x=0, y=0),
        max_steps=10, settle_sec=0.0, is_alive=is_alive,
    )

    assert len(actions) == 2  # stopped early once the app died


def test_claude_decider_builds_prompt():
    decider = ClaudeDecider()
    state = UIState(elements=[UIElement(text="Login", clickable=True, bounds=(0, 0, 100, 100))])

    prompt = decider._build_prompt(state, [UIState(), UIState()], ["domain:evil.com"])

    assert "Login @ (50, 50)" in prompt
    assert "Steps taken so far: 2" in prompt
    assert "domain:evil.com" in prompt
    assert '"kind": "tap"' in prompt
