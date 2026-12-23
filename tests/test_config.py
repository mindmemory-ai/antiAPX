"""Tests for the unified app config (config.py)."""

import json

from antiapx.config import load_config


def test_load_config_parses(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({
        "claude": "/custom/claude",
        "db": "x.db",
        "duration": 60,
        "avd": "android_emulator",
    }))

    cfg = load_config(p)

    assert cfg.claude == "/custom/claude"
    assert cfg.db == "x.db"
    assert cfg.duration == 60
    assert cfg.avd == "android_emulator"
    assert cfg.dexpose == "dexpose"  # default preserved
    assert cfg.pool == 1


def test_load_config_missing_and_invalid(tmp_path):
    assert load_config(tmp_path / "nope.json").claude == "claude"

    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert load_config(bad).claude == "claude"


def test_load_config_ignores_unknown_keys(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"claude": "/x", "bogus_key": 123, "claude_num": 42}))

    cfg = load_config(p)

    assert cfg.claude == "/x"  # known str key applied
    assert not hasattr(cfg, "bogus_key")  # unknown ignored
