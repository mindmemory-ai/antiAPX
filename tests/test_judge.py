"""Tests for agent-assisted domain triage (intel/judge.py)."""

import sqlite3

from antiapx.intel import judge


def _seed_library(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE library (type TEXT, value TEXT, verdict TEXT, "
        "sources TEXT DEFAULT '', sample_count INTEGER DEFAULT 0, "
        "geoip_country TEXT DEFAULT '', agent_verdict TEXT DEFAULT '', "
        "PRIMARY KEY (type, value))"
    )
    conn.executemany(
        "INSERT INTO library (type, value, verdict, sample_count) VALUES (?,?,?,?)",
        [("domain", "a38.baodu2023.com", "candidate", 2),
         ("domain", "evil-c2.com", "candidate", 3)],
    )
    conn.commit()
    conn.close()


def test_parse_judgments():
    data = {"judgments": [
        {"domain": "a38.baodu2023.com", "verdict": "malicious", "reason": "c2"},
        {"domain": "evil-c2.com", "verdict": "benign"},
        {"domain": "x.com", "verdict": "garbage"},  # invalid verdict skipped
        "not-a-dict",
    ]}

    assert judge._parse_judgments(data) == {
        "a38.baodu2023.com": "malicious",
        "evil-c2.com": "benign",
    }


def test_judge_domains_updates_library(tmp_path, monkeypatch):
    db = str(tmp_path / "r.db")
    _seed_library(db)

    monkeypatch.setattr(
        judge, "_run_claude",
        lambda c, p, t: '{"judgments": ['
                         '{"domain": "a38.baodu2023.com", "verdict": "malicious", "reason": "c2"}, '
                         '{"domain": "evil-c2.com", "verdict": "unknown"}]}',
    )

    n = judge.judge_domains(db)

    assert n == 2
    conn = sqlite3.connect(db)
    rows = dict(conn.execute(
        "SELECT value, agent_verdict FROM library WHERE type='domain'"
    ))
    assert rows["a38.baodu2023.com"] == "malicious"
    assert rows["evil-c2.com"] == "unknown"
    conn.close()


def test_judge_domains_unparsable_returns_zero(tmp_path, monkeypatch):
    db = str(tmp_path / "r.db")
    _seed_library(db)

    monkeypatch.setattr(judge, "_run_claude", lambda c, p, t: "not json at all")

    assert judge.judge_domains(db) == 0
