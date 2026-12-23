"""Tests for the traffic-intelligence library (intel/library.py)."""

import sqlite3

from antiapx.intel.library import build_library, export_library, list_library


def _seed_sample_indicators(db_path, rows):
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE sample_indicators "
                 "(sample_sha256 TEXT, type TEXT, value TEXT)")
    conn.executemany("INSERT INTO sample_indicators VALUES (?, ?, ?)", rows)
    conn.commit()
    conn.close()


def _seed_indicators(db_path, rows):
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE indicators "
                 "(type TEXT, value TEXT, source TEXT, verdict TEXT, first_seen_ts REAL)")
    conn.executemany(
        "INSERT INTO indicators (type, value, source, verdict) VALUES (?, ?, ?, ?)", rows
    )
    conn.commit()
    conn.close()


def test_build_library_classifies(tmp_path):
    db = str(tmp_path / "r.db")
    _seed_sample_indicators(db, [
        ("s1", "domain", "shared.com"),
        ("s2", "domain", "shared.com"),
        ("s1", "domain", "only-once.com"),
        ("s1", "domain", "evil.com"),
        ("s1", "ip", "1.2.3.4"),
        ("s2", "ip", "1.2.3.4"),
    ])
    _seed_indicators(db, [("domain", "evil.com", "urlhaus", "malicious")])

    n = build_library(db)

    rows = {r["value"]: r for r in list_library(db)}
    assert n == 4
    assert rows["shared.com"]["verdict"] == "candidate"
    assert rows["shared.com"]["sample_count"] == 2
    assert rows["only-once.com"]["verdict"] == "observed"
    assert rows["evil.com"]["verdict"] == "malicious"
    assert rows["evil.com"]["sources"] == "urlhaus"
    assert rows["1.2.3.4"]["verdict"] == "candidate"


def test_build_library_geoip(tmp_path):
    class FakeGeoIP:
        def country(self, ip):
            return "US" if ip == "1.2.3.4" else None

    db = str(tmp_path / "r.db")
    _seed_sample_indicators(db, [("s1", "ip", "1.2.3.4")])

    build_library(db, geoip=FakeGeoIP())

    rows = list_library(db)
    assert rows[0]["geoip_country"] == "US"


def test_list_library_filters(tmp_path):
    db = str(tmp_path / "r.db")
    _seed_sample_indicators(db, [
        ("s1", "domain", "a.com"),
        ("s2", "domain", "a.com"),
        ("s1", "ip", "1.2.3.4"),
    ])

    build_library(db)

    domains = list_library(db, type="domain")
    assert len(domains) == 1 and domains[0]["value"] == "a.com"

    candidates = list_library(db, verdict="candidate")
    assert len(candidates) == 1 and candidates[0]["value"] == "a.com"


def test_export_library_hosts(tmp_path):
    db = str(tmp_path / "r.db")
    _seed_sample_indicators(db, [
        ("s1", "domain", "a.com"),
        ("s2", "domain", "a.com"),
        ("s1", "ip", "1.2.3.4"),
        ("s1", "cert", "aabbcc"),
    ])

    build_library(db)

    hosts = export_library(db, format="hosts")
    assert "a.com" in hosts
    assert "1.2.3.4" in hosts
    assert "aabbcc" not in hosts  # certs are not blocklist entries


def test_build_library_benign_allowlist(tmp_path):
    db = str(tmp_path / "r.db")
    _seed_sample_indicators(db, [
        ("s1", "domain", "www.google.com"),
        ("s2", "domain", "www.google.com"),  # appears in 2 samples (would be candidate)
        ("s1", "domain", "a38.baodu2023.com"),
        ("s2", "domain", "a38.baodu2023.com"),  # real candidate
    ])

    build_library(db)

    rows = {r["value"]: r for r in list_library(db)}
    assert rows["www.google.com"]["verdict"] == "benign"  # SDK domain filtered
    assert rows["a38.baodu2023.com"]["verdict"] == "candidate"


def test_load_allowlist(tmp_path):
    from antiapx.intel.benign import load_allowlist
    p = tmp_path / "allow.txt"
    p.write_text("# comment\ncustomsdk.com\n\nanalytics.io\n")
    assert load_allowlist(p) == {"customsdk.com", "analytics.io"}
    assert load_allowlist(tmp_path / "nope.txt") is None
