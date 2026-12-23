"""Tests for the threat-intel reputation store and feed ingestion."""

import pytest

from antiapx.intel.feeds import (
    ingest_feed,
    parse_abuseipdb,
    parse_otx,
    parse_sslbl_ja3,
    parse_urlhaus,
)
from antiapx.intel.repo import ReputationDB


def test_repo_add_and_lookup(tmp_path):
    db = ReputationDB(tmp_path / "intel.db")
    db.add("domain", "evil.example.com", "test", "malicious")

    rows = db.lookup("domain", "evil.example.com")

    assert len(rows) == 1
    assert rows[0] == {
        "indicator": "evil.example.com",
        "source": "test",
        "type": "domain",
        "verdict": "malicious",
    }

    assert db.lookup("domain", "clean.example.com") == []


def test_first_seen_days(tmp_path):
    clock = [1_700_000_000.0]
    db = ReputationDB(tmp_path / "intel.db", now=lambda: clock[0])

    assert db.first_seen_days("domain", "absent.example.com") is None

    db.add("domain", "evil.example.com", "test", "malicious")
    assert db.first_seen_days("domain", "evil.example.com") == 0

    clock[0] += 3 * 86400
    assert db.first_seen_days("domain", "evil.example.com") == 3


URLHAUS_CSV = """\
# urlhaus csv_online export
id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2026-12-01 00:00:00","http://evil.example.com/c2/payload","online","2026-12-15 00:00:00","malware_download","exe","https://urlhaus.abuse.ch/browse/1/","reporter"
"2","2026-12-01 00:00:00","http://1.2.3.4/x","online","2026-12-15 00:00:00","malware_download","exe","https://urlhaus.abuse.ch/browse/2/","reporter"
"""


def test_ingest_feed_urlhaus_parses():
    parsed = parse_urlhaus(URLHAUS_CSV)

    assert len(parsed) == 2
    assert ("domain", "evil.example.com", "malicious") in parsed
    assert ("ip", "1.2.3.4", "malicious") in parsed


def test_ingest_feed_urlhaus_stores_and_counts(tmp_path):
    db = ReputationDB(tmp_path / "intel.db")

    def fake_fetch(url: str) -> str:
        return URLHAUS_CSV

    added = ingest_feed("urlhaus", db, fetch=fake_fetch)

    assert added == 2
    assert db.lookup("domain", "evil.example.com")[0]["source"] == "urlhaus"
    assert db.lookup("ip", "1.2.3.4")[0]["verdict"] == "malicious"

    # Re-ingesting the same feed is an update, not an addition.
    assert ingest_feed("urlhaus", db, fetch=fake_fetch) == 0


def test_ingest_feed_unknown_source_raises(tmp_path):
    db = ReputationDB(tmp_path / "intel.db")

    with pytest.raises(ValueError):
        ingest_feed("nope", db, fetch=lambda url: "")


def test_parse_otx_valid():
    payload = (
        '[{"type": "domain", "indicator": "evil.example.com"}, '
        '{"type": "IPv4", "indicator": "1.2.3.4"}, '
        '{"type": "url", "indicator": "http://url.example.com/path"}, '
        '{"type": "md5", "indicator": "d41d8cd98f00b204e9800998ecf8427e"}]'
    )

    assert parse_otx(payload) == [
        ("domain", "evil.example.com", "malicious"),
        ("ip", "1.2.3.4", "malicious"),
        ("domain", "url.example.com", "malicious"),
    ]


def test_parse_otx_malformed_input_does_not_raise():
    assert parse_otx("this is not json") == []
    assert parse_otx('"just a string"') == []
    assert parse_otx("12345") == []
    assert parse_otx('{"results": "nope"}') == []

    # Non-dict entries inside the results list are skipped, valid ones kept.
    assert parse_otx(
        '{"results": [1, "x", null, {"type": "ip", "indicator": "1.2.3.4"}]}'
    ) == [("ip", "1.2.3.4", "malicious")]


def test_parse_abuseipdb_valid():
    text = "\n".join([
        '{"ipAddress": "1.2.3.4"}',
        '{"data": [{"ipAddress": "5.6.7.8"}, {"ipAddress": "9.10.11.12"}]}',
    ])

    assert parse_abuseipdb(text) == [
        ("ip", "1.2.3.4", "malicious"),
        ("ip", "5.6.7.8", "malicious"),
        ("ip", "9.10.11.12", "malicious"),
    ]


def test_parse_abuseipdb_malformed_input_does_not_raise():
    text = "\n".join([
        "not json at all",
        "123",
        '"just a string"',
        "[1, 2, 3]",
        '{"ipAddress": "1.2.3.4"}',
        '{"data": [{"ipAddress": "5.6.7.8"}, "nope", 42, null]}',
    ])

    assert parse_abuseipdb(text) == [
        ("ip", "1.2.3.4", "malicious"),
        ("ip", "5.6.7.8", "malicious"),
    ]


def test_parse_sslbl_ja3():
    csv_text = "\n".join([
        "# abuse.ch SSLBL JA3 blacklist",
        "# ja3_md5,Firstseen,Lastseen,Listingreason",
        "b386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex",
        "8991a387e4cc841740f25d6f5139f92d,2017-07-14 19:02:03,2019-07-28 00:34:38,Adware",
        "  ,  ,  ,",
    ])

    rows = parse_sslbl_ja3(csv_text)

    assert rows == [
        ("ja3", "b386946a5a44d1ddcc843bc75336dfce", "malicious"),
        ("ja3", "8991a387e4cc841740f25d6f5139f92d", "malicious"),
    ]
