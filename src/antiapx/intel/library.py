"""Traffic-intelligence library.

``build_library`` aggregates the per-sample ``sample_indicators`` into a single
queryable ``library`` table, cross-referencing the reputation DB for known-bad
verdicts and enriching IPs with a GeoIP country. Each indicator is classified:

- ``malicious`` — flagged by a threat feed (URLhaus / OTX / AbuseIPDB / SSLBL …).
- ``candidate`` — not in any feed, but seen in >= ``min_samples`` samples (a new
  IOC worth triaging).
- ``observed`` — everything else (a single self-grown sighting).
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

from antiapx.intel.benign import BENIGN_DOMAINS, is_benign

_SCHEMA = """
CREATE TABLE IF NOT EXISTS library (
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    verdict TEXT NOT NULL,
    sources TEXT DEFAULT '',
    sample_count INTEGER DEFAULT 0,
    geoip_country TEXT DEFAULT '',
    agent_verdict TEXT DEFAULT '',
    PRIMARY KEY (type, value)
)
"""


def build_library(db_path, intel_path=None, geoip=None, min_samples=2, allowlist=None) -> int:
    """Aggregate indicators into the ``library`` table; return rows written.

    ``db_path`` holds ``sample_indicators`` (and receives the ``library`` table);
    ``intel_path`` (default ``db_path``) holds the reputation ``indicators``.
    ``allowlist`` is a set of extra benign domains merged with ``BENIGN_DOMAINS``.
    """
    db_path = str(db_path)
    intel_path = str(intel_path) if intel_path else db_path
    benign = set(BENIGN_DOMAINS)
    if allowlist:
        benign |= allowlist

    conn = sqlite3.connect(db_path)
    try:
        try:
            sample_counts = {
                (t, v): n
                for t, v, n in conn.execute(
                    "SELECT type, value, COUNT(DISTINCT sample_sha256) "
                    "FROM sample_indicators GROUP BY type, value"
                )
            }
        except sqlite3.OperationalError:
            sample_counts = {}
    finally:
        conn.close()

    malicious: dict[tuple, set] = {}
    ic = sqlite3.connect(intel_path)
    try:
        try:
            for t, v, source in ic.execute(
                "SELECT type, value, source FROM indicators WHERE verdict != 'observed'"
            ):
                malicious.setdefault((t, v), set()).add(source)
        except sqlite3.OperationalError:
            pass
    finally:
        ic.close()

    rows = []
    for (type_, value), count in sample_counts.items():
        sources = sorted(malicious.get((type_, value), set()))
        if sources:
            verdict = "malicious"
        elif type_ == "domain" and is_benign(value, benign):
            verdict = "benign"
        elif count >= min_samples:
            verdict = "candidate"
        else:
            verdict = "observed"
        country = ""
        if type_ == "ip" and geoip is not None:
            country = geoip.country(value) or ""
        rows.append((type_, value, verdict, ",".join(sources), count, country))

    conn = sqlite3.connect(db_path)
    try:
        conn.execute(_SCHEMA)
        conn.executemany(
            "INSERT OR REPLACE INTO library "
            "(type, value, verdict, sources, sample_count, geoip_country) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
        return len(rows)
    finally:
        conn.close()


def list_library(db_path, *, type=None, verdict=None, min_samples=0) -> list[dict]:
    """Query the ``library`` table (most-seen first)."""
    cols = ["type", "value", "verdict", "sources", "sample_count", "geoip_country"]
    conn = sqlite3.connect(str(db_path))
    try:
        existing = {r[1] for r in conn.execute("PRAGMA table_info(library)")}
    except sqlite3.OperationalError:
        return []
    if "agent_verdict" in existing:
        cols.append("agent_verdict")

    q = f"SELECT {', '.join(cols)} FROM library WHERE sample_count >= ?"
    args: list = [min_samples]
    if type:
        q += " AND type = ?"
        args.append(type)
    if verdict:
        q += " AND verdict = ?"
        args.append(verdict)
    q += " ORDER BY sample_count DESC, value"
    try:
        return [dict(zip(cols, row)) for row in conn.execute(q, args)]
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()


def export_library(db_path, *, format="hosts", type=None, verdict=None) -> str:
    """Export the library in ``hosts`` (blocklist), ``json`` or ``csv`` format."""
    rows = list_library(db_path, type=type, verdict=verdict)
    if format == "hosts":
        return "\n".join(
            r["value"] for r in rows if r["type"] in ("domain", "ip")
        )
    if format == "json":
        return json.dumps(rows, indent=2)
    if format == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=["type", "value", "verdict", "sources",
                        "sample_count", "geoip_country"],
        )
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue()
    raise ValueError(f"unknown export format: {format!r}")
