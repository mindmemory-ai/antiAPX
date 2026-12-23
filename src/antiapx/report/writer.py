"""Report writer and SQLite index for antiAPX.

``write_report`` serializes a fully-populated ``Report`` to a
``<sha256>.json`` file. ``index_report`` upserts a lightweight summary row
(``sha256``, ``tier``, ``score``) into a SQLite ``reports`` table so reports
can be queried without deserializing the full JSON.
"""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from pathlib import Path

from antiapx.model import Report

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    sha256 TEXT PRIMARY KEY,
    tier TEXT NOT NULL,
    score REAL NOT NULL
)
"""

_INDICATOR_SCHEMA = """
CREATE TABLE IF NOT EXISTS sample_indicators (
    sample_sha256 TEXT,
    type TEXT,
    value TEXT,
    UNIQUE(sample_sha256, type, value)
)
"""


def _indicators(report: Report) -> list[tuple[str, str]]:
    """(type, value) indicator pairs to index for a sample (deduped)."""
    pairs: dict[tuple[str, str], None] = {}
    for d in report.static.domains:
        if d:
            pairs[("domain", d)] = None
    for cert in report.static.embedded_certs:
        if cert.sha256_fp:
            pairs[("cert", cert.sha256_fp)] = None
    for f in report.dynamic.flows:
        if f.domain:
            pairs[("domain", f.domain)] = None
        if f.proto != "dns":
            pairs[("ip", f.dst_ip)] = None
        if f.tls is not None and f.tls.ja3:
            pairs[("ja3", f.tls.ja3)] = None
        if f.tls is not None and f.tls.ja4:
            pairs[("ja4", f.tls.ja4)] = None
    return list(pairs)


def write_report(report: Report, out_dir: Path) -> Path:
    """Write ``report`` as pretty-printed JSON to ``<out_dir>/<sha256>.json``.

    ``out_dir`` is created (including parents) if missing. Returns the written
    file path.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{report.sample.sha256}.json"
    path.write_text(json.dumps(dataclasses.asdict(report), indent=2))
    return path


def index_report(report: Report, db_path: str | Path) -> None:
    """Upsert ``report`` into the ``reports`` table keyed by ``sha256``.

    Creates the table (and the SQLite database file) on first use. Re-indexing
    the same ``sha256`` updates the ``tier``/``score`` columns in place.
    """
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(_SCHEMA)
        conn.execute(
            "INSERT INTO reports (sha256, tier, score) VALUES (?, ?, ?) "
            "ON CONFLICT(sha256) DO UPDATE SET "
            "tier = excluded.tier, score = excluded.score",
            (report.sample.sha256, report.verdict.tier, report.verdict.score),
        )
        conn.execute(_INDICATOR_SCHEMA)
        conn.executemany(
            "INSERT OR IGNORE INTO sample_indicators (sample_sha256, type, value) "
            "VALUES (?, ?, ?)",
            [(report.sample.sha256, t, v) for t, v in _indicators(report)],
        )
        conn.commit()
    finally:
        conn.close()
