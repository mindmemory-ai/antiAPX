"""Local SQLite reputation store for antiAPX.

This is the backend that the pre-filter gate (Task 5) and the analysis engine
(Task 8) query. It deliberately returns plain dict rows rather than the
``IntelMatch`` dataclass so it stays standalone and has no dependency on the
shared model module.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Callable

_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    type TEXT,
    value TEXT,
    source TEXT,
    verdict TEXT,
    first_seen_ts REAL,
    UNIQUE(type, value, source)
)
"""


class ReputationDB:
    """A thin wrapper over a SQLite table of threat indicators.

    Rows are unique on ``(type, value, source)``; ``add`` is an upsert that
    refreshes the verdict on re-add but never rewrites ``first_seen_ts``.
    """

    def __init__(
        self, db_path: str | Path, *, now: Callable[[], float] = time.time
    ) -> None:
        self._now = now
        self._conn = sqlite3.connect(str(db_path))
        self._conn.execute(_SCHEMA)
        self._conn.commit()

    def lookup(self, type: str, value: str) -> list[dict]:
        """Return all rows matching ``type``/``value`` as dicts, else ``[]``."""
        cur = self._conn.execute(
            "SELECT value, source, type, verdict FROM indicators "
            "WHERE type = ? AND value = ? ORDER BY source",
            (type, value),
        )
        return [
            {
                "indicator": row[0],
                "source": row[1],
                "type": row[2],
                "verdict": row[3],
            }
            for row in cur.fetchall()
        ]

    def add(self, type: str, value: str, source: str, verdict: str) -> None:
        """Upsert one indicator row; ``first_seen_ts`` is set only on insert."""
        self.add_many([(type, value, source, verdict)])

    def add_many(self, rows: Iterable[tuple[str, str, str, str]]) -> int:
        """Upsert many ``(type, value, source, verdict)`` rows in one transaction.

        Returns the number of rows newly inserted. Existing rows get their
        verdict refreshed but keep their original ``first_seen_ts``. A single
        commit (one fsync) covers the whole batch, and the insert/update is
        atomic per transaction rather than per row.
        """
        ts = self._now()
        inserted = 0
        try:
            for type_, value, source, verdict in rows:
                before = self._conn.total_changes
                self._conn.execute(
                    "INSERT OR IGNORE INTO indicators "
                    "(type, value, source, verdict, first_seen_ts) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (type_, value, source, verdict, ts),
                )
                if self._conn.total_changes > before:
                    inserted += 1
                else:
                    self._conn.execute(
                        "UPDATE indicators SET verdict = ? "
                        "WHERE type = ? AND value = ? AND source = ?",
                        (verdict, type_, value, source),
                    )
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        return inserted

    def first_seen_days(self, type: str, value: str) -> int | None:
        """Whole days since the indicator was first seen, or ``None`` if absent."""
        cur = self._conn.execute(
            "SELECT MIN(first_seen_ts) FROM indicators WHERE type = ? AND value = ?",
            (type, value),
        )
        first_seen_ts = cur.fetchone()[0]
        if first_seen_ts is None:
            return None
        return int((self._now() - first_seen_ts) / 86400)
