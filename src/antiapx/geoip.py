"""Offline GeoIP lookup via a MaxMind DB (`.mmdb`).

``maxminddb`` is imported lazily and the whole feature degrades to ``None`` when
the library or the database is absent, so ``geoip_mismatch`` stays a no-op
instead of blocking the pipeline.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


class GeoIP:
    """Thin wrapper over a MaxMind ``.mmdb`` database."""

    def __init__(self, db_path) -> None:
        try:
            import maxminddb
        except ImportError as exc:  # pragma: no cover - exercised via load_geoip
            raise RuntimeError("maxminddb is required for GeoIP (pip install maxminddb)") from exc
        self._reader = maxminddb.open_database(str(db_path))
        if self._reader is None:
            raise ValueError(f"could not open GeoIP database: {db_path}")

    def country(self, ip: str) -> str | None:
        """Two-letter ISO country code for ``ip``, or None if unknown/invalid."""
        try:
            rec = self._reader.get(ip)
        except Exception:
            return None
        if not isinstance(rec, dict):
            return None
        for key in ("country", "registered_country"):
            entry = rec.get(key)
            if isinstance(entry, dict) and entry.get("iso_code"):
                return entry["iso_code"]
        return None

    def close(self) -> None:
        try:
            self._reader.close()
        except Exception:
            pass


def load_geoip(db_path) -> GeoIP | None:
    """Open a GeoIP database, degrading to None on any error (never raises)."""
    try:
        return GeoIP(db_path)
    except Exception as exc:
        logger.warning("GeoIP disabled: %s", exc)
        return None
