"""Unified application config: default tool paths + scan options.

``load_config`` reads a JSON file (default ``~/.config/antiapx/config.json``);
a missing file or any parse error degrades to the built-in defaults (never
raises), and only known keys are applied so the file stays forward-compatible.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "antiapx" / "config.json"


@dataclass
class AppConfig:
    claude: str = "claude"
    dexpose: str = "dexpose"
    clamav: str = "clamscan"
    tshark: str = "tshark"
    adb: str = "adb"
    emulator: str = "emulator"
    avd: str | None = None
    geoip: str | None = None
    db: str = "reports.db"
    out: str = "reports"
    duration: int = 180
    pool: int = 1


_STR_KEYS = (
    "claude", "dexpose", "clamav", "tshark", "adb", "emulator",
    "avd", "geoip", "db", "out",
)
_INT_KEYS = ("duration", "pool")


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load the app config; defaults on any failure (never raises)."""
    cfg = AppConfig()
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError, ValueError):
        return cfg
    if not isinstance(data, dict):
        return cfg
    for key in _STR_KEYS:
        if isinstance(data.get(key), str):
            setattr(cfg, key, data[key])
    for key in _INT_KEYS:
        if isinstance(data.get(key), int):
            setattr(cfg, key, data[key])
    return cfg
