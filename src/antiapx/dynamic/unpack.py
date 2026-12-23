"""Dynamic dex unpacking via frida-dexdump (optimization #3).

Dumps the dex of a running app through ``frida-dexdump`` (host side) against
the on-device ``frida-server``. Works for unpacked / lightly-packed apps;
heavy commercial packers (DexGuard, 360, …) often resist the dump with
anti-frida tricks, in which case this degrades to an empty result.
"""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path

from antiapx.static.engine import _url_hosts
from antiapx.static.extract import extract_strings

logger = logging.getLogger(__name__)


def dump_dex(
    package: str,
    out_dir: Path,
    *,
    frida_dexdump: str = "frida-dexdump",
    timeout: int = 180,
) -> list[Path]:
    """Dump a running app's dex into ``out_dir`` via frida-dexdump.

    Returns the dumped ``.dex`` paths, or ``[]`` if the tool is missing, the
    device isn't rooted, or the packer resists the dump. Never raises; a stuck
    dump is bounded by ``timeout``.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [frida_dexdump, "-U", "-n", package, "-o", str(out_dir)],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except Exception as exc:
        logger.warning("dex dump failed: %s", exc)
        return []
    return sorted(out_dir.glob("*.dex"))


def extract_dex_indicators(dex_paths: list[Path]) -> tuple[list[str], list[str]]:
    """Extract (urls, domains) from dumped dex files (strings hidden in the packer)."""
    urls: list[str] = []
    domains: list[str] = []
    for path in dex_paths:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        urls.extend(extract_strings(data))
    # de-dupe while preserving order
    seen: set[str] = set()
    deduped: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    return deduped, _url_hosts(deduped)
