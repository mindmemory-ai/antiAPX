"""ClamAV scanning: shell out to ``clamscan`` and parse detected signatures.

``scan_clamav`` runs ``clamscan --no-summary <apk>`` and maps each ``FOUND``
line (``<path>: <signature> FOUND``) to a :class:`~antiapx.model.ClamavFinding`,
deriving a coarse malware family from the signature name. Every failure mode
degradates to an empty list (missing binary, non-zero exit, no detections).
"""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path

from antiapx.model import ClamavFinding

logger = logging.getLogger(__name__)


def _family(signature: str) -> str:
    """Coarse malware family from a ClamAV signature name.

    Drops a trailing numeric/hex variant segment (e.g. ``...GinMaster.6b4c8``
    -> ``...GinMaster``). Falls back to the full signature otherwise.
    """
    parts = signature.split(".")
    if len(parts) >= 2 and parts[-1]:
        last = parts[-1]
        if last.isdigit() or all(c in "0123456789abcdefABCDEF" for c in last):
            return ".".join(parts[:-1])
    return signature


def scan_clamav(apk_path: str | Path, clamscan_bin: str = "clamscan") -> list[ClamavFinding]:
    """Return the ClamAV detections for ``apk_path`` (empty list on any failure)."""
    try:
        proc = subprocess.run(
            [clamscan_bin, "--no-summary", str(apk_path)],
            capture_output=True, text=True, errors="replace", timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("clamav scan skipped for %s: %s", apk_path, exc)
        return []

    findings: list[ClamavFinding] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line.endswith("FOUND"):
            continue
        body = line[: -len(" FOUND")].strip()
        if ": " in body:
            file_part, signature = body.split(": ", 1)
        else:
            file_part, signature = "", body
        signature = signature.strip()
        if not signature:
            continue
        findings.append(
            ClamavFinding(
                signature=signature,
                family=_family(signature),
                file=file_part,
            )
        )
    return findings
