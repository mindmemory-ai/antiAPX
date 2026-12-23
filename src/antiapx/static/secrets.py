"""Dexpose secret scanning: shell out to the ``dexpose`` binary, parse findings.

``scan_secrets`` runs ``dexpose -f json <apk>`` and maps its output rows
(``{"apk", "source", "pattern", "match"}``) to
:class:`~antiapx.model.SecretFinding`. Every failure mode degrades to an empty
list — a missing binary, a non-zero exit, malformed JSON, or a malformed row
must never raise (Review Focus, spec "降级优先").
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

from antiapx.model import SecretFinding

logger = logging.getLogger(__name__)


def _mask(secret: str) -> str:
    """Mask a secret for display: ``***`` if short, else first 3 + ``…`` + last 4."""
    if len(secret) <= 8:
        return "***"
    return secret[:3] + "…" + secret[-4:]


def scan_secrets(apk_path: str | Path, dexpose_bin: str = "dexpose") -> list[SecretFinding]:
    """Return the hardcoded secrets ``dexpose`` finds in ``apk_path``, else ``[]``."""
    try:
        proc = subprocess.run(
            [dexpose_bin, "-f", "json", str(apk_path)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("dexpose scan skipped for %s: %s", apk_path, exc)
        return []

    # dexpose exits 1 to signal "findings present" (CI-friendly), so only a
    # return code outside (0, 1) is a real error.
    if proc.returncode not in (0, 1):
        logger.warning(
            "dexpose scan failed for %s (exit %s)", apk_path, proc.returncode
        )
        return []

    try:
        rows = json.loads(proc.stdout)
    except json.JSONDecodeError:
        logger.warning("dexpose returned non-JSON for %s", apk_path)
        return []

    if not isinstance(rows, list):
        return []

    findings: list[SecretFinding] = []
    for row in rows:
        try:
            secret = row.get("match", "")
            if not secret:
                continue
            findings.append(
                SecretFinding(
                    rule=row.get("pattern", ""),
                    secret=secret,
                    secret_masked=_mask(secret),
                    file=row.get("source", ""),
                )
            )
        except (AttributeError, TypeError):
            # A non-dict row (e.g. a bare string) — skip it.
            continue
    return findings
