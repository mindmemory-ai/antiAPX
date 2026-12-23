"""Static pre-filter gate: decide whether a sample is worth dynamic analysis.

``should_run_dynamic`` applies the spec §5.4 conditions. If *any* condition
holds the sample is queued for the emulator; otherwise it stops at static
analysis (``dynamic.ran=false``).
"""

from __future__ import annotations

from antiapx.intel.repo import ReputationDB
from antiapx.model import StaticResult

# Many unique domains is a DGA heuristic (spec §5.5 ``many_unique_domains``).
DGA_DOMAIN_THRESHOLD = 10


def should_run_dynamic(
    static: StaticResult, db: ReputationDB, apkid: dict | None = None
) -> bool:
    """Return True if any pre-filter condition holds, else False."""
    # 1. Intel hit: any hardcoded domain matches the local reputation store
    #    (ignoring self-growth "observed" records, which aren't known-bad).
    if any(
        row
        for d in static.domains
        for row in db.lookup("domain", d)
        if row.get("verdict") != "observed"
    ):
        return True

    # 2. Suspicious network indicators: unusual port or DoH endpoint.
    if "unusual_port" in static.suspicious_indicators:
        return True
    if "doh_endpoint" in static.suspicious_indicators:
        return True

    # 2b. Hardcoded secrets: worth a dynamic look (does the app use that key?).
    if static.secrets:
        return True

    # 3. Many unique hardcoded domains (worth a dynamic look).
    if len(static.domains) >= DGA_DOMAIN_THRESHOLD:
        return True

    # 4. INTERNET permission plus a packed binary (apkid detected a packer).
    if "INTERNET" in static.permissions and apkid:
        return True

    return False
