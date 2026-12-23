"""Static sample inspection: hashing, package metadata, packer detection.

``inspect_sample`` fills a :class:`~antiapx.model.SampleInfo` with deterministic
file digests/size plus best-effort package/app-label (androguard) and packer
(apkid) lookups. Every optional lookup is wrapped so that a corrupt/non-APK
input, a missing optional dependency (apkid), or any parse failure degrades to
``None``/``{}`` instead of raising.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from antiapx.model import SampleInfo

_CHUNK_SIZE = 1024 * 1024

# apkid rules + scanner are loaded once and reused across samples. Loading the
# rule set takes seconds, so re-loading per sample would dominate the scan.
# v1 processes samples serially, so a plain module-level lazy cache is enough.
_APKID_SCANNER = None


def _apkid_scanner():
    """Return a lazily-loaded, cached apkid ``Scanner`` (or raise on failure)."""
    global _APKID_SCANNER
    if _APKID_SCANNER is None:
        from apkid.apkid import Options, Scanner

        options = Options()
        rules = options.rules_manager.load()
        _APKID_SCANNER = Scanner(rules, options)
    return _APKID_SCANNER


def _file_digests(path: Path) -> tuple[str, str, str]:
    """Return (sha256, sha1, md5) hex digests of the raw file bytes."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK_SIZE), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest()


def _package_info(apk_path: Path) -> tuple[str | None, str | None]:
    """Return (package, app_label) from androguard, or (None, None) on failure."""
    try:
        from androguard.core.apk import APK

        apk = APK(str(apk_path))
        return apk.get_package(), apk.get_app_name()
    except Exception:
        return None, None


def _detect_packer(apk_path: Path) -> dict:
    """Return ``{"packer": name}`` from apkid, or ``{}`` on failure/no match."""
    try:
        results = _apkid_scanner().scan_file(str(apk_path))
        for matches in results.values():
            for match in matches:
                if "packer" in match.tags:
                    return {"packer": match.meta.get("description", match.rule)}
    except Exception:
        return {}
    return {}


def inspect_sample(apk_path: str | Path) -> SampleInfo:
    """Inspect a sample file and populate a :class:`SampleInfo`.

    Hashes and size are always computed from the raw bytes. Package/app-label
    come from androguard and the packer name from apkid; either degrades
    gracefully (``None``/``{}``) on any failure.
    """
    path = Path(apk_path)
    sha256, sha1, md5 = _file_digests(path)
    size = os.path.getsize(path)
    package, app_label = _package_info(path)
    apkid = _detect_packer(path)
    return SampleInfo(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        size=size,
        package=package,
        app_label=app_label,
        apkid=apkid,
    )
