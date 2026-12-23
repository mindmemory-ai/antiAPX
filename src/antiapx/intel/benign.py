"""Known-benign (SDK/CDN/infra) domain allowlist for the traffic library.

``is_benign`` matches a domain against an allowlist by exact name or by
subdomain suffix (``foo.google.com`` matches ``google.com``; ``evil-google.com``
does not). ``load_allowlist`` reads extra entries from a plain-text file (one
domain per line, ``#`` comments) — missing files degrade to ``None``.
"""

from __future__ import annotations

from pathlib import Path

# Common ad / analytics / push / CDN domains present in almost every APK. These
# are high-prevalence but not malware C2, so they should not surface as
# "candidate" IOCs.
BENIGN_DOMAINS: set[str] = {
    # Google
    "google.com", "gstatic.com", "googleapis.com", "googleadservices.com",
    "googlesyndication.com", "doubleclick.net", "googletagmanager.com",
    "googletagservices.com", "googleusercontent.com", "firebaseio.com",
    "firebaseinstallations.googleapis.com", "google-analytics.com",
    # Tencent / QQ
    "qq.com", "qpic.cn", "gtimg.cn", "myqcloud.com", "tencent.com",
    "tencent-cloud.net",
    # Meta
    "facebook.com", "fbcdn.net", "instagram.com",
    # Ad / analytics SDKs
    "unity3d.com", "ironsrc.com", "appsflyer.com", "adjust.com",
    "crashlytics.com", "branch.io", "youtube.com",
    # CDN / infra
    "amazonaws.com", "cloudfront.net", "akamai.net",
    # Android OS endpoints
    "time.android.com", "connectivitycheck.gstatic.com",
}


def load_allowlist(path: str | Path | None) -> set[str] | None:
    """Load extra benign domains from a file; ``None`` on missing/unreadable."""
    if path is None:
        return None
    try:
        text = Path(path).read_text()
    except OSError:
        return None
    return {
        line.strip().lower()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def is_benign(domain: str, allowlist: set[str] | None = None) -> bool:
    """True if ``domain`` matches the allowlist (exact or subdomain suffix)."""
    entries = allowlist if allowlist is not None else BENIGN_DOMAINS
    domain = domain.lower()
    for b in entries:
        if domain == b or domain.endswith("." + b):
            return True
    return False
