"""Static analysis engine: manifest, embedded certs, and network indicators.

``extract_static`` opens an APK with androguard, collects manifest permissions
and components, embedded signing certificates, and runs
:func:`antiapx.static.extract.extract_strings` over the DEX and asset bytes to
populate URLs plus URL-derived domains and heuristic ``suspicious_indicators``.

Every step is defensive: a corrupt/non-APK input returns an empty
:class:`~antiapx.model.StaticResult` and never raises (Review Focus #2).
"""

from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

from antiapx.model import StaticResult, TLSCert
from antiapx.static.clamav import scan_clamav
from antiapx.static.extract import extract_strings
from antiapx.static.secrets import scan_secrets

_PERMISSION_PREFIX = "android.permission."

# Ports considered "normal" by the unusual_port heuristic (spec §5.5).
_NORMAL_PORTS = {80, 443, 8080}

# Known DoH endpoints; any URL whose host matches these (or whose path carries
# ``/dns-query``) is flagged as DNS-over-HTTPS evasion.
_DOH_HOSTS = {
    "dns.google",
    "cloudflare-dns.com",
    "doh.opendns.com",
    "dns.quad9.net",
    "doh.cleanbrowsing.org",
    "doh.mullvad.net",
    "dns.nextdns.io",
    "doh.pub",
    "doh.360.cn",
    "dns.adguard.com",
}

# host:port pairs (host must look host-like: contain a dot, or be localhost).
_HOST_PORT_RE = re.compile(
    r"(?P<host>[A-Za-z0-9.-]+):(?P<port>\d{1,5})(?![0-9])"
)


def _permissions(apk) -> list[str]:
    """Manifest permissions with the ``android.permission.`` prefix stripped."""
    perms = apk.get_permissions() or []
    return [
        p[len(_PERMISSION_PREFIX):] if p.startswith(_PERMISSION_PREFIX) else p
        for p in perms
    ]


def _components(apk) -> dict:
    return {
        "activities": list(apk.get_activities() or []),
        "services": list(apk.get_services() or []),
        "receivers": list(apk.get_receivers() or []),
    }


def _embedded_certs(apk) -> list[TLSCert]:
    """Signing certificates as :class:`TLSCert` (subject/issuer/sha256_fp)."""
    certs: list[TLSCert] = []
    try:
        raw_certs = apk.get_certificates() or []
    except Exception:
        return certs
    for c in raw_certs:
        try:
            subject = getattr(c.subject, "human_friendly", None) or str(c.subject)
            issuer = getattr(c.issuer, "human_friendly", None) or str(c.issuer)
            fp_bytes = getattr(c, "sha256", None)
            if fp_bytes is None:
                fp_bytes = hashlib.sha256(c.dump()).digest()
            sha256_fp = fp_bytes.hex()
            certs.append(
                TLSCert(subject=subject, issuer=issuer, sha256_fp=sha256_fp)
            )
        except Exception:
            continue
    return certs


def _extract_blob(apk) -> bytes:
    """Raw bytes of every DEX and asset entry, concatenated."""
    chunks: list[bytes] = []
    for name in apk.get_files():
        if name.endswith(".dex") or name.startswith("assets/"):
            try:
                data = apk.get_file(name)
                if isinstance(data, bytes):
                    chunks.append(data)
            except Exception:
                continue
    return b"".join(chunks)


def _explicit_ports(text: str) -> list[int]:
    ports: list[int] = []
    for m in _HOST_PORT_RE.finditer(text):
        host = m.group("host")
        if "." in host or host.lower() == "localhost":
            ports.append(int(m.group("port")))
    return ports


def _is_doh_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if host in _DOH_HOSTS:
            return True
        if "/dns-query" in parts.path:
            return True
    except Exception:
        return False
    return False


def _url_hosts(urls: list[str]) -> list[str]:
    """Unique lowercased hosts from a list of URLs, in first-seen order."""
    hosts: list[str] = []
    for u in urls:
        try:
            host = urlsplit(u).hostname
        except Exception:
            continue
        if not host:
            continue
        host = host.lower()
        # Skip format-string placeholders ("http://%s/%s" -> host "%s").
        if "%" in host:
            continue
        if host not in hosts:
            hosts.append(host)
    return hosts


def _suspicious_indicators(text: str, urls: list[str]) -> list[str]:
    indicators: list[str] = []
    if any(_is_doh_url(u) for u in urls):
        indicators.append("doh_endpoint")
    if any(p not in _NORMAL_PORTS for p in _explicit_ports(text)):
        indicators.append("unusual_port")
    return indicators


def extract_static(apk_path: str | Path, dexpose: str = "dexpose", clamav: str = "clamav") -> StaticResult:
    """Extract static network indicators from an APK.

    Returns an empty :class:`StaticResult` for corrupt/non-APK input; never
    raises. ``dexpose`` and ``clamav`` are the paths to the optional dexpose /
    clamscan binaries; when missing, ``scan_secrets`` / ``scan_clamav`` degrade
    to empty lists.
    """
    try:
        from androguard.core.apk import APK

        apk = APK(str(apk_path))

        result = StaticResult(
            permissions=_permissions(apk),
            components=_components(apk),
            embedded_certs=_embedded_certs(apk),
        )

        blob = _extract_blob(apk)
        result.urls = extract_strings(blob)
        # Domains are derived from URL hosts only: standalone "domains" from raw
        # strings are noise (Java identifiers / gTLD collisions). IPs are left
        # empty — version strings are indistinguishable from real IPs statically.
        result.domains = _url_hosts(result.urls)
        result.suspicious_indicators = _suspicious_indicators(
            blob.decode("latin-1"), result.urls
        )
        result.secrets = scan_secrets(apk_path, dexpose_bin=dexpose)
        result.clamav = scan_clamav(apk_path, clamscan_bin=clamav)

        return result
    except Exception as exc:
        logger.warning("static extraction failed for %s: %s", apk_path, exc)
        return StaticResult()
