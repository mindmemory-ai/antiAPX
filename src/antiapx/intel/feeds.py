"""Threat-intel feed ingestion for antiAPX.

Feed formats (URLhaus CSV / AlienVault OTX JSON / AbuseIPDB JSON lines) are
parsed by pure, network-free functions so tests can exercise them directly.
``ingest_feed`` wires fetch -> parse -> ``ReputationDB.add_many`` (one
transaction per feed) and returns the number of rows newly inserted; re-adds
of an existing ``(type, value, source)`` are updates, not additions.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import urllib.request
from typing import Callable
from urllib.parse import urlsplit

from .repo import ReputationDB

VERDICT_MALICIOUS = "malicious"

# Public feed endpoints. AbuseIPDB's blacklist requires an API key header, which
# the plain ``fetch(url) -> str`` signature cannot send; callers needing it pass
# an authenticated ``fetch``.
FEED_URLS = {
    "urlhaus": "https://urlhaus.abuse.ch/downloads/csv_online/",
    "otx": "https://otx.alienvault.com/api/v1/indicators/export",
    "abuseipdb": "https://api.abuseipdb.com/api/v2/blacklist",
    "sslbl": "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
}


def _default_fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _classify_host(host: str) -> str:
    """Return ``"ip"`` for an IP-literal host, ``"domain"`` otherwise."""
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        return "domain"


def _host_from_url(url: str) -> str:
    """Extract a bare hostname from a URL, tolerating missing/obfuscated schemes."""
    cleaned = url.strip().replace("hxxp://", "http://").replace("hxxps://", "https://")
    if "://" not in cleaned:
        cleaned = "http://" + cleaned
    host = urlsplit(cleaned).hostname
    return host or ""


def parse_urlhaus(csv_text: str) -> list[tuple[str, str, str]]:
    """Parse URLhaus ``csv_online`` into ``(type, value, verdict)`` tuples.

    Each ``url`` column yields its host: IP-literal hosts become ``("ip", ...)``
    and everything else ``("domain", ...)``.
    """
    lines = [
        line
        for line in csv_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    rows: list[tuple[str, str, str]] = []
    for record in csv.DictReader(io.StringIO("\n".join(lines))):
        url = (record.get("url") or "").strip()
        host = _host_from_url(url)
        if not host:
            continue
        rows.append((_classify_host(host), host, VERDICT_MALICIOUS))
    return rows


def parse_otx(json_text: str) -> list[tuple[str, str, str]]:
    """Parse AlienVault OTX indicator export into ``(type, value, verdict)``.

    Accepts either a JSON list of ``{"type", "indicator"}`` objects or an
    object with a ``results`` list. IPv4/IPv6 map to ``"ip"``, domain/hostname
    to ``"domain"``, URL types yield their host; non-network types are skipped.
    """
    try:
        payload = json.loads(json_text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = payload.get("results", [])
    else:
        return []
    if not isinstance(items, list):
        return []

    rows: list[tuple[str, str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type", "")).lower()
        value = str(item.get("indicator", "")).strip()
        if not value:
            continue
        if kind in {"ipv4", "ipv6", "ip"}:
            rows.append(("ip", value, VERDICT_MALICIOUS))
        elif kind in {"domain", "hostname"}:
            rows.append(("domain", value, VERDICT_MALICIOUS))
        elif kind == "url":
            host = _host_from_url(value)
            if host:
                rows.append((_classify_host(host), host, VERDICT_MALICIOUS))
    return rows


def parse_abuseipdb(text: str) -> list[tuple[str, str, str]]:
    """Parse AbuseIPDB JSON lines into ``("ip", ip, "malicious")`` tuples.

    Each non-empty line is one JSON object; ``ipAddress`` is the indicator.
    An object that instead carries a ``data`` list is also accepted.
    """
    rows: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        if "ipAddress" in obj and obj["ipAddress"]:
            rows.append(("ip", str(obj["ipAddress"]).strip(), VERDICT_MALICIOUS))
        elif isinstance(obj.get("data"), list):
            for entry in obj["data"]:
                if not isinstance(entry, dict):
                    continue
                ip = str(entry.get("ipAddress", "")).strip()
                if ip:
                    rows.append(("ip", ip, VERDICT_MALICIOUS))
    return rows


def parse_sslbl_ja3(csv_text: str) -> list[tuple[str, str, str]]:
    """Parse the abuse.ch SSLBL JA3 blacklist into ``("ja3", md5, "malicious")``.

    The SSLBL CSV uses ``#``-prefixed comment lines (including the header
    ``# ja3_md5,Firstseen,Lastseen,Listingreason``), so the header is supplied
    explicitly. Only the fingerprint is kept (the listing reason is not stored).
    """
    lines = [
        line
        for line in csv_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    rows: list[tuple[str, str, str]] = []
    for record in csv.DictReader(
        io.StringIO("\n".join(lines)),
        fieldnames=["ja3_md5", "Firstseen", "Lastseen", "Listingreason"],
    ):
        ja3 = (record.get("ja3_md5") or "").strip()
        if ja3:
            rows.append(("ja3", ja3, VERDICT_MALICIOUS))
    return rows


_PARSERS = {
    "urlhaus": parse_urlhaus,
    "otx": parse_otx,
    "abuseipdb": parse_abuseipdb,
    "sslbl": parse_sslbl_ja3,
}


def ingest_feed(
    source: str, db: ReputationDB, *, fetch: Callable[[str], str] = _default_fetch
) -> int:
    """Fetch, parse and store one feed; return the number of rows newly added."""
    if source not in _PARSERS:
        raise ValueError(f"unknown intel source: {source!r}")
    parsed = _PARSERS[source](fetch(FEED_URLS[source]))
    return db.add_many((type_, value, source, verdict) for type_, value, verdict in parsed)
