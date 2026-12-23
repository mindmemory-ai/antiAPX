"""Behavioral heuristic rules (spec §5.5) for the analysis engine.

``apply_rules`` returns at most one :class:`~antiapx.model.RuleTrigger` per
rule that fired, each with human-readable ``evidence``. Weights are pinned by
the plan's Global Constraints (high = 30, medium = 15). The numeric thresholds
for the heuristics are owned here and documented next to each constant.

``geoip_mismatch`` is a deliberate no-op: v1 has no GeoIP database, so the rule
never fires.
"""

from __future__ import annotations

import re
from collections import defaultdict

from antiapx.intel.repo import ReputationDB
from antiapx.model import DynamicResult, RuleTrigger, StaticResult

# Pinned rule weights (Global Constraints): high = 30, medium = 15.
RULE_WEIGHTS: dict[str, int] = {
    "self_signed_cert": 30,
    "newly_observed_cert": 30,
    "beaconing": 30,
    "doh_evasion": 30,
    "clamav_detection": 30,
    "unusual_port": 15,
    "connect_and_teardown": 15,
    "geoip_mismatch": 15,
    "hardcoded_ip": 15,
    "hardcoded_secret": 15,
    "many_unique_domains": 15,
}

# Ports considered "normal" for the ``unusual_port`` heuristic.
NORMAL_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})

# ``newly_observed_cert`` fires when the cert was first seen fewer than this
# many days ago (spec §5.5: "< N 天", default N=30).
NEWLY_OBSERVED_CERT_DAYS = 30

# DGA heuristic: at least this many unique domains seen in dynamic DNS/SNI.
MANY_UNIQUE_DOMAINS_THRESHOLD = 10

# Beaconing: at least this many flows to the same (dst_ip, dst_port) whose
# inter-arrival gaps are all within this fraction of their mean.
BEACONING_MIN_FLOWS = 5
BEACONING_GAP_TOLERANCE = 0.2

# Connect-and-teardown: at least this many flows whose combined payload
# (tx_bytes + rx_bytes) stays under the byte threshold — connect, then hang up.
CONNECT_TEARDOWN_MIN_FLOWS = 10
CONNECT_TEARDOWN_MAX_BYTES = 1024


def _tls_certs(flows) -> list:
    """Server certs of every TLS flow, in order."""
    certs = []
    for f in flows:
        if f.tls is not None and f.tls.server_cert is not None:
            certs.append(f.tls.server_cert)
    return certs


def _self_signed(flows) -> RuleTrigger | None:
    for f in flows:
        cert = f.tls.server_cert if f.tls else None
        if (
            cert is not None
            and cert.sha256_fp
            and cert.issuer == cert.subject
        ):
            return RuleTrigger(
                "self_signed_cert",
                f"TLS certificate {cert.sha256_fp} is self-signed "
                f"(issuer == subject == {cert.subject!r})",
            )
    return None


def _newly_observed(certs, db: ReputationDB) -> RuleTrigger | None:
    for cert in certs:
        days = db.first_seen_days("cert", cert.sha256_fp)
        if days is None or days < NEWLY_OBSERVED_CERT_DAYS:
            ago = "first seen now" if days is None else f"first seen {days} day(s) ago"
            return RuleTrigger(
                "newly_observed_cert",
                f"certificate {cert.sha256_fp} {ago} "
                f"(< {NEWLY_OBSERVED_CERT_DAYS} days)",
            )
    return None


def _beaconing(flows) -> RuleTrigger | None:
    grouped: dict[tuple[str, int], list] = defaultdict(list)
    for f in flows:
        if f.proto == "dns":
            continue  # DNS lookups aren't beacons
        grouped[(f.dst_ip, f.dst_port)].append(f)

    for (dst_ip, dst_port), group in grouped.items():
        if len(group) < BEACONING_MIN_FLOWS:
            continue
        seen = sorted(f.timing.first_seen for f in group)
        gaps = [seen[i + 1] - seen[i] for i in range(len(seen) - 1)]
        if not gaps:
            continue
        mean = sum(gaps) / len(gaps)
        if mean <= 0:
            continue
        if all(
            abs(g - mean) <= BEACONING_GAP_TOLERANCE * mean for g in gaps
        ):
            return RuleTrigger(
                "beaconing",
                f"{len(group)} flows to {dst_ip}:{dst_port} with near-equal "
                f"inter-arrival gaps (mean {mean:.1f}s)",
            )
    return None


def _connect_and_teardown(flows) -> RuleTrigger | None:
    short = [
        f
        for f in flows
        if f.proto != "dns"
        and f.timing.tx_bytes + f.timing.rx_bytes <= CONNECT_TEARDOWN_MAX_BYTES
    ]
    if len(short) >= CONNECT_TEARDOWN_MIN_FLOWS:
        return RuleTrigger(
            "connect_and_teardown",
            f"{len(short)} short connections "
            f"(<= {CONNECT_TEARDOWN_MAX_BYTES} bytes each)",
        )
    return None


def _unusual_port(flows) -> RuleTrigger | None:
    ports = sorted(
        {f.dst_port for f in flows if f.dst_port not in NORMAL_PORTS and f.proto != "dns"}
    )
    if ports:
        return RuleTrigger(
            "unusual_port",
            "flow(s) to non-standard port(s): "
            + ", ".join(str(p) for p in ports),
        )
    return None


def _hardcoded_ip(flows) -> RuleTrigger | None:
    # A non-DNS flow with no SNI/DNS name connected directly to an IP. DNS flows
    # are excluded (a query/answer without a name is not a "direct connection").
    direct = [f for f in flows if f.domain is None and f.proto != "dns"]
    if direct:
        return RuleTrigger(
            "hardcoded_ip",
            "direct-ip flow(s): "
            + ", ".join(f"{f.dst_ip}:{f.dst_port}" for f in direct[:5]),
        )
    return None


def _doh_evasion(static: StaticResult) -> RuleTrigger | None:
    if "doh_endpoint" in static.suspicious_indicators:
        return RuleTrigger(
            "doh_evasion", "DoH endpoint present in static indicators"
        )
    return None


def _hardcoded_secret(static: StaticResult) -> RuleTrigger | None:
    if not static.secrets:
        return None
    rules = sorted({s.rule for s in static.secrets if s.rule})
    return RuleTrigger(
        "hardcoded_secret",
        f"{len(static.secrets)} hardcoded secret(s): " + ", ".join(rules),
    )


def _clamav_detection(static: StaticResult) -> RuleTrigger | None:
    if not static.clamav:
        return None
    families = sorted({c.family for c in static.clamav if c.family})
    return RuleTrigger(
        "clamav_detection",
        f"{len(static.clamav)} ClamAV detection(s): " + ", ".join(families),
    )


def _many_unique_domains(flows) -> RuleTrigger | None:
    # DGA is a runtime behavior: many distinct names resolved at run time, seen
    # in DNS/SNI. Static strings are hardcoded, so they do not count.
    domains = {f.domain for f in flows if f.domain}
    if len(domains) >= MANY_UNIQUE_DOMAINS_THRESHOLD:
        return RuleTrigger(
            "many_unique_domains",
            f"{len(domains)} unique domains "
            f"(>= {MANY_UNIQUE_DOMAINS_THRESHOLD})",
        )
    return None


def _issuer_country(issuer: str) -> str | None:
    """Extract the ``C=XX`` country from an RFC 4514 DN, e.g. ``...,C=US`` -> ``US``."""
    m = re.search(r"(?:^|,)C=([A-Za-z]{2})(?:,|$)", issuer or "")
    return m.group(1).upper() if m else None


def _geoip_mismatch(flows, geoip) -> RuleTrigger | None:
    """Flag a TLS flow whose server-cert issuer country mismatches the server
    IP's GeoIP country.

    Weak first approximation (no WHOIS): global CAs (e.g. Let's Encrypt, C=US)
    issue certs worldwide, so false positives are expected. ``geoip`` is a
    GeoIP-like object with a ``country(ip) -> str | None`` method, or None to
    disable the rule.
    """
    if geoip is None:
        return None
    for f in flows:
        if f.tls is None or f.tls.server_cert is None:
            continue
        issuer_country = _issuer_country(f.tls.server_cert.issuer)
        if not issuer_country:
            continue
        ip_country = geoip.country(f.dst_ip)
        if ip_country and ip_country != issuer_country:
            return RuleTrigger(
                "geoip_mismatch",
                f"cert issuer country {issuer_country} != server IP country "
                f"{ip_country} ({f.dst_ip})",
            )
    return None


def apply_rules(
    static: StaticResult, dynamic: DynamicResult, db: ReputationDB, *, geoip=None
) -> list[RuleTrigger]:
    """Evaluate every §5.5 heuristic and return one trigger per rule that fired.

    ``geoip`` is an optional GeoIP reader (``antiapx.geoip.GeoIP``); when None,
    ``geoip_mismatch`` does not fire.
    """
    flows = list(dynamic.flows or [])
    certs = _tls_certs(flows)

    candidates = [
        _self_signed(flows),
        _newly_observed(certs, db),
        _beaconing(flows),
        _doh_evasion(static),
        _hardcoded_secret(static),
        _clamav_detection(static),
        _unusual_port(flows),
        _connect_and_teardown(flows),
        _geoip_mismatch(flows, geoip),
        _hardcoded_ip(flows),
        _many_unique_domains(flows),
    ]

    return [t for t in candidates if t is not None]
