"""Analysis engine: threat-intel matching + weighted rules -> Verdict.

``analyze`` looks up every domain / IP / certificate fingerprint against the
local :class:`~antiapx.intel.repo.ReputationDB` (each hit is +30), then adds the
weighted :func:`~antiapx.analyze.rules.apply_rules` triggers and maps the total
to a tier. Weights and tier thresholds are pinned by the plan's Global
Constraints.
"""

from __future__ import annotations

from antiapx.analyze.config import ScoringConfig
from antiapx.analyze.rules import apply_rules
from antiapx.intel.repo import ReputationDB
from antiapx.model import DynamicResult, IntelMatch, StaticResult, Verdict

INTEL_MATCH_WEIGHT = 30
MALICIOUS_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 30


def tier_for_score(
    score: float,
    malicious_threshold: float = MALICIOUS_THRESHOLD,
    suspicious_threshold: float = SUSPICIOUS_THRESHOLD,
) -> str:
    """Map a numeric score to a tier using the (configurable) thresholds."""
    if score >= malicious_threshold:
        return "malicious"
    if score >= suspicious_threshold:
        return "suspicious"
    return "clean"


def _collect_indicators(
    static: StaticResult, dynamic: DynamicResult
) -> list[tuple[str, str]]:
    """Unique ``(type, value)`` pairs across static + dynamic indicators."""
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(type_: str, value: str) -> None:
        if value and (type_, value) not in seen:
            seen.add((type_, value))
            pairs.append((type_, value))

    for domain in static.domains:
        add("domain", domain)
    for cert in static.embedded_certs:
        add("cert", cert.sha256_fp)

    for flow in dynamic.flows:
        if flow.domain:
            add("domain", flow.domain)
        if flow.proto != "dns":
            # A DNS flow's dst_ip is just the resolver's address (noise); every
            # other flow's dst_ip is a real destination (resolved or direct).
            add("ip", flow.dst_ip)
        if flow.tls is not None:
            if flow.tls.server_cert is not None:
                add("cert", flow.tls.server_cert.sha256_fp)
            if flow.tls.ja3:
                add("ja3", flow.tls.ja3)
            if flow.tls.ja4:
                add("ja4", flow.tls.ja4)

    return pairs


def _intel_matches(
    static: StaticResult, dynamic: DynamicResult, db: ReputationDB
) -> list[IntelMatch]:
    """One :class:`IntelMatch` per reputation row hit (indicator deduped first)."""
    matches: list[IntelMatch] = []
    for type_, value in _collect_indicators(static, dynamic):
        for row in db.lookup(type_, value):
            if row.get("verdict") == "observed":
                # Self-growth "seen" record — not known-bad intel.
                continue
            matches.append(
                IntelMatch(
                    indicator=row["indicator"],
                    source=row["source"],
                    type=row["type"],
                )
            )
    return matches


def analyze(
    static: StaticResult, dynamic: DynamicResult, db: ReputationDB, *,
    geoip=None, config: ScoringConfig | None = None,
) -> Verdict:
    """Score a sample: intel matches + rule weights -> tier.

    ``config`` overrides the pinned intel weight / tier thresholds / rule
    weights; ``None`` uses the defaults.
    """
    c = config or ScoringConfig()
    matches = _intel_matches(static, dynamic, db)
    rules = apply_rules(static, dynamic, db, geoip=geoip)

    # Score each unique hit indicator once, even when one indicator has rows in
    # several feeds; ``matches`` still keeps every per-source row.
    hit_indicators = {(m.type, m.indicator) for m in matches}
    score = c.intel_match_weight * len(hit_indicators) + sum(
        c.rule_weights.get(r.rule, 0) for r in rules
    )

    return Verdict(
        score=float(score),
        tier=tier_for_score(score, c.malicious_threshold, c.suspicious_threshold),
        intel_matches=matches,
        rules_triggered=rules,
    )
