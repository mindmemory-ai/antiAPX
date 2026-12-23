"""Scoring configuration: rule weights + tier thresholds, overridable via JSON.

The pinned defaults live in :mod:`antiapx.analyze.rules` (``RULE_WEIGHTS``) and
:mod:`antiapx.analyze.engine` (the thresholds). A JSON file passed via
``--config`` overrides any subset of them; missing/unknown fields fall back to
the defaults so calibration is incremental.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

from antiapx.analyze.rules import RULE_WEIGHTS

logger = logging.getLogger(__name__)


@dataclass
class ScoringConfig:
    intel_match_weight: int = 30
    malicious_threshold: float = 60.0
    suspicious_threshold: float = 30.0
    rule_weights: dict = field(default_factory=lambda: dict(RULE_WEIGHTS))


def load_scoring_config(path: str | Path | None) -> ScoringConfig | None:
    """Load a JSON scoring config; ``None`` on missing/invalid input (never raises).

    Recognized keys: ``intel_match_weight``, ``malicious_threshold``,
    ``suspicious_threshold``, and ``rule_weights`` (a ``{rule: weight}`` map).
    """
    if path is None:
        return None
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError, ValueError):
        logger.warning("invalid scoring config %s; using defaults", path)
        return None
    if not isinstance(data, dict):
        logger.warning("scoring config %s is not a JSON object; using defaults", path)
        return None

    cfg = ScoringConfig()
    if isinstance(data.get("intel_match_weight"), (int, float)):
        cfg.intel_match_weight = int(data["intel_match_weight"])
    if isinstance(data.get("malicious_threshold"), (int, float)):
        cfg.malicious_threshold = float(data["malicious_threshold"])
    if isinstance(data.get("suspicious_threshold"), (int, float)):
        cfg.suspicious_threshold = float(data["suspicious_threshold"])
    rw = data.get("rule_weights")
    if isinstance(rw, dict):
        for rule, w in rw.items():
            if isinstance(rule, str) and isinstance(w, (int, float)):
                cfg.rule_weights[rule] = int(w)
    return cfg
