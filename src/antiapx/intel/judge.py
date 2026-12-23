"""Agent-assisted domain triage.

``judge_domains`` sends the library's candidate domains to an LLM (``claude -p``)
and records its per-domain verdict on the ``library`` table's ``agent_verdict``
column. Missing ``claude``, a timeout, or an unparsable response degrade to
``0`` domains judged (never raises).
"""

from __future__ import annotations

import subprocess
import sqlite3

from antiapx.intel.library import list_library
from antiapx.reverse.validate import parse_json_lenient

_VALID_VERDICTS = {"malicious", "benign", "unknown"}


def _run_claude(claude: str, prompt: str, timeout: int) -> str:
    try:
        out = subprocess.run(
            [claude, "-p", prompt],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except Exception:
        return ""
    return out.stdout.strip()


def _build_judge_prompt(domains: list[str]) -> str:
    lines = "\n".join(f"- {d}" for d in domains)
    return (
        "You are a threat-intelligence analyst. Below are domains observed in "
        "Android malware network traffic.\n\n"
        f"{lines}\n\n"
        "For each domain, judge whether it is likely malicious (C2, phishing, or "
        "other malicious infrastructure) or benign/unknown.\n"
        "Output ONE JSON object with exactly this shape:\n"
        '{"judgments": [{"domain": "example.com", "verdict": "malicious|benign|unknown", "reason": "one short reason"}]}\n'
        "Rules:\n"
        "- verdict must be one of: malicious, benign, unknown. Use unknown when unsure.\n"
        "- Include every domain exactly once.\n"
        "- Output ONLY the JSON object — no markdown fences, no prose.\n"
    )


def _parse_judgments(data) -> dict[str, str]:
    """Extract ``{domain: verdict}`` from a (possibly malformed) agent response."""
    out: dict[str, str] = {}
    if not isinstance(data, dict):
        return out
    judgments = data.get("judgments")
    if not isinstance(judgments, list):
        return out
    for j in judgments:
        if not isinstance(j, dict):
            continue
        domain = str(j.get("domain", "")).strip()
        verdict = str(j.get("verdict", "")).strip().lower()
        if domain and verdict in _VALID_VERDICTS:
            out[domain] = verdict
    return out


def judge_domains(
    db_path,
    *,
    claude: str = "claude",
    timeout: int = 300,
    max_domains: int = 50,
    verdict: str = "candidate",
) -> int:
    """Ask the agent to judge library domains; record ``agent_verdict``.

    Returns the number of domains the agent judged (0 on any failure).
    """
    rows = list_library(db_path, type="domain", verdict=verdict)
    domains = [r["value"] for r in rows][:max_domains]
    if not domains:
        return 0

    raw = _run_claude(claude, _build_judge_prompt(domains), timeout)
    judgments = _parse_judgments(parse_json_lenient(raw))
    if not judgments:
        return 0

    conn = sqlite3.connect(str(db_path))
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(library)")}
        if "agent_verdict" not in cols:
            conn.execute("ALTER TABLE library ADD COLUMN agent_verdict TEXT DEFAULT ''")
        conn.executemany(
            "UPDATE library SET agent_verdict = ? WHERE type = 'domain' AND value = ?",
            [(v, d) for d, v in judgments.items()],
        )
        conn.commit()
        return len(judgments)
    finally:
        conn.close()
