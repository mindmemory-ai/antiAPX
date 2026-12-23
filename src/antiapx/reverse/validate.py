"""Format validation for the reverse-engineering report section.

Both the auto-generated and agent-generated ``reverse`` sections must pass
:func:`validate_reverse`, which returns a list of precise, human-readable
errors (field path + reason) so an agent can fix them one by one — a
"missing field" error is actionable ("fill findings.c2_endpoints[0].port"),
whereas "invalid JSON" is not.
"""

from __future__ import annotations

import json
import re

SCHEMA_VERSION = "1.0"
VALID_MODES = ("auto", "agent")
VALID_TASK_STATUSES = ("completed", "not_found", "skipped", "failed")


def parse_json_lenient(text: str | None):
    """Parse JSON from LLM output, tolerating code fences and surrounding prose.

    Strips a single leading ```json / ``` fence, then tries ``json.loads``; on
    failure, extracts the first balanced ``{...}`` object and parses that.
    Returns None if no object can be parsed.
    """
    if text is None:
        return None
    s = text.strip()
    fence = re.match(r"^```(?:json)?\s*", s)
    if fence:
        s = s[fence.end():]
        s = re.sub(r"\s*```\s*$", "", s)
    try:
        return json.loads(s)
    except (json.JSONDecodeError, ValueError):
        pass

    start = s.find("{")
    while start != -1:
        depth = 0
        in_str = False
        escape = False
        for i in range(start, len(s)):
            c = s[i]
            if in_str:
                if escape:
                    escape = False
                elif c == "\\":
                    escape = True
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(s[start:i + 1])
                    except (json.JSONDecodeError, ValueError):
                        break
        start = s.find("{", start + 1)
    return None


def validate_reverse(data) -> list[str]:
    """Validate a ``reverse`` section (dict); return a list of error strings.

    An empty list means the section is well-formed.
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["reverse: expected a JSON object"]

    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"reverse.schema_version: expected {SCHEMA_VERSION!r}, got {data.get('schema_version')!r}"
        )
    if data.get("mode") not in VALID_MODES:
        errors.append(f"reverse.mode: must be one of {VALID_MODES}, got {data.get('mode')!r}")

    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        errors.append("reverse.tasks: must be a list")
    else:
        for i, task in enumerate(tasks):
            if not isinstance(task, dict):
                errors.append(f"reverse.tasks[{i}]: expected an object")
                continue
            if not isinstance(task.get("id"), str) or not task["id"]:
                errors.append(f"reverse.tasks[{i}].id: must be a non-empty string")
            if task.get("status") not in VALID_TASK_STATUSES:
                errors.append(
                    f"reverse.tasks[{i}].status: must be one of {VALID_TASK_STATUSES}, "
                    f"got {task.get('status')!r}"
                )
            if not isinstance(task.get("summary", ""), str):
                errors.append(f"reverse.tasks[{i}].summary: must be a string")
            evidence = task.get("evidence", [])
            if not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence):
                errors.append(f"reverse.tasks[{i}].evidence: must be a list of strings")

    findings = data.get("findings")
    if not isinstance(findings, dict):
        errors.append("reverse.findings: must be an object")
    else:
        endpoints = findings.get("c2_endpoints", [])
        if not isinstance(endpoints, list):
            errors.append("reverse.findings.c2_endpoints: must be a list")
        else:
            for i, ep in enumerate(endpoints):
                if not isinstance(ep, dict):
                    errors.append(f"reverse.findings.c2_endpoints[{i}]: expected an object")
                    continue
                for k in ("host", "ip", "protocol"):
                    if not isinstance(ep.get(k, ""), str):
                        errors.append(f"reverse.findings.c2_endpoints[{i}].{k}: must be a string")
                port = ep.get("port")
                if port is not None and (not isinstance(port, int) or isinstance(port, bool)):
                    errors.append(
                        f"reverse.findings.c2_endpoints[{i}].port: must be an int or null"
                    )

        anti = findings.get("anti_analysis", [])
        if not isinstance(anti, list) or not all(isinstance(a, str) for a in anti):
            errors.append("reverse.findings.anti_analysis: must be a list of strings")

        protocols = findings.get("protocols", [])
        if not isinstance(protocols, list):
            errors.append("reverse.findings.protocols: must be a list")
        else:
            for i, p in enumerate(protocols):
                if not isinstance(p, dict):
                    errors.append(f"reverse.findings.protocols[{i}]: expected an object")
                    continue
                for k in ("name", "description"):
                    if not isinstance(p.get(k, ""), str):
                        errors.append(f"reverse.findings.protocols[{i}].{k}: must be a string")

    if data.get("agent") is not None and not isinstance(data.get("agent"), dict):
        errors.append("reverse.agent: must be an object or null")

    return errors
