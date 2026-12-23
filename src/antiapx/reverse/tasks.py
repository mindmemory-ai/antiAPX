"""Task-list config + auto-mode reverse projection."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

from antiapx.model import (
    ReverseFindings,
    ReverseResult,
    ReverseTask,
    SampleInfo,
    StaticResult,
)

SCHEMA_VERSION = "1.0"

# Default task list when no config file is supplied.
DEFAULT_TASKS: list[dict] = [
    {"id": "unpack", "prompt": "检测并尝试脱壳，记录壳类型与脱壳方式", "required": True},
    {"id": "c2_endpoints", "prompt": "提取全部 C2 域名/IP/端口/协议", "required": True},
    {"id": "protocol", "prompt": "分析主要通信协议（HTTP/自定义 TCP 等）的结构", "required": False},
    {"id": "anti_analysis", "prompt": "检测反模拟器/反调试/root 检测", "required": False},
]


def load_tasks(path: str | Path | None) -> list[dict]:
    """Load the task-list config; fall back to the default list on any error."""
    if path is None:
        return DEFAULT_TASKS
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError, ValueError):
        logging.warning("invalid task config %s; using defaults", path)
        return DEFAULT_TASKS
    if not isinstance(data, dict):
        return DEFAULT_TASKS
    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return DEFAULT_TASKS
    valid = [
        t for t in tasks
        if isinstance(t, dict)
        and isinstance(t.get("id"), str) and t["id"]
        and isinstance(t.get("prompt", ""), str)
    ]
    return valid if valid else DEFAULT_TASKS


def config_sha256(tasks: list[dict]) -> str:
    """Deterministic fingerprint of the task list, for reproducibility."""
    return hashlib.sha256(json.dumps(tasks, sort_keys=True).encode()).hexdigest()


def auto_reverse(sample: SampleInfo, static: StaticResult) -> ReverseResult:
    """Project static-analysis results into the unified ``reverse`` section.

    Auto mode is shallow by design: it records what static analysis already
    knows (packer via apkid, hardcoded hosts via URL-derived domains) and marks
    everything else ``skipped``/``not_found``. The shape is identical to the
    agent mode so downstream consumers read one format.
    """
    packer = sample.apkid.get("packer", "") if isinstance(sample.apkid, dict) else ""

    tasks = [
        ReverseTask(
            id="unpack",
            status="skipped",
            summary=(
                f"packer detected (apkid): {packer}; unpacking not performed"
                if packer else "no packer detected (apkid); unpacking not performed"
            ),
        ),
        ReverseTask(
            id="c2_endpoints",
            status="not_found",
            summary=f"{len(static.domains)} hardcoded host(s), not confirmed as C2",
        ),
        ReverseTask(id="protocol", status="skipped", summary="not determined statically"),
        ReverseTask(id="anti_analysis", status="skipped", summary="not detected statically"),
    ]

    return ReverseResult(
        mode="auto",
        schema_version=SCHEMA_VERSION,
        tasks=tasks,
        findings=ReverseFindings(),  # auto mode does not determine C2 endpoints
    )
