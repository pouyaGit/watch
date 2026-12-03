"""Compatibility layer for Watch's production ``Finding`` model.

The mapping is validated against the real MongoEngine model in
``/opt/watch/database/db.py``: required ``program_name``, ``target`` and
``source``; ``severity`` is one of the model's six values; ``extra`` is a
bounded dict.  Nothing here writes unless the caller explicitly asks and the
environment flag allows it.
"""
from __future__ import annotations

from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")


def map_finding(finding: dict[str, Any]) -> dict[str, Any]:
    endpoint = finding.get("endpoint") or finding.get("asset") or ""
    target = endpoint.split("#", 1)[0]
    name = f"agent:{finding['category']}:{finding['title']}"[:200]
    extra = {
        "finding_id": finding["finding_id"],
        "category": finding["category"],
        "confidence": float(finding.get("confidence") or 0),
        "agent": finding.get("agent_role") or "",
        "task_id": finding.get("task_id") or "",
        "report": finding.get("report_path") or "",
        "impact": (finding.get("impact") or "")[:300],
        "parameter": finding.get("parameter") or "",
        "validated": bool(finding.get("validation")),
    }
    return {
        "program_name": finding["program_name"],
        "scope": finding.get("asset") or "",
        "target": target,
        "source": "agent",
        "name": name,
        "severity": finding.get("severity") if finding.get("severity") in SEVERITIES else "unknown",
        "matched": endpoint[:500],
        "extra": extra,
        "status": "open",
    }


def validate(mapped: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for field in ("program_name", "target", "source"):
        if not isinstance(mapped.get(field), str) or not mapped[field]:
            errors.append(f"{field} is required")
    if mapped.get("severity") not in SEVERITIES:
        errors.append("severity is not one of the Watch values")
    extra = mapped.get("extra")
    if not isinstance(extra, dict):
        errors.append("extra must be a dict")
    elif len(extra) > 20:
        errors.append("extra has more than 20 keys")
    else:
        for key, value in extra.items():
            if isinstance(value, str) and len(value) > 300:
                errors.append(f"extra.{key} is longer than 300 characters")
            if not isinstance(value, (str, int, float, bool, type(None), list)):
                errors.append(f"extra.{key} has an unsupported type")
    if len(mapped.get("matched") or "") > 500:
        errors.append("matched is longer than 500 characters")
    return errors
