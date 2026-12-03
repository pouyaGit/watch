"""Append-only operational memory for hypothesis outcomes.

The memory is deliberately made of queryable facts, not agent prose.  It lets
the prioritizer reduce repetition and prefer endpoint families that produced
useful evidence without turning a negative result into a permanent exclusion.
"""
from __future__ import annotations

import hashlib
from typing import Any

from . import config, coverage, db


def _key(program: str, host: str, endpoint: str, category: str) -> str:
    raw = "|".join((program or "", host or "", coverage.normalize_path(endpoint), category or ""))
    return hashlib.sha256(raw.lower().encode("utf-8")).hexdigest()[:40]


def record(task: dict[str, Any], *, outcome: str, audit: dict[str, Any] | None = None,
           observed_behavior: str = "") -> None:
    """Record one result and update its endpoint-family counters."""
    if not task.get("task_id") or task.get("test_mode"):
        return
    audit = audit or (task.get("result") or {}).get("evidence_audit") or {}
    program = task.get("program_name") or ""
    host = task.get("asset") or ""
    endpoint = task.get("endpoint") or "/"
    category = task.get("category") or ""
    key = _key(program, host, endpoint, category)
    result = task.get("result") or {}
    validity = result.get("test_validity") or {}
    tested_state = ("TESTED_WITH_EVIDENCE" if audit.get("tested_with_evidence")
                    else "NOT_TESTED")
    now = db.utcnow()
    db.db()["learning_events"].insert_one({
        "task_id": task["task_id"], "program": program, "host": host,
        "path": coverage.normalize_path(endpoint), "category": category,
        "hypothesis": config.redact(
            task.get("vulnerability_hypothesis") or
            (task.get("hypothesis") or {}).get("vulnerability_hypothesis") or "")[:1200],
        "outcome": outcome, "tested_state": tested_state,
        "test_validity": validity.get("status"),
        "hypothesis_evaluated": bool(validity.get("hypothesis_evaluated")),
        "meaningful_negative": bool(validity.get("meaningful_negative")),
        "conclusion": (result.get("conclusion") or
                       (result.get("result_contract") or {}).get("conclusion") or ""),
        "request_count": int(audit.get("request_count") or 0),
        "observed_behavior": config.redact(
            observed_behavior or result.get("details", {}).get("observed_behavior") or "")[:1600],
        "created_at": now,
    })
    inc = {"runs": 1}
    if audit.get("tested_with_evidence"):
        inc["tested"] = 1
    if outcome in {"tested", "negative", "not_applicable", "waf_block", "auth_required",
                   "inconclusive", "insufficient", "no_evidence", "untested"}:
        inc[outcome] = 1
    db.db()["learning_patterns"].update_one(
        {"key": key},
        {"$set": {"program": program, "host": host,
                   "path": coverage.normalize_path(endpoint), "category": category,
                   "last_outcome": outcome,
                   "last_conclusion": (result.get("conclusion") or ""),
                   "last_task_id": task["task_id"],
                   "last_test_validity": validity.get("status"),
                   "last_hypothesis_evaluated": bool(validity.get("hypothesis_evaluated")),
                   "last_at": now},
         "$inc": inc},
        upsert=True,
    )


def _conclusion_adjustment(row: dict[str, Any]) -> int:
    # HTTP evidence and an Agent's claimed negative do not prove evaluation.
    # Cooldown/auth/insufficient outcomes retain their independent readiness
    # gates, without an enduring ranking penalty after the dependency changes.
    outcome = str(row.get("last_outcome") or "").lower()
    if outcome not in {"tested", "negative", "candidate", "confirmed"}:
        return 0
    if row.get("last_test_validity") and not row.get("last_hypothesis_evaluated"):
        return 0
    conclusion = str(row.get("last_conclusion") or "").upper()
    if conclusion in {"CANDIDATE", "CONFIRMED_VULNERABILITY"}:
        return 8
    if conclusion == "TESTED_NEGATIVE":
        return -8
    return 0


def _pattern_adjustment(row: dict[str, Any]) -> int:
    outcome = row.get("last_outcome")
    if outcome not in {"tested", "negative", "candidate", "confirmed"}:
        return 0
    if row.get("last_test_validity") and not row.get("last_hypothesis_evaluated"):
        return 0
    if outcome in {"candidate", "confirmed"}:
        return 8
    # Legacy counters predate Validity and may still say "tested" after an
    # audit corrected the source Task. Unknown validity is neutral for ranking;
    # the independent evidence/parameter Coverage gate remains authoritative.
    if not row.get("last_test_validity"):
        return 0
    return _conclusion_adjustment(row) or (-3 if row.get("tested") else 0)


def adjustment(program: str, host: str, path: str, category: str) -> int:
    """Small evidence-based scoring adjustment; coverage remains the gate."""
    row = db.db()["learning_patterns"].find_one(
        {"key": _key(program, host, path, category)},
        {"tested": 1, "candidate": 1, "confirmed": 1, "last_outcome": 1,
         "last_conclusion": 1, "last_test_validity": 1, "last_hypothesis_evaluated": 1},
    )
    if not row:
        return 0
    return _pattern_adjustment(row)


def snapshot(program: str) -> dict[tuple[str, str, str], int]:
    """Load all small endpoint-family adjustments in one Mongo read."""
    out: dict[tuple[str, str, str], int] = {}
    for row in db.db()["learning_patterns"].find(
            {"program": program},
            {"host": 1, "path": 1, "category": 1, "tested": 1,
             "last_outcome": 1, "last_conclusion": 1, "candidate": 1, "confirmed": 1,
             "last_test_validity": 1, "last_hypothesis_evaluated": 1}):
        value = _pattern_adjustment(row)
        out[(row.get("host") or "", row.get("path") or "/",
             row.get("category") or "")] = value
    return out
