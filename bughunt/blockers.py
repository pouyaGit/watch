"""Small durable register of repeated operational blockers.

The Coordinator should not rediscover the same blocker on every tick.  This is
not a new scheduler or service: the existing tick samples the live state and
updates one state document with first/last-seen, occurrence count, evidence and
the exact next action.  Agents keep using their existing tasks and routines.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any

from . import auth, db


def _blocker(blocker_id: str, summary: str, *, evidence: list[str],
             next_action: str, severity: str = "medium") -> dict[str, Any]:
    return {
        "id": blocker_id,
        "summary": summary,
        "evidence": evidence[:10],
        "next_action": next_action,
        "severity": severity,
        "status": "active",
        "last_seen": db.iso(),
    }


def snapshot() -> list[dict[str, Any]]:
    active: list[dict[str, Any]] = []
    try:
        pending = auth.pending_requests(limit=50)
    except Exception:
        pending = []
    if pending:
        active.append(_blocker(
            "auth_no_session",
            f"{len(pending)} authentication request(s) pending; authenticated lanes cannot run",
            evidence=[f"{row.get('request_id')}:{row.get('target')}/{row.get('account')}"
                      for row in pending[:5]],
            next_action="owner provides a fresh Login/OTP through the existing Broker flow",
            severity="high"))

    review = db.tasks().count_documents({"status": "needs_review"})
    if review:
        active.append(_blocker(
            "review_backlog",
            f"{review} tasks are in needs_review; most are pre-validity or missing result details",
            evidence=["bb tasks --status needs_review"],
            next_action="review by category; no bulk requeue and no artificial completion",
            severity="medium"))

    guard = db.get_state("resource_guard", {}) or {}
    if int(guard.get("dispatch_ceiling", 2)) == 0:
        active.append(_blocker(
            "memory_pressure",
            "Resource Guard dispatch ceiling is 0; new hunting work is paused",
            evidence=[f"cgroup={guard.get('openbot_memory_current')}",
                      f"available={guard.get('mem_available_kib')}",
                      f"at={guard.get('at')}"],
            next_action="allow the existing bounded idle recovery; do not raise limits",
            severity="high"))

    queued = db.tasks().count_documents({"status": "queued"})
    running = db.tasks().count_documents({"status": {"$in": ["assigned", "running"]}})
    checker_waiting = list(db.tasks().find(
        {"status": "queued", "metadata.checker_readiness.ready": False},
        {"_id": 0, "task_id": 1, "metadata.checker_readiness": 1}))
    for row in checker_waiting:
        gate = (row.get("metadata") or {}).get("checker_readiness") or {}
        active.append(_blocker(
            f"checker_waiting:{row.get('task_id')}",
            f"{row.get('task_id')} is a checker dependency, not dispatchable work",
            evidence=list(gate.get("blockers") or []),
            next_action="owner supplies the exact observed order_id; keep the checker task queued",
            severity="medium"))
    dispatchable_queued = queued - len(checker_waiting)
    if dispatchable_queued <= 0 and running == 0:
        capacity = db.get_state("capacity_last", {}) or {}
        active.append(_blocker(
            "queue_empty",
            "No dispatchable queued or running task; the last candidate scan found no eligible work",
            evidence=[f"queued={queued}", f"checker_waiting={len(checker_waiting)}",
                      f"skipped={capacity.get('skipped')}",
                      f"reasons={capacity.get('reasons')}"],
            next_action="check the exact capacity skip reason; do not create traffic to raise task count",
            severity="high"))

    errors = db.tasks().count_documents({
        "result.conclusion": "TOOL_ERROR",
        "finished_at": {"$gte": db.utcnow() - _dt.timedelta(hours=24)}})
    if errors:
        active.append(_blocker(
            "tool_errors_24h",
            f"{errors} TOOL_ERROR result(s) in the last 24h; these are transport/tool failures, not negatives",
            evidence=["bb tasks --status failed --json (filter result.conclusion=TOOL_ERROR)"],
            next_action="separate DNS/TLS/timeout/access failures from security results before coverage",
            severity="medium"))

    for row in db.get_state("scope_conflicts", []) or []:
        if not isinstance(row, dict) or str(row.get("status")) != "SCOPE_CONFLICT":
            continue
        active.append(_blocker(
            f"scope_conflict:{row.get('host')}",
            f"{row.get('host')} is SCOPE_CONFLICT (Watch scopes/ooscopes disagree); requests are held",
            evidence=list(row.get("evidence") or []),
            next_action=("owner/Watch resolves the ooscope; the tick re-reads watch.programs "
                         f"automatically; review after {row.get('review_after')}"),
            severity="medium"))
    return active


def sync() -> list[dict[str, Any]]:
    """Merge the current snapshot into the durable state document."""
    now = db.iso()
    previous = {row.get("id"): row for row in (db.get_state("coordinator_blockers", []) or [])
                if isinstance(row, dict)}
    current = {row["id"]: row for row in snapshot()}
    merged: list[dict[str, Any]] = []
    for blocker_id, row in current.items():
        old = previous.get(blocker_id) or {}
        row = dict(row)
        row["first_seen"] = old.get("first_seen") or now
        row["last_seen"] = now
        row["occurrences"] = int(old.get("occurrences") or 0) + 1
        merged.append(row)
    for blocker_id, old in previous.items():
        if blocker_id in current:
            continue
        if str(old.get("status")) == "resolved":
            continue
        row = dict(old)
        row["status"] = "resolved"
        row["resolved_at"] = now
        merged.append(row)
    db.set_state("coordinator_blockers", merged[-50:])
    return [row for row in merged if row.get("status") == "active"]


def compact(limit: int = 6) -> list[str]:
    try:
        rows = sync()
    except Exception:
        rows = []
    return [f"{row['id']} (x{row.get('occurrences', 1)}): {row['summary']} "
            f"-> {row['next_action']}" for row in rows[:limit]]
