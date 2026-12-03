"""Owner notification queue.

Only WATCH_COORDINATOR talks to the owner.  Workers enqueue a notification and
the Coordinator's next native routine run turns it into its own reply, which
OpenBot delivers to the owner's Android app through the existing channel.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from . import config, db, testmode

KINDS = {
    "auth_required": "Authentication required",
    "interactive_login": "Interactive login required",
    "otp_failed": "OTP automation failed",
    "session_expired": "Session expired",
    "confirmed_finding": "Confirmed vulnerability",
    "critical_failure": "Critical task failure",
    "daily_summary": "Daily summary",
    "digest": "Agent activity digest",
}


def queue(*, kind: str, title: str, body: str, ref: dict[str, Any] | None = None,
          dedupe_minutes: int = 30) -> dict[str, Any]:
    if kind not in KINDS:
        raise SystemExit(f"unknown notification kind: {kind}")
    ref = ref or {}
    test = bool(ref.get("test_mode")) or testmode.is_test_target(
        str(ref.get("target") or ref.get("asset") or ""))
    if not test and ref.get("task_id"):
        task = db.tasks().find_one({"task_id": ref["task_id"]})
        test = testmode.task_is_test(task)
    if test:
        doc = {
            "kind": kind, "title": config.redact(title)[:200],
            "body": config.redact(body)[:3000], "ref": ref,
            "status": "suppressed_test", "test_mode": True,
            "created_at": db.utcnow(), "delivered_at": None,
        }
        db.notifications().insert_one(doc)
        return doc
    cutoff = db.utcnow() - timedelta(minutes=dedupe_minutes)
    existing = db.notifications().find_one({
        "kind": kind, "ref": ref, "status": "pending",
        "created_at": {"$gte": cutoff},
    })
    if existing:
        return existing
    doc = {
        "kind": kind,
        "title": config.redact(title)[:200],
        "body": config.redact(body)[:3000],
        "ref": ref,
        "status": "pending",
        "created_at": db.utcnow(),
        "delivered_at": None,
    }
    db.notifications().insert_one(doc)
    return doc


def pending(limit: int = 20) -> list[dict[str, Any]]:
    return list(db.notifications().find({"status": "pending"}, {"_id": 0})
                .sort("created_at", 1).limit(limit))


def mark_delivered(ids: list[Any]) -> int:
    if not ids:
        return 0
    res = db.notifications().update_many(
        {"_id": {"$in": ids}, "status": "pending"},
        {"$set": {"status": "delivered", "delivered_at": db.utcnow()}},
    )
    return res.modified_count


def pending_ids() -> list[Any]:
    return [d["_id"] for d in db.notifications().find({"status": "pending"}, {"_id": 1})
            .sort("created_at", 1).limit(20)]


def format_lines(items: list[dict[str, Any]]) -> str:
    lines = []
    for item in items:
        lines.append(f"[{KINDS.get(item['kind'], item['kind'])}] {item['title']}")
        if item.get("body"):
            lines.append(f"  {item['body']}")
    return "\n".join(lines)


def drain() -> dict[str, Any]:
    return {"pending": len(pending()), "items": pending()}
