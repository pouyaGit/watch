"""Owner-defined, run-level target-request budget.

One document in the existing ``bughunt`` database represents one owner run.
The existing Scheduler, Tool Runner, Guard and observation path share it; there
is no new service or process.

Accounting rules
----------------
* ``limit`` is the maximum number of target HTTP exchanges for the run.
* ``used`` is charged per actual HTTP exchange (or per scanner-accounted
  request after a bounded scan).
* ``reserved`` is a temporary envelope held for a scanner that has not finished
  yet.  It prevents a concurrent task from spending the same remaining budget.
* ``overrun`` records any scanner that reported more exchanges than its reserved
  envelope.  An overrun closes the run to further traffic.

The Guard's CONNECT admission count is deliberately *not* used as an HTTP
request count: one CONNECT tunnel can carry many HTTP requests.
"""
from __future__ import annotations

from typing import Any

from pymongo import ReturnDocument

from . import config, db

COLLECTION = "run_budgets"
EVENTS = "run_budget_events"


def _runs():
    return db.db()[COLLECTION]


def _events():
    return db.db()[EVENTS]


def _event(run_id: str, event: str, *, amount: int = 0,
           task_id: str = "", source: str = "", note: str = "") -> None:
    try:
        _events().insert_one({
            "at": db.utcnow(), "run_id": run_id, "event": event,
            "amount": int(amount), "task_id": task_id, "source": source,
            "note": config.redact(str(note))[:500],
        })
    except Exception:
        # Accounting must not turn a completed request into a transport error.
        pass


def log_event(run_id: str, event: str, *, amount: int = 0,
              task_id: str = "", source: str = "", note: str = "") -> None:
    """Public audit hook for scheduler/tool-runner decisions."""
    _event(run_id, event, amount=amount, task_id=task_id,
           source=source, note=note)


def run_id_for_task(task: str | dict[str, Any] | None) -> str:
    """Resolve the run that owns a Task, without requiring a schema change."""
    if isinstance(task, str):
        task = db.tasks().find_one(
            {"task_id": task},
            {"task_id": 1, "metadata": 1, "created_by": 1}) or {}
    if not isinstance(task, dict):
        return ""
    meta = task.get("metadata") or {}
    run_id = str(meta.get("run_id") or "").strip()
    if run_id:
        return run_id
    created = str(task.get("created_by") or "")
    if created.startswith("owner:"):
        return created.split(":", 1)[1].strip()
    return ""


def get(run_id: str) -> dict[str, Any]:
    if not run_id:
        return {}
    return _runs().find_one({"run_id": run_id}, {"_id": 0}) or {}


def task_admission_ready(run_id: str, task_id: str) -> bool:
    """True only when this Task is explicitly attached to an open, funded run."""
    if not run_id or not task_id:
        return False
    run = get(run_id)
    return (run.get("status") == "open"
            and task_id in (run.get("task_ids") or [])
            and available(run) >= 1)


def active() -> dict[str, Any]:
    """The most recent open run, if any.  There is no implicit global run."""
    return _runs().find_one(
        {"status": "open"}, {"_id": 0}, sort=[("created_at", -1)]) or {}


def available(run: str | dict[str, Any] | None) -> int:
    doc = run if isinstance(run, dict) else get(str(run or ""))
    if not doc:
        return 0
    return max(0, int(doc.get("limit") or 0)
               - int(doc.get("used") or 0)
               - int(doc.get("reserved") or 0))


def open_run(run_id: str, limit: int, *, metered_scanners: bool = False,
             task_ids: list[str] | None = None,
             programs: list[str] | None = None, note: str = "") -> dict[str, Any]:
    """Create or update an owner run.  The limit can never be below committed use."""
    run_id = str(run_id or "").strip()
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 0
    if not run_id or limit < 1:
        raise ValueError("run_id and a positive limit are required")
    current = get(run_id)
    committed = int(current.get("used") or 0) + int(current.get("reserved") or 0)
    if current and limit < committed:
        raise ValueError(
            f"limit {limit} is below already-used/reserved {committed}")
    now = db.utcnow()
    _runs().update_one(
        {"run_id": run_id},
        {"$set": {
            "run_id": run_id, "limit": limit,
            "metered_scanners": bool(metered_scanners),
            "task_ids": list(dict.fromkeys(task_ids or current.get("task_ids") or [])),
            "programs": list(dict.fromkeys(programs or current.get("programs") or [])),
            "status": "open", "note": config.redact(str(note))[:500],
            "updated_at": now,
        }, "$setOnInsert": {
            "used": 0, "reserved": 0, "overrun": 0, "created_at": now,
        }},
        upsert=True,
    )
    _event(run_id, "open", source="owner", note=note)
    return get(run_id)


def charge(run_id: str, amount: int = 1, *, task_id: str = "",
           source: str = "request") -> tuple[bool, str, dict[str, Any]]:
    """Atomically charge actual HTTP exchanges against the run.

    The condition includes ``reserved`` so a per-request task cannot consume a
    budget envelope that a scanner already holds.
    """
    run_id = str(run_id or "").strip()
    try:
        amount = max(1, int(amount))
    except (TypeError, ValueError):
        amount = 1
    if not run_id:
        return True, "", {}
    now = db.utcnow()
    doc = _runs().find_one_and_update(
        {
            "run_id": run_id, "status": "open",
            "$expr": {"$lte": [
                {"$add": [{"$ifNull": ["$used", 0]},
                          {"$ifNull": ["$reserved", 0]}, amount]},
                {"$ifNull": ["$limit", 0]},
            ]},
        },
        {"$inc": {"used": amount}, "$set": {"updated_at": now}},
        return_document=ReturnDocument.AFTER,
    )
    if not doc:
        current = get(run_id)
        why = ("run_budget_not_open"
               if not current or current.get("status") != "open"
               else "run_budget_exhausted")
        _event(run_id, "charge_denied", amount=amount, task_id=task_id,
               source=source, note=why)
        return False, why, current
    _event(run_id, "charge", amount=amount, task_id=task_id, source=source)
    return True, "", doc


def reserve(run_id: str, amount: int, *, task_id: str = "",
            source: str = "scanner", scanner: bool = True
            ) -> tuple[bool, str, dict[str, Any]]:
    """Hold a bounded envelope for a scanner that will settle actual use."""
    run_id = str(run_id or "").strip()
    try:
        amount = max(1, int(amount))
    except (TypeError, ValueError):
        amount = 1
    if not run_id:
        return False, "run_budget_required", {}
    query: dict[str, Any] = {
        "run_id": run_id, "status": "open",
        "$expr": {"$lte": [
            {"$add": [{"$ifNull": ["$used", 0]},
                      {"$ifNull": ["$reserved", 0]}, amount]},
            {"$ifNull": ["$limit", 0]},
        ]},
    }
    current = get(run_id)
    if not current or current.get("status") != "open":
        _event(run_id, "reserve_denied", amount=amount, task_id=task_id,
               source=source, note="run_budget_not_open")
        return False, "run_budget_not_open", current
    if scanner and not current.get("metered_scanners"):
        _event(run_id, "reserve_denied", amount=amount, task_id=task_id,
               source=source, note="scanner_transport_not_authorized")
        return False, "scanner_transport_not_authorized", current
    if available(current) < amount:
        _event(run_id, "reserve_denied", amount=amount, task_id=task_id,
               source=source, note="run_budget_exhausted")
        return False, "run_budget_exhausted", current
    if scanner:
        query["metered_scanners"] = True
    doc = _runs().find_one_and_update(
        query,
        {"$inc": {"reserved": amount}, "$set": {"updated_at": db.utcnow()}},
        return_document=ReturnDocument.AFTER,
    )
    if not doc:
        # A concurrent reservation won the race after the read above.
        _event(run_id, "reserve_denied", amount=amount, task_id=task_id,
               source=source, note="run_budget_race_or_exhausted")
        return False, "run_budget_exhausted", get(run_id)
    _event(run_id, "reserve", amount=amount, task_id=task_id, source=source)
    return True, "", doc


def settle(run_id: str, reserved: int, actual: int, *, task_id: str = "",
           source: str = "scanner") -> dict[str, Any]:
    """Replace a scanner reservation with its actual, reported exchange count."""
    run_id = str(run_id or "").strip()
    try:
        reserved = max(0, int(reserved))
        actual = max(0, int(actual))
    except (TypeError, ValueError):
        reserved, actual = 0, 0
    if not run_id:
        return {}
    now = db.utcnow()
    updated = _runs().update_one(
        {"run_id": run_id, "reserved": {"$gte": reserved}},
        {"$inc": {"reserved": -reserved, "used": actual},
         "$set": {"updated_at": now}},
    )
    if not updated.matched_count:
        # A duplicate or out-of-order settle must not drive reserved negative.
        _runs().update_one(
            {"run_id": run_id},
            {"$set": {"reserved": 0, "updated_at": now},
             "$inc": {"used": actual}})
    overrun = max(0, actual - reserved)
    if overrun:
        _runs().update_one(
            {"run_id": run_id},
            {"$inc": {"overrun": overrun},
             "$set": {"updated_at": now, "status": "exhausted",
                      "overrun_at": now}})
        _event(run_id, "overrun", amount=overrun, task_id=task_id,
               source=source, note=f"actual={actual} reserved={reserved}")
    else:
        _event(run_id, "settle", amount=actual, task_id=task_id,
               source=source, note=f"reserved={reserved} actual={actual}")
    return get(run_id)


def release(run_id: str, amount: int = 1, *, task_id: str = "",
            source: str = "release", note: str = "") -> dict[str, Any]:
    """Release an unused reservation or refund a request that was not sent."""
    run_id = str(run_id or "").strip()
    try:
        amount = max(0, int(amount))
    except (TypeError, ValueError):
        amount = 0
    if not run_id or amount <= 0:
        return get(run_id)
    now = db.utcnow()
    updated = _runs().update_one(
        {"run_id": run_id, "reserved": {"$gte": amount}},
        {"$inc": {"reserved": -amount}, "$set": {"updated_at": now}},
    )
    if not updated.matched_count:
        _runs().update_one(
            {"run_id": run_id},
            {"$set": {"reserved": 0, "updated_at": now}})
    _event(run_id, "release", amount=amount, task_id=task_id,
           source=source, note=note)
    return get(run_id)


def refund_charge(run_id: str, amount: int = 1, *, task_id: str = "",
                  source: str = "refund", note: str = "") -> dict[str, Any]:
    """Refund a per-request charge when the Guard proved no request was sent."""
    run_id = str(run_id or "").strip()
    try:
        amount = max(0, int(amount))
    except (TypeError, ValueError):
        amount = 0
    if not run_id or amount <= 0:
        return get(run_id)
    now = db.utcnow()
    updated = _runs().update_one(
        {"run_id": run_id, "used": {"$gte": amount}},
        {"$inc": {"used": -amount}, "$set": {"updated_at": now}},
    )
    if not updated.matched_count:
        _runs().update_one(
            {"run_id": run_id}, {"$set": {"used": 0, "updated_at": now}})
    _event(run_id, "refund", amount=amount, task_id=task_id,
           source=source, note=note)
    return get(run_id)


def attach(run_id: str, task_id: str) -> dict[str, Any]:
    """Bind an existing Task to the run and persist the binding on the Task."""
    run_id = str(run_id or "").strip()
    task_id = str(task_id or "").strip()
    if not run_id or not task_id:
        raise ValueError("run_id and task_id are required")
    _runs().update_one(
        {"run_id": run_id},
        {"$addToSet": {"task_ids": task_id},
         "$set": {"updated_at": db.utcnow()}},
    )
    db.tasks().update_one(
        {"task_id": task_id},
        {"$set": {"metadata.run_id": run_id, "updated_at": db.utcnow()}},
    )
    _event(run_id, "attach", task_id=task_id, source="owner")
    return get(run_id)


def close(run_id: str, *, note: str = "") -> dict[str, Any]:
    run_id = str(run_id or "").strip()
    if not run_id:
        raise ValueError("run_id is required")
    _runs().update_one(
        {"run_id": run_id},
        {"$set": {"status": "closed", "closed_at": db.utcnow(),
                  "updated_at": db.utcnow(),
                  "close_note": config.redact(str(note))[:500]}},
    )
    _event(run_id, "close", source="owner", note=note)
    return get(run_id)


def status(run_id: str | None = None) -> dict[str, Any]:
    doc = get(run_id) if run_id else active()
    if not doc:
        return {"ok": False, "reason": "no_open_run_budget" if not run_id else
                "run_budget_not_found"}
    limit = int(doc.get("limit") or 0)
    used = int(doc.get("used") or 0)
    reserved = int(doc.get("reserved") or 0)
    return {
        "ok": True, **doc,
        "available": max(0, limit - used - reserved),
        "remaining": max(0, limit - used),
        "over_budget": used > limit or int(doc.get("overrun") or 0) > 0,
    }


def events(run_id: str, limit: int = 100) -> list[dict[str, Any]]:
    return list(_events().find({"run_id": run_id}, {"_id": 0})
                .sort("at", -1).limit(max(1, int(limit))))
