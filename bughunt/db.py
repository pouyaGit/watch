"""MongoDB access for the bug-hunter team.

Only two databases are used:

* ``watch``      - read-only. The reconnaissance source of truth.
* ``bughunt``    - agent-owned collections (tasks, findings, auth, notices).

No writer in this package touches a Watch collection.  The production
Findings collection is read only through :func:`watch_findings_count`, and
publishing there is disabled by design (see ``findings.export_to_watch``).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError
from pymongo.collection import Collection
from pymongo.database import Database

from . import config, context_guard

_client: MongoClient | None = None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None = None) -> str:
    return (value or utcnow()).isoformat()


def client() -> MongoClient:
    global _client
    if _client is None:
        _client = MongoClient(
            config.mongo_uri(),
            serverSelectionTimeoutMS=5000,
            connectTimeoutMS=5000,
            maxPoolSize=20,
            tz_aware=False,
        )
    return _client


def db() -> Database:
    # Fail closed before returning a handle.  A process that declares a lab
    # context but still names the production database must never mutate it.
    context_guard.validate(operation="BUGHUNT_DB selection")
    return client()[config.mongo_db()]


def watch() -> Database:
    context_guard.validate(operation="WATCH_DB selection")
    return client()[config.watch_db()]


# --- collections -----------------------------------------------------------

def tasks() -> Collection:
    return db()["tasks"]


def task_events() -> Collection:
    return db()["task_events"]


def findings() -> Collection:
    return db()["findings"]


def finding_events() -> Collection:
    return db()["finding_events"]


def auth_sessions() -> Collection:
    return db()["auth_sessions"]


def auth_accounts() -> Collection:
    return db()["auth_accounts"]


def auth_requests() -> Collection:
    return db()["auth_requests"]


def auth_host_checks() -> Collection:
    return db()["auth_host_checks"]


def coverage() -> Collection:
    return db()["coverage"]


def capacity_events() -> Collection:
    return db()["capacity_events"]


def target_intel() -> Collection:
    """Evidence-backed endpoint intelligence records."""
    return db()["target_intel"]


def application_workflows() -> Collection:
    """Structured request/response workflows observed in real browser captures."""
    return db()["application_workflows"]


def watch_publications() -> Collection:
    return db()["watch_publications"]


def notifications() -> Collection:
    return db()["notifications"]


def state() -> Collection:
    return db()["state"]


def research() -> Collection:
    return db()["research"]


def otp_attempts() -> Collection:
    return db()["otp_attempts"]


def auth_login_locks() -> Collection:
    """Persistent per-account admission/lock state for login attempts."""
    return db()["auth_login_locks"]


# --- schema ----------------------------------------------------------------

INDEXES: dict[str, list[tuple[list[tuple[str, int]], dict[str, Any]]]] = {
    "tasks": [
        ([("task_id", ASCENDING)], {"unique": True, "name": "task_id_unique"}),
        ([("dedupe_key", ASCENDING)], {"unique": True, "name": "dedupe_unique"}),
        ([("status", ASCENDING), ("priority", DESCENDING), ("created_at", ASCENDING)],
         {"name": "dispatch_order"}),
        ([("program_name", ASCENDING), ("status", ASCENDING)], {"name": "program_status"}),
        ([("agent_role", ASCENDING), ("status", ASCENDING)], {"name": "agent_status"}),
        ([("lease_until", ASCENDING)], {"name": "lease"}),
        ([("updated_at", DESCENDING)], {"name": "updated"}),
    ],
    "task_events": [
        ([("task_id", ASCENDING), ("at", DESCENDING)], {"name": "task_time"}),
        ([("at", DESCENDING)], {"name": "time"}),
    ],
    "findings": [
        ([("finding_id", ASCENDING)], {"unique": True, "name": "finding_id_unique"}),
        ([("dedupe_key", ASCENDING)], {"unique": True, "name": "finding_dedupe_unique"}),
        ([("state", ASCENDING), ("created_at", DESCENDING)], {"name": "state_time"}),
        ([("program_name", ASCENDING), ("state", ASCENDING)], {"name": "program_state"}),
        ([("task_id", ASCENDING)], {"name": "task"}),
        ([("root_cause_key", ASCENDING)], {"name": "finding_root_cause"}),
        ([("dedupe_key", ASCENDING)], {"name": "finding_dedupe"}),
    ],
    "finding_events": [
        ([("finding_id", ASCENDING), ("at", DESCENDING)], {"name": "finding_time"}),
    ],
    "auth_sessions": [
        ([("session_id", ASCENDING)], {"unique": True, "name": "session_id_unique"}),
        ([("target", ASCENDING), ("account", ASCENDING)], {"unique": True, "name": "target_account"}),
        ([("status", ASCENDING)], {"name": "status"}),
        ([("expires_at", ASCENDING)], {"name": "expiry"}),
    ],
    "auth_accounts": [
        ([("account_id", ASCENDING)], {"unique": True, "name": "account_id_unique"}),
        ([("target", ASCENDING), ("account", ASCENDING)], {"unique": True, "name": "target_account"}),
    ],
    "auth_requests": [
        ([("request_id", ASCENDING)], {"unique": True, "name": "request_id_unique"}),
        ([("status", ASCENDING), ("created_at", ASCENDING)], {"name": "status_time"}),
        ([("task_id", ASCENDING)], {"name": "task"}),
        ([("program", ASCENDING), ("account", ASCENDING), ("status", ASCENDING)],
         {"name": "program_account_status"}),
    ],
    "coverage": [
        ([("key", ASCENDING)], {"unique": True, "name": "key_unique"}),
        ([("program", ASCENDING), ("host", ASCENDING), ("until", ASCENDING)],
         {"name": "program_host_until"}),
        ([("until", ASCENDING)], {"name": "until"}),
    ],
    "hypothesis_claims": [
        ([("key", ASCENDING)], {"unique": True, "name": "hypothesis_claim_key"}),
        ([("task_id", ASCENDING)], {"name": "hypothesis_claim_task"}),
        ([("status", ASCENDING), ("updated_at", DESCENDING)],
         {"name": "hypothesis_claim_status"}),
    ],
    "watch_publications": [
        ([("finding_id", ASCENDING)], {"unique": True, "name": "finding_id_unique"}),
        ([("status", ASCENDING), ("next_attempt_at", ASCENDING)],
         {"name": "status_retry"}),
    ],
    "capacity_events": [
        ([("event_id", ASCENDING)], {"unique": True, "name": "event_id_unique"}),
        ([("at", ASCENDING)], {"name": "at"}),
        ([("program", ASCENDING), ("at", ASCENDING)], {"name": "program_at"}),
    ],
    "resource_evidence": [
        ([("program", ASCENDING), ("host", ASCENDING), ("observed_at", DESCENDING)],
         {"name": "program_host_time"}),
        ([("program", ASCENDING), ("account", ASCENDING), ("resource_ref", ASCENDING)],
         {"unique": True, "name": "scoped_ref_unique"}),
        ([("ownership_status", ASCENDING), ("observed_at", DESCENDING)],
         {"name": "ownership_time"}),
    ],
    "target_intel": [
        ([("intel_id", ASCENDING)], {"unique": True, "name": "intel_id_unique"}),
        ([("program", ASCENDING), ("host", ASCENDING),
          ("normalized_endpoint", ASCENDING), ("method", ASCENDING)],
         {"name": "program_host_endpoint_method"}),
        ([("program", ASCENDING), ("confidence_score", DESCENDING)],
         {"name": "program_confidence"}),
        ([("program", ASCENDING), ("updated_at", DESCENDING)],
         {"name": "program_updated"}),
    ],
    "auth_host_checks": [
        ([("host", ASCENDING), ("origin", ASCENDING), ("account", ASCENDING)],
         {"unique": True, "name": "host_identity_unique"}),
        ([("checked_at", ASCENDING)], {"name": "checked_at"}),
    ],
    "notifications": [
        ([("status", ASCENDING), ("created_at", ASCENDING)], {"name": "pending"}),
        ([("kind", ASCENDING)], {"name": "kind"}),
    ],
    "state": [
        ([("_id", ASCENDING)], {"name": "id"}),
    ],
    "research": [
        ([("created_at", DESCENDING)], {"name": "time"}),
        ([("topic", ASCENDING)], {"name": "topic"}),
    ],
    "learning_events": [
        ([("created_at", DESCENDING)], {"name": "learning_time"}),
        ([("program", ASCENDING), ("path", ASCENDING), ("category", ASCENDING)],
         {"name": "learning_family"}),
        ([("task_id", ASCENDING)], {"name": "learning_task"}),
    ],
    "learning_patterns": [
        ([("key", ASCENDING)], {"unique": True, "name": "pattern_key"}),
        ([("program", ASCENDING), ("last_at", DESCENDING)], {"name": "pattern_time"}),
    ],
    "gmail_mailboxes": [
        ([("mailbox_id", ASCENDING)], {"unique": True, "name": "mailbox_id_unique"}),
        ([("status", ASCENDING)], {"name": "mailbox_status"}),
    ],
    "login_attempts": [
        ([("attempt_id", ASCENDING)], {"unique": True, "name": "attempt_id_unique"}),
        ([("target", ASCENDING), ("account", ASCENDING), ("created_at", DESCENDING)],
         {"name": "target_account_time"}),
        ([("state", ASCENDING), ("expires_at", ASCENDING)], {"name": "state_expiry"}),
    ],
    "auth_login_locks": [
        ([('target', ASCENDING), ('account', ASCENDING)],
         {"unique": True, "name": "login_account_lock"}),
        ([('next_attempt_at', ASCENDING)], {"name": "login_next_attempt"}),
        ([('active_attempt_id', ASCENDING)], {"name": "login_active_attempt"}),
    ],
    "login_secret_events": [
        ([("request_id", ASCENDING)], {"unique": True, "name": "request_unique"}),
        ([("attempt_id", ASCENDING), ("at", DESCENDING)], {"name": "attempt_time"}),
    ],
    "otp_attempts": [
        ([("attempt_id", ASCENDING)], {"name": "attempt"}),
        ([("created_at", DESCENDING)], {"name": "time"}),
    ],
    "run_budgets": [
        ([("run_id", ASCENDING)], {"unique": True, "name": "run_id_unique"}),
        ([("status", ASCENDING), ("created_at", DESCENDING)], {"name": "run_status"}),
    ],
    "run_budget_events": [
        ([("run_id", ASCENDING), ("at", DESCENDING)], {"name": "run_events"}),
    ],
}


def ensure_indexes() -> dict[str, int]:
    result: dict[str, int] = {}
    for name, specs in INDEXES.items():
        coll = db()[name]
        for keys, options in specs:
            coll.create_index(keys, **options)
        result[name] = coll.estimated_document_count()
    return result


# --- small helpers ---------------------------------------------------------

def event(task_id: str, kind: str, detail: dict[str, Any] | None = None,
          actor: str = "system") -> None:
    task_events().insert_one(
        {"task_id": task_id, "kind": kind, "detail": detail or {},
         "actor": actor, "at": utcnow()}
    )


def finding_event(finding_id: str, kind: str, detail: dict[str, Any] | None = None,
                  actor: str = "system") -> None:
    finding_events().insert_one(
        {"finding_id": finding_id, "kind": kind, "detail": detail or {},
         "actor": actor, "at": utcnow()}
    )


def set_state(key: str, value: Any) -> None:
    state().update_one({"_id": key}, {"$set": {"value": value, "updated_at": utcnow()}},
                       upsert=True)


def get_state(key: str, default: Any = None) -> Any:
    doc = state().find_one({"_id": key})
    return default if doc is None else doc.get("value", default)


def acquire_lock(name: str, ttl_seconds: int) -> str | None:
    """Return a token when the lock was taken, else None."""
    import secrets

    now = utcnow()
    token = secrets.token_hex(16)
    try:
        doc = state().find_one_and_update(
            {"_id": f"lock:{name}",
             "$or": [{"until": {"$lt": now}}, {"until": {"$exists": False}}]},
            {"$set": {"token": token, "until": now + timedelta(seconds=ttl_seconds),
                      "updated_at": now}},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
    except DuplicateKeyError:
        # Another process inserted the lock between the predicate and upsert.
        return None
    return token if doc and doc.get("token") == token else None


def release_lock(name: str, token: str) -> None:
    state().delete_one({"_id": f"lock:{name}", "token": token})


# --- watch read helpers ----------------------------------------------------

def programs() -> list[dict[str, Any]]:
    return list(watch()["programs"].find({}, {"_id": 0}))


def program_active(program: dict[str, Any]) -> bool:
    """Honor explicit Watch deactivation; legacy documents have no flag."""
    if any(program.get(key) is False for key in ("active", "enabled")):
        return False
    return str(program.get("status") or "").strip().lower() not in {
        "inactive", "disabled", "paused", "closed", "archived", "retired"}


def program_names() -> list[str]:
    return sorted(p["program_name"] for p in programs()
                  if p.get("program_name") and program_active(p))


def resolve_watch_program(host: str) -> str | None:
    """Map a host to the Watch program whose scope contains it (longest match)."""
    host = (host or "").strip().lower()
    if not host:
        return None
    best: tuple[int, str] | None = None
    for program in programs():
        if not program_active(program):
            continue
        oos = [(o or "").strip().lower().lstrip(".") for o in (program.get("ooscopes") or [])]
        if any(host == o or host.endswith("." + o) for o in oos if o):
            continue
        for scope in program.get("scopes") or []:
            scope = (scope or "").strip().lower().lstrip(".")
            if not scope:
                continue
            if host == scope or host.endswith("." + scope):
                if best is None or len(scope) > best[0]:
                    best = (len(scope), program["program_name"])
    return best[1] if best else None


def watch_counts() -> dict[str, int]:
    w = watch()
    out: dict[str, int] = {}
    for name in ("programs", "subdomains", "live_subdomains", "http", "urls",
                 "endpoints", "finding"):
        try:
            out[name] = w[name].estimated_document_count()
        except Exception:
            out[name] = -1
    return out
