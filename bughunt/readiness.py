"""Independent readiness levels for anonymous, single- and two-principal work.

The scheduler must never turn one missing capability into a global stop.  A
program can be ready for anonymous hunting, authenticated single-principal
discovery, and cross-principal comparison independently.  This module is the
single read-only source for those decisions, for status output and for the
Coordinator's messages.

Nothing here creates a task, an agent or a scheduler.  It only reads live
session/resource/task state and returns deterministic labels.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from . import auth, db

NO_USABLE_SESSION = "NO_USABLE_SESSION"
SINGLE_PRINCIPAL_READY = "SINGLE_PRINCIPAL_READY"
TWO_PRINCIPALS_READY = "TWO_PRINCIPALS_READY"
RESOURCE_NOT_OBSERVED = "RESOURCE_NOT_OBSERVED"
OWNERSHIP_VERIFIED = "OWNERSHIP_VERIFIED"
HUNT_READY = "HUNT_READY"

ANONYMOUS_CATEGORIES = ("WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION")
AUTH_CATEGORIES = ("WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC",
                   "WATCH_MASS_ASSIGNMENT", "WATCH_FILE_UPLOAD",
                   "WATCH_AUTH_SESSION")
TWO_PRINCIPAL_CATEGORIES = ("WATCH_IDOR_BAC",)

# Cross-principal work is the only lane that needs all of these.  A resource
# whose owner is not explicitly correlated is not an owned resource.
OWNED_STATUS = "explicit_owner_reference_matches_principal_response"

RESOURCE_EVIDENCE = "resource_evidence"


def _now() -> Any:
    return db.utcnow()


def _naive(value: Any) -> Any:
    if value is None:
        return None
    return value.replace(tzinfo=None) if getattr(value, "tzinfo", None) else value


def _fresh(value: Any, hours: int = 24) -> bool:
    stamp = _naive(value)
    if stamp is None:
        return False
    try:
        return (_naive(_now()) - stamp) <= timedelta(hours=hours)
    except TypeError:
        return False


def _session_doc(origin: str, account: str) -> dict[str, Any] | None:
    return db.db()["auth_sessions"].find_one(
        {"target": origin, "account": account}, {"_id": 0})


def _iso(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        return value
    try:
        return value.isoformat()
    except AttributeError:
        return str(value)


def _identity_marker(doc: dict[str, Any]) -> str:
    return str(doc.get("identity_marker") or doc.get("username") or "").strip()


def session_readiness(origin: str, account: str) -> dict[str, Any]:
    """Classify stored session readiness without sending a target request.

    Cookie deadlines in the encrypted Vault remain authoritative. A local
    session/task deadline never makes expired server material usable.
    """
    from . import auth_material, session_refresh, vault
    doc = _session_doc(origin, account) or {}
    renewal = doc.get("renewal") or {}
    now = _naive(_now())
    status = str(doc.get("status") or "none")
    renewal_status = str(renewal.get("status") or "")
    if status in {"blocked_by_policy", "revoked", "blocked"} or renewal_status == "blocked_by_policy":
        return {"state": "BLOCKED_BY_POLICY", "reason": renewal.get("last_reason") or status}
    if status == "auth_required" or renewal_status == "auth_required":
        return {"state": "AUTH_REQUIRED", "reason": renewal.get("last_reason") or "session_expired"}
    if origin != "accounts.digicert.com" or renewal.get("mechanism") != session_refresh.MECHANISM:
        if status == "active" and auth.session_active(origin, account):
            return {"state": "ACTIVE", "reason": None}
        if status in {"expired", "unavailable", "none", "revoked"}:
            return {"state": "AUTH_REQUIRED",
                    "reason": renewal.get("last_reason") or "session_not_active"}
        return {"state": "TEMPORARILY_UNAVAILABLE", "reason": "session_check_unavailable"}
    if status != "active":
        return {"state": "TEMPORARILY_UNAVAILABLE",
                "reason": renewal.get("last_reason") or "session_not_active"}
    expires = _naive(doc.get("expires_at"))
    if not expires or expires <= now:
        return {"state": "AUTH_REQUIRED", "reason": "administrative_session_deadline_reached"}
    try:
        state = vault.get_state(doc.get("storage_state_handle") or doc.get("session_id"))
        access_live = auth_material.assess(state, doc.get("auth_material", {}).get("scope_url") or
            "https://" + origin + "/", origin=origin, account=account,
            portal=bool(doc.get("portal")), now=_now()).get("usable")
        refresh_expiry = session_refresh.credentials(state, _now())
    except (Exception, SystemExit):
        # The openbot-owned timer cannot read the root-only Vault.  Use the
        # Broker-maintained metadata for admission; the root Broker still
        # re-reads the Vault before any authenticated request.  Treat a live
        # refresh credential as REFRESHABLE rather than forcing a global
        # authenticated-lane outage on every unprivileged tick.
        reason = auth_material.metadata_reason(doc, origin, account, _now())
        if reason is None and status == "active":
            return {"state": "ACTIVE", "reason": None}
        refresh_expiry = renewal.get("refresh_expires_at")
        if (renewal.get("enabled") and
                renewal_status not in {"failed", "blocked_by_policy", "auth_required"} and
                _naive(refresh_expiry) and _naive(refresh_expiry) > now):
            return {"state": "REFRESHABLE", "reason": None}
        if reason in {"AUTH_MATERIAL_EXPIRED", "AUTH_MATERIAL_UNASSESSED"}:
            return {"state": "AUTH_REQUIRED", "reason": reason}
        return {"state": "TEMPORARILY_UNAVAILABLE",
                "reason": reason or "encrypted_session_state_unavailable"}
    if renewal_status == "temporarily_unavailable":
        if _naive(refresh_expiry) <= now:
            return {"state": "AUTH_REQUIRED", "reason": "refresh_cookie_expired"}
        return {"state": "TEMPORARILY_UNAVAILABLE",
                "reason": renewal.get("last_reason") or "renewal_backoff"}
    if access_live and status == "active":
        return {"state": "ACTIVE", "reason": None}
    if renewal.get("enabled") and renewal_status not in {"failed", "blocked_by_policy", "auth_required"}:
        if _naive(refresh_expiry) > now and renewal.get("task_id"):
            return {"state": "REFRESHABLE", "reason": None}
    return {"state": "AUTH_REQUIRED", "reason": "no_live_refresh_credential"}


def session_snapshot(program: str) -> dict[str, Any]:
    """Live sessions for one program, without treating history as proof.

    ``identity_verified`` is reported as metadata only.  Usability requires an
    active, unexpired stored session; for Dell the Broker's resource execution
    also requires identity verification, so that flag participates there.
    """
    rows: list[dict[str, Any]] = []
    for context in auth.program_contexts(program):
        origin = str(context.get("origin") or "")
        for item in context.get("accounts") or []:
            account = str(item.get("account") or "")
            doc = _session_doc(origin, account) or {}
            readiness = session_readiness(origin, account)
            from . import auth_material
            expires = _naive(doc.get("expires_at"))
            unexpired = bool(expires and expires > _naive(_now()))
            verified = bool(doc.get("identity_verified"))
            # Dell's protected resource path explicitly requires an identity
            # marker in both sessions.  Generic programs only need an active
            # session state, but we still expose the flag.
            identity_required = program == "dell"
            active = readiness["state"] == "ACTIVE"
            usable = bool(readiness["state"] in {"ACTIVE", "REFRESHABLE"} and unexpired and
                          (verified if identity_required else True))
            rows.append({
                "account": account,
                "origin": origin,
                "session_id": doc.get("session_id") or "",
                "status": doc.get("status") or "none",
                "readiness": readiness["state"],
                "readiness_reason": readiness.get("reason"),
                "active": bool(active),
                "unexpired": bool(unexpired),
                "usable": usable,
                "identity_verified": verified,
                "identity_verified_at": _iso(doc.get("identity_verified_at")),
                "last_used_at": _iso(doc.get("last_used_at")),
                "last_check_at": _iso(doc.get("last_check_at")),
                "freshly_checked": _fresh(doc.get("last_check_at") or
                                          doc.get("last_used_at")),
                "expires_at": _iso(doc.get("expires_at")),
                "expiry_correction": doc.get("expiry_correction"),
                "auth_material": doc.get("auth_material"),
                "auth_material_reason": auth_material.metadata_reason(doc, origin, account, _now()),
                "evidence": doc.get("identity_evidence_path") or "",
            })
    usable = [row for row in rows if row.get("usable")]
    # Deduplicate by account: two contexts must never count as two principals.
    by_account: dict[str, dict[str, Any]] = {}
    for row in usable:
        by_account.setdefault(str(row.get("account")), row)
    principals = list(by_account.values())
    return {
        "program": program,
        "sessions": rows,
        "usable": principals,
        "usable_count": len(principals),
        "accounts": sorted(by_account),
        "single_principal_ready": bool(principals),
        "two_principals_ready": len(principals) >= 2,
        "state": (TWO_PRINCIPALS_READY if len(principals) >= 2
                  else SINGLE_PRINCIPAL_READY if principals
                  else NO_USABLE_SESSION),
    }


def resource_summary(program: str, *, account: str | None = None,
                     host: str | None = None) -> dict[str, Any]:
    """Pseudonymous resource evidence observed by the live Broker.

    Raw identifiers never leave the Vault.  This reads only the public metadata
    collection, so the result is safe for agent/status output.
    """
    query: dict[str, Any] = {"program": program}
    if account:
        query["account"] = account
    if host:
        query["host"] = host
    rows = list(db.db()[RESOURCE_EVIDENCE].find(query, {"_id": 0})
                .sort("observed_at", -1).limit(500))
    refs = {row.get("resource_ref") for row in rows if row.get("resource_ref")}
    owned = [row for row in rows
             if row.get("ownership_status") == OWNED_STATUS and
             row.get("resource_ref")]
    owned_refs = {row.get("resource_ref") for row in owned}
    latest = rows[0] if rows else {}
    return {
        "program": program,
        "observed_count": len(refs),
        "owned_count": len(owned_refs),
        "resource_refs": sorted(refs)[:50],
        "owned_resource_refs": sorted(owned_refs)[:50],
        "latest_observed_at": latest.get("observed_at"),
        "latest_owned_at": next((row.get("observed_at") for row in owned), None),
        "state": OWNERSHIP_VERIFIED if owned_refs else RESOURCE_NOT_OBSERVED,
        "pseudonym_is_ownership_proof": False,
    }


def _open_hypotheses(program: str) -> dict[str, int]:
    """Qualified IDOR/Business-Logic hypotheses, from live queued tasks."""
    query = {
        "program_name": program,
        "status": {"$in": ["queued", "assigned", "running"]},
        "category": {"$in": list(TWO_PRINCIPAL_CATEGORIES) +
                     ["WATCH_BUSINESS_LOGIC", "WATCH_MASS_ASSIGNMENT",
                      "WATCH_FILE_UPLOAD"]},
        "quality_gate_passed": True,
        "test_mode": {"$ne": True},
    }
    rows = list(db.tasks().find(query, {"_id": 0, "category": 1,
                                        "auth_level": 1, "quality_gate": 1}))
    counts = {"total": len(rows), "idor": 0, "business_logic": 0,
              "two_principal": 0, "single_principal": 0}
    for row in rows:
        category = str(row.get("category") or "")
        if category == "WATCH_IDOR_BAC":
            counts["idor"] += 1
        elif category == "WATCH_BUSINESS_LOGIC":
            counts["business_logic"] += 1
        level = row.get("auth_level") or (row.get("quality_gate") or {}).get("auth_level")
        if level == "two_principal":
            counts["two_principal"] += 1
        elif level == "single_principal":
            counts["single_principal"] += 1
    return counts


def _last_actual_hunter(program: str | None = None) -> dict[str, Any]:
    query: dict[str, Any] = {
        "test_mode": {"$ne": True},
        "category": {"$nin": ["AUTH_LOGIN", "VALIDATION", "WATCH_SECURITY_RESEARCH",
                              "WATCH_PRIORITIZER", "WATCH_ENRICHMENT"]},
        "$or": [
            {"status": "running", "started_at": {"$ne": None}},
            {"evidence_criterion": "TESTED_WITH_EVIDENCE",
             "finished_at": {"$ne": None}},
        ],
    }
    if program:
        query["program_name"] = program
    row = db.tasks().find_one(
        query, {"_id": 0, "task_id": 1, "started_at": 1, "finished_at": 1,
                "category": 1, "status": 1},
        sort=[("finished_at", -1), ("started_at", -1)])
    if not row:
        return {"task_id": None, "at": None, "category": None}
    stamp = row.get("finished_at") or row.get("started_at")
    return {"task_id": row.get("task_id"),
            "at": db.iso(stamp) if stamp else None,
            "category": row.get("category")}


def _resource_guard_ceiling() -> int | None:
    guard = db.get_state("resource_guard", {})
    if not isinstance(guard, dict):
        return None
    at = _naive(guard.get("at"))
    if at and (_naive(_now()) - at).total_seconds() >= 600:
        return None
    try:
        return int(guard.get("dispatch_ceiling", 2))
    except (TypeError, ValueError):
        return None


def _broker_capabilities() -> dict[str, Any]:
    try:
        health = auth.broker_call("/health", timeout=3)
    except Exception as exc:
        return {"reachable": False, "error": type(exc).__name__}
    caps = health.get("capabilities") if isinstance(health, dict) else {}
    return {"reachable": bool(health.get("status") == "ok"),
            "capabilities": caps if isinstance(caps, dict) else {}}


def program_readiness(program: str) -> dict[str, Any]:
    paused = bool(db.get_state("paused", False))
    ceiling = _resource_guard_ceiling()
    sessions = session_snapshot(program)
    resources = resource_summary(program)
    hypotheses = _open_hypotheses(program)
    last = _last_actual_hunter(program)

    anonymous_reason = None
    if paused:
        anonymous_reason = "paused"
    elif ceiling is not None and ceiling <= 0:
        anonymous_reason = "resource_guard_danger"
    anonymous_ready = anonymous_reason is None

    single_ready = bool(sessions["single_principal_ready"])
    two_ready = bool(sessions["two_principals_ready"])
    owned = resources["owned_count"] > 0

    blockers: dict[str, str | None] = {
        "anonymous": anonymous_reason,
        "single_principal": None if single_ready
        else f"{NO_USABLE_SESSION}: one verified active {program} session is required",
        "two_principal": (None if (two_ready and owned) else
                          f"{NO_USABLE_SESSION}: two independent verified sessions are required"
                          if not two_ready else
                          f"{RESOURCE_NOT_OBSERVED}: an account-owned observed resource is required"),
        "anonymous_categories": None,
    }
    if not two_ready and not single_ready:
        blockers["single_principal"] = (
            f"{NO_USABLE_SESSION}: no verified active {program} session is available")
    if two_ready and not owned:
        blockers["two_principal"] = (
            f"{RESOURCE_NOT_OBSERVED}: two sessions are usable, but no "
            "ownership-verified resource has been observed")

    return {
        "program": program,
        "anonymous_hunting": {
            "ready": anonymous_ready,
            "categories": list(ANONYMOUS_CATEGORIES),
            "reason": anonymous_reason,
        },
        "authenticated_sessions": sessions,
        "single_principal_discovery": {
            "ready": single_ready,
            "reason": None if single_ready else blockers["single_principal"],
        },
        "two_principal_comparison": {
            "ready": bool(two_ready and owned),
            "reason": blockers["two_principal"],
            "requires": {
                "two_verified_sessions": two_ready,
                "observed_owned_resource": owned,
                "ownership_verified": owned,
                "actual_boundary_request": True,
            },
        },
        "resource_evidence": resources,
        "qualified_hypotheses": hypotheses,
        "last_actual_hunter_execution": last,
        "level": sessions["state"],
        "hunt_ready": anonymous_ready,
        "blocked_lanes": blockers,
        "resource_guard_dispatch_ceiling": ceiling,
        "paused": paused,
        "at": db.iso(),
    }


def overall(programs: list[str] | None = None) -> dict[str, Any]:
    names = programs or db.program_names()
    rows = {name: program_readiness(name) for name in names}
    broker = _broker_capabilities()
    return {
        "programs": rows,
        "broker": broker,
        "anonymous_hunting_available": any(
            row["anonymous_hunting"]["ready"] for row in rows.values()) if rows else True,
        "usable_authenticated_sessions": sum(
            row["authenticated_sessions"]["usable_count"] for row in rows.values()),
        "single_account_discovery_ready": sorted(
            name for name, row in rows.items()
            if row["single_principal_discovery"]["ready"]),
        "two_account_comparison_ready": sorted(
            name for name, row in rows.items()
            if row["two_principal_comparison"]["ready"]),
        "observed_owned_resources": sum(
            row["resource_evidence"]["owned_count"] for row in rows.values()),
        "hunt_ready_programs": sorted(
            name for name, row in rows.items() if row["hunt_ready"]),
        "at": db.iso(),
    }


def compact() -> dict[str, Any]:
    """Small payload for tick/status/dashboard consumers."""
    data = overall()
    programs = data["programs"]
    return {
        "at": data["at"],
        "anonymous_hunting_available": data["anonymous_hunting_available"],
        "usable_authenticated_sessions": data["usable_authenticated_sessions"],
        "single_account_discovery_ready": data["single_account_discovery_ready"],
        "two_account_comparison_ready": data["two_account_comparison_ready"],
        "observed_owned_resources": data["observed_owned_resources"],
        "hunt_ready_programs": data["hunt_ready_programs"],
        "broker": data["broker"],
        "programs": {
            name: {
                "level": row["level"],
                "anonymous_ready": row["anonymous_hunting"]["ready"],
                "usable_sessions": row["authenticated_sessions"]["usable_count"],
                "single_ready": row["single_principal_discovery"]["ready"],
                "two_ready": row["two_principal_comparison"]["ready"],
                "owned_resources": row["resource_evidence"]["owned_count"],
                "qualified_hypotheses": row["qualified_hypotheses"],
                "last_actual_hunter_execution": row["last_actual_hunter_execution"],
                "blocked_lanes": row["blocked_lanes"],
            }
            for name, row in programs.items()
        },
    }
