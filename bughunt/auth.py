"""Shared Authentication Broker client and request lifecycle.

Specialists never see credentials, cookies, session tokens or OTP codes.  They
only reference an auth *context* (``target`` + ``account``) and ask the broker
to perform requests for them.
"""
from __future__ import annotations

import json
import secrets
import urllib.error
import urllib.request
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

from . import config, db, testmode

def session_key(target: str, account: str) -> str:
    import re

    raw = f"{target}::{account}".lower()
    return re.sub(r"[^a-z0-9_.-]+", "-", raw)[:80]


REQUEST_STATES = ("pending", "in_progress", "awaiting_otp", "awaiting_manual",
                  "completed", "failed", "expired", "cancelled")


def _broker_token() -> str:
    path = config.get("BUGHUNT_BROKER_TOKEN_FILE")
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        raise SystemExit("Authentication Broker token is not available; is the broker installed?")


def broker_call(path: str, method: str = "GET", payload: dict[str, Any] | None = None,
                timeout: int = 120) -> dict[str, Any]:
    url = config.get("BUGHUNT_BROKER_URL").rstrip("/") + path
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {_broker_token()}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            detail = json.loads(body)
        except Exception:
            detail = {"error": body[:500]}
        detail.setdefault("http_status", exc.code)
        return detail
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if isinstance(exc, TimeoutError) or (isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError)):
            result = {"error": "Broker client request deadline exceeded", "stage": "broker_client_timeout",
                      "timeout_source": "http_client", "operation_may_still_be_running": True,
                      "retry_verification": False}
            if path.startswith("/v1/login/playwright/") and path.endswith("/verify-identity"):
                result["operation_status_path"] = path.rsplit("/", 1)[0] + "/identity-operation"
            return result
        return {"error": f"broker unreachable: {exc}"}



# --- program -> authentication origin -> identities ------------------------
#
# An account is configured once per *program*, on its authentication origin
# (for example accounts.digicert.com).  Program assets live on other hosts
# (demo.one.digicert.com, ...).  A host may reuse that identity only when the
# stored session really authenticates it; the mapping alone is not proof.


def _account_program(account: dict[str, Any]) -> str:
    program = str(account.get("program") or "").strip()
    if program:
        return program
    return db.resolve_watch_program(account.get("target") or "") or ""


def accounts_for_program(program: str) -> list[dict[str, Any]]:
    if not program:
        return []
    rows = [row for row in db.auth_accounts().find(
        {}, {"_id": 0, "secret_handle": 0})
        if _account_program(row) == program]
    return sorted(rows, key=lambda row: row.get("account") or "")


def program_contexts(program: str | None = None) -> list[dict[str, Any]]:
    """Program -> origin -> available identities, with session state."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for account in db.auth_accounts().find({}, {"_id": 0, "secret_handle": 0}):
        name = _account_program(account)
        origin = str(account.get("target") or "")
        if not name or not origin or (program and name != program):
            continue
        entry = grouped.setdefault((name, origin), {
            "program": name, "origin": origin, "accounts": []})
        session = db.auth_sessions().find_one(
            {"target": origin, "account": account.get("account")},
            {"_id": 0, "status": 1, "expires_at": 1})
        entry["accounts"].append({
            "account": account.get("account"),
            "username": account.get("username"),
            "session": (session or {}).get("status", "none"),
            "expires_at": str((session or {}).get("expires_at") or "") or None,
        })
    rows = sorted(grouped.values(), key=lambda row: (row["program"], row["origin"]))
    for row in rows:
        row["accounts"].sort(key=lambda item: item["account"] or "")
    return rows


def resolve_identity(target: str, account: str | None = None) -> dict[str, Any] | None:
    """Resolve a host or origin plus an account name to one program identity.

    Exact (target, account) configurations win.  Otherwise the host is mapped
    to its Watch program and the requested account name is looked up there, so
    a specialist can use the program identity while calling a sibling host.
    """
    target = (target or "").strip().lower()
    if not target:
        return None
    if account:
        exact = db.auth_accounts().find_one({"target": target, "account": account})
        if exact:
            return {"program": _account_program(exact), "origin": target,
                    "account": account, "doc": exact}
    program = db.resolve_watch_program(target)
    if not program:
        return None
    rows = accounts_for_program(program)
    if account:
        rows = [row for row in rows if row.get("account") == account]
    if not rows:
        return None
    if not account:
        rows.sort(key=lambda row: (0 if session_active(row.get("target"), row.get("account"))
                                   else 1, row.get("account") or ""))
    doc = rows[0]
    return {"program": program, "origin": doc.get("target"),
            "account": doc.get("account"), "doc": doc}


def watch_host_known(program: str, host: str) -> bool:
    """True when Watch has actually seen this exact host for the program."""
    if not program or not host:
        return False
    w = db.watch()
    for name in ("endpoints", "subdomains", "live_subdomains", "urls"):
        try:
            if w[name].find_one({"program_name": program, "subdomain": host},
                                {"_id": 1}):
                return True
        except Exception:
            continue
    return False


def host_excluded(program: str, host: str,
                  exclusions: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """Return an unresolved exact-host scope conflict, never a permanent OOS.

    Watch's ``scopes`` and ``ooscopes`` can disagree (``digicert.com`` vs the
    singular ``partner.digicert.com``).  The authoritative source is the live
    Watch program document; a previous Agent task is not a scope ruling.  While
    the conflict is unresolved it is a temporary safety hold: no request is
    sent, the target and evidence stay intact, and the next tick replays the
    live Watch decision.  Similar names are never matched.
    """
    host = (host or "").strip().lower()
    if not program or not host:
        return None
    rows = exclusions if exclusions is not None else (
        db.get_state("scope_conflicts", []) or [])
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("status") or "") not in {"SCOPE_CONFLICT", "UNRESOLVED"}:
            continue
        if (str(row.get("program") or "").lower() == program.lower()
                and str(row.get("host") or "").lower() == host):
            return row
    return None


def refresh_scope_conflicts() -> list[dict[str, Any]]:
    """Re-evaluate temporary conflicts against the live Watch program document.

    Resolution is data-driven, not a hardcoded target list:
    * host now covered by ``ooscopes`` -> resolved out-of-scope;
    * host no longer covered by ``scopes`` -> resolved out-of-scope;
    * otherwise the conflict remains and stays request-blocked.
    """
    rows = db.get_state("scope_conflicts", []) or []
    changed = False
    for row in rows:
        if not isinstance(row, dict) or str(row.get("status")) != "SCOPE_CONFLICT":
            continue
        program = str(row.get("program") or "")
        host = str(row.get("host") or "").lower()
        doc = next((item for item in db.programs()
                    if item.get("program_name") == program), None)
        if not doc:
            continue

        def covers(scope: str) -> bool:
            scope = (scope or "").strip().lower().removeprefix("*.").lstrip(".")
            return bool(scope) and (host == scope or host.endswith("." + scope))

        oos = any(covers(scope) for scope in (doc.get("ooscopes") or []))
        covered = any(covers(scope) for scope in (doc.get("scopes") or []))
        if oos or not covered:
            row["status"] = "RESOLVED_OOS"
            row["resolved_at"] = db.iso()
            row["resolution_source"] = "watch.programs"
            changed = True
    if changed:
        db.set_state("scope_conflicts", rows)
    return rows


def host_in_program_scope(program: str, host: str) -> bool:
    """Scope and out-of-scope rules from Watch, plus a known-host check."""
    host = (host or "").strip().lower()
    if not program or not host:
        return False
    if host_excluded(program, host):
        return False
    doc = next((row for row in db.programs()
                if row.get("program_name") == program), None)
    if not doc or not db.program_active(doc):
        return False

    def covers(scope: str) -> bool:
        scope = (scope or "").strip().lower().removeprefix("*.").lstrip(".")
        return bool(scope) and (host == scope or host.endswith("." + scope))

    if any(covers(scope) for scope in (doc.get("ooscopes") or [])):
        return False
    if not any(covers(scope) for scope in (doc.get("scopes") or [])):
        return False
    from . import lab_scope
    if lab_scope.enabled():
        return program == lab_scope.PROGRAM and host == lab_scope.HOST
    if watch_host_known(program, host):
        return True
    return any(host == (row.get("target") or "").lower()
               for row in accounts_for_program(program))


def cookies_for_host(state: dict[str, Any], host: str) -> list[str]:
    """Cookie names whose Domain actually covers the host (no cross-host copy)."""
    host = (host or "").strip().lower()
    names = []
    for cookie in (state or {}).get("cookies") or []:
        domain = str(cookie.get("domain") or "").lstrip(".").lower()
        if domain and (host == domain or host.endswith("." + domain)):
            names.append(str(cookie.get("name") or ""))
    return names


PENDING_REQUEST_STATES = ("pending", "in_progress", "awaiting_otp", "awaiting_manual")


def verify_host(host: str, *, account: str | None = None, url: str | None = None,
                program: str | None = None, force: bool = False,
                timeout: int = 90, task_id: str = '', agent_id: str = '',
                delivery_id: str = '') -> dict[str, Any]:
    """Ask the broker whether the stored session really authenticates a host.

    Nothing is copied to the host.  The broker checks scope, session TTL and
    cookie Domain, then performs one GET with the existing state.
    """
    host = (host or "").strip().lower()
    program = program or db.resolve_watch_program(host) or ""
    if not host_in_program_scope(program, host):
        return {"usable": False, "reason": "host_outside_program_scope",
                "program": program, "host": host}
    identity = resolve_identity(host, account)
    if not identity:
        return {"usable": False, "reason": "no_configured_identity",
                "program": program, "host": host}
    result = broker_call("/v1/hosts/verify", "POST", {
        "host": host, "program": program, "account": identity["account"],
        "url": url or f"https://{host}/", "force": bool(force),
        'task_id': task_id, 'agent_id': agent_id, 'delivery_id': delivery_id}, timeout=timeout)
    result.setdefault("program", program)
    result.setdefault("host", host)
    result.setdefault("origin", identity["origin"])
    result.setdefault("account", identity["account"])
    return result


def _check_reason(host: str, program: str, identity: dict[str, Any],
                  check: dict[str, Any]) -> str:
    reason = str(check.get("reason") or "session_not_accepted")
    if reason.startswith("login_redirect"):
        detail = f"the host redirects to its own login ({reason.split(':', 1)[-1].strip()})"
    elif reason.startswith("authorization_error"):
        detail = f"the host returned an authorization error ({reason})"
    elif reason.startswith("auth_error"):
        detail = f"the host rejects the session ({reason})"
    elif reason == "no_cookies_for_host":
        detail = "no stored cookie is scoped to this host"
    elif reason == "session_expired":
        detail = "the stored session expired"
    elif reason == "no_configured_identity":
        detail = "the program has no configured identity"
    else:
        detail = reason
    return (f"{host} cannot use the stored {program} session "
            f"({identity['origin']}/{identity['account']}): {detail}")


def _set_block(task: dict[str, Any], *, origin: str, account: str,
               request_id: str | None, reason: str, program: str,
               host: str) -> bool:
    changed = (task.get("auth_target") != origin
               or task.get("auth_account") != account
               or task.get("auth_request_id") != request_id
               or task.get("blocked_reason") != reason)
    if not changed:
        return False
    db.tasks().update_one(
        {"task_id": task["task_id"]},
        {"$set": {"auth_target": origin, "auth_account": account,
                  "auth_request_id": request_id, "blocked_reason": reason,
                  "auth_program": program, "auth_host": host,
                  "updated_at": db.utcnow()}})
    db.event(task["task_id"], "auth_context",
             {"host": host, "program": program, "origin": origin,
              "account": account, "request_id": request_id, "reason": reason},
             actor="auth-reconciler")
    return True


def reconcile_blocked(limit: int = 100,
                      task_ids: list[str] | None = None) -> dict[str, Any]:
    """Reuse a verified program session or keep one precise, deduped request."""
    resumed = 0
    needs = 0
    inspected = 0
    query: dict[str, Any] = {"status": "blocked_auth"}
    if task_ids:
        query["task_id"] = {"$in": list(task_ids)}
    for task in db.tasks().find(query).limit(limit):
        inspected += 1
        host = str(task.get("asset")
                   or urlparse(task.get("endpoint") or "").hostname or "").lower()
        program = task.get("program_name") or db.resolve_watch_program(host) or ""
        requested = task.get("auth_account") or None
        identity = resolve_identity(host, requested)
        if not identity:
            req = create_request(
                task_id=task["task_id"], target=host, account=requested or "",
                reason=f"no configured identity for program {program or '?'} "
                       f"on {host}",
                requested_by="auth-reconciler")
            _set_block(task, origin=host, account=requested or "",
                       request_id=req["request_id"], reason=req["reason"],
                       program=program, host=host)
            needs += 1
            continue
        check = verify_host(host, account=identity["account"],
                            url=task.get("endpoint"), program=program)
        if check.get('reason') == 'task_binding_required':
            # A blocked Task cannot authorize a hidden verification request.
            # Keep its owner request untouched until a scoped verification Task exists.
            continue
        if check.get("error"):
            # A broker failure is not proof about the session; keep the last
            # precise reason instead of degrading it.
            continue
        if check.get("usable") is True:
            now = db.utcnow()
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": "blocked_auth"},
                {"$set": {"status": "queued", "updated_at": now,
                          "lease_until": None, "delivery_id": None,
                          "agent_id": None, "assigned_at": None,
                          "deadline": None,
                          "auth_target": identity["origin"],
                          "auth_account": identity["account"],
                          "auth_request_id": None, "blocked_reason": None}})
            for req in db.auth_requests().find({
                    "task_id": task["task_id"],
                    "status": {"$in": list(PENDING_REQUEST_STATES)}}):
                update_request(req["request_id"], "completed",
                               {"source": "session_reuse_verified",
                                "host": host, "status": check.get("status")})
            db.event(task["task_id"], "resumed_session_reuse",
                     {"host": host, "origin": identity["origin"],
                      "account": identity["account"],
                      "status": check.get("status"),
                      "evidence": check.get("evidence_path")},
                     actor="auth-reconciler")
            resumed += 1
            continue
        reason = _check_reason(host, program, identity, check)
        check_reason = str(check.get("reason") or "")
        authorization_error = (check_reason.startswith("authorization_error") or
                               "authorization error" in reason.lower())
        req = create_request(
            task_id=task["task_id"], target=host,
            account=identity["account"], reason=reason,
            requested_by="auth-reconciler",
            login_eligible=False if authorization_error else None,
            auto_login=False if authorization_error else True)
        _set_block(task, origin=identity["origin"],
                   account=identity["account"],
                   request_id=req["request_id"], reason=reason,
                   program=program, host=host)
        needs += 1
    return {"inspected": inspected, "resumed": resumed, "waiting": needs}


# --- requests --------------------------------------------------------------

def create_request(*, task_id: str, target: str, account: str, reason: str,
                   requested_by: str = "agent",
                   test_mode: bool | None = None,
                   login_eligible: bool | None = None,
                   auto_login: bool = True,
                   next_login_at=None) -> dict[str, Any]:
    """One request per program identity, never one per subdomain.

    A blocked host is mapped to its program and existing identity.  The request
    stores the authentication *origin* so the owner/Coordinator sees one need,
    and carries every affected host in ``detail.hosts``.
    """
    host = (target or "").strip().lower()
    identity = resolve_identity(host, account or None)
    program = (identity or {}).get("program") or db.resolve_watch_program(host) or ""
    origin = (identity or {}).get("origin") or host
    effective_account = (identity or {}).get("account") or (account or "")
    if login_eligible is None:
        login_eligible = bool(identity and (host == origin or host.endswith("." + origin)))
    if test_mode is None:
        acc = db.auth_accounts().find_one({"target": origin, "account": effective_account})
        test_mode = testmode.is_test_target(host, acc)

    query: dict[str, Any] = {"status": {"$in": list(PENDING_REQUEST_STATES)}}
    if program:
        query["$or"] = [
            {"program": program, "account": effective_account},
            {"target": origin, "account": effective_account},
        ]
        if effective_account:
            query["$or"].append({"program": program, "account": effective_account,
                                 "kind": "identity"})
    else:
        query["target"] = host
        query["account"] = effective_account
    existing = db.auth_requests().find_one(query)
    if not existing and task_id:
        # A task-scoped request may be reused across a host rename, but never
        # across principals.  An account with no task must get its own request.
        existing = db.auth_requests().find_one(
            {"task_id": task_id, "account": effective_account,
             "status": {"$in": list(PENDING_REQUEST_STATES)}})
    if existing:
        detail = dict(existing.get("detail") or {})
        hosts = list(dict.fromkeys(list(detail.get("hosts") or []) + [host]))
        # A safety decision made by the lifecycle manager must survive a later
        # duplicate request from another blocked task.
        existing_auto_login = existing.get("auto_login")
        if existing_auto_login is False or detail.get("auto_login") is False:
            auto_login = False
        existing_next = existing.get("next_login_at") or detail.get("next_login_at")
        if existing_next and not next_login_at:
            next_login_at = existing_next
        detail.update({"hosts": hosts, "last_host": host,
                       "login_eligible": login_eligible,
                       "program": program, "origin": origin,
                       "auto_login": auto_login,
                       "next_login_at": next_login_at})
        db.auth_requests().update_one(
            {"request_id": existing["request_id"]},
            {"$set": {"target": origin, "account": effective_account,
                      "program": program, "origin": origin, "host": host,
                      "kind": "session" if identity else "identity",
                      "login_eligible": login_eligible,
                      "auto_login": auto_login,
                      "next_login_at": next_login_at,
                      "reason": config.redact(reason)[:1000],
                      "detail": detail, "updated_at": db.utcnow()}})
        return db.auth_requests().find_one({"request_id": existing["request_id"]})

    doc = {
        "request_id": f"AR-{db.utcnow():%Y%m%d}-{secrets.token_hex(3)}",
        "task_id": task_id,
        "target": origin,
        "origin": origin,
        "host": host,
        "program": program,
        "account": effective_account,
        "kind": "session" if identity else "identity",
        "login_eligible": login_eligible,
        "auto_login": bool(auto_login),
        "next_login_at": next_login_at,
        "reason": config.redact(reason)[:1000],
        "requested_by": requested_by,
        "test_mode": bool(test_mode),
        "status": "pending",
        "created_at": db.utcnow(),
        "updated_at": db.utcnow(),
        "attempts": 0,
        "detail": {"hosts": [host], "login_eligible": login_eligible,
                   "program": program, "origin": origin,
                   "auto_login": bool(auto_login),
                   "next_login_at": next_login_at},
    }
    db.auth_requests().insert_one(doc)
    from . import notify

    if identity and not login_eligible:
        body = (f"{host} cannot reuse the {program} session "
                f"({origin}/{effective_account}). {config.redact(reason)[:300]} "
                f"No new account is needed; the existing identity needs a "
                f"session at the host's own authentication origin, or the host "
                f"must stay out of this identity's reach.")
    elif identity:
        body = (f"{host} needs a refreshed {program} session for "
                f"{origin}/{effective_account}. "
                f"{config.redact(reason)[:300]} Do not create a new account.")
    else:
        body = (f"Task {task_id} needs an identity for {program or host} "
                f"({host}). {config.redact(reason)[:300]}")
    notify.queue(kind="auth_required", title="Authentication required",
                 body=body,
                 ref={"request_id": doc["request_id"], "task_id": task_id,
                      "target": origin, "host": host, "program": program,
                      "account": effective_account,
                      "login_eligible": login_eligible,
                      "test_mode": bool(test_mode)})
    return doc


def defer_login(request_id: str, *, reason: str,
                next_login_at=None, permanent: bool = False,
                detail: dict[str, Any] | None = None) -> None:
    """Record an admission decision without creating another login attempt."""
    req = db.auth_requests().find_one({"request_id": request_id})
    if not req:
        return
    merged = dict(req.get("detail") or {})
    merged.update(detail or {})
    merged.update({"login_suppressed": bool(permanent),
                   "auto_login": not permanent,
                   "next_login_at": next_login_at,
                   "login_block_reason": config.redact(reason)[:1000]})
    update = {
        "detail": merged,
        "reason": config.redact(reason)[:1000],
        "auto_login": not permanent,
        "next_login_at": next_login_at,
        "updated_at": db.utcnow(),
    }
    if permanent:
        update["status"] = "awaiting_manual"
    db.auth_requests().update_one({"request_id": request_id}, {"$set": update})


def update_request(request_id: str, status: str, detail: dict[str, Any] | None = None) -> None:
    db.auth_requests().update_one(
        {"request_id": request_id},
        {"$set": {"status": status, "detail": detail or {}, "updated_at": db.utcnow()},
         "$inc": {"attempts": 1}},
    )


def pending_requests(limit: int = 50, include_test: bool = False) -> list[dict[str, Any]]:
    query: dict[str, Any] = {
        "status": {"$in": ["pending", "in_progress", "awaiting_otp", "awaiting_manual"]}}
    if not include_test:
        query["test_mode"] = {"$ne": True}
    return list(db.auth_requests().find(query, {"_id": 0})
                .sort("created_at", 1).limit(limit))


# --- sessions --------------------------------------------------------------

def session_active(target: str, account: str) -> bool:
    doc = db.auth_sessions().find_one({"target": target, "account": account})
    if not doc or doc.get("status") != "active":
        return False
    expires = doc.get("expires_at")
    now = db.utcnow().replace(tzinfo=None)
    if expires and expires.replace(tzinfo=None) <= now:
        db.auth_sessions().update_one(
            {"session_id": doc["session_id"]},
            {"$set": {"status": "expired", "updated_at": db.utcnow()}})
        return False
    from . import auth_material, vault
    # Readiness must follow the encrypted Vault, not a cached assessment from
    # the login moment.  A rotated/refreshed state can extend usability, while a
    # stale `usable_until` (for example Wien's CSRF cookie) must not shorten or
    # fabricate the real session lifetime.
    try:
        stored = vault.get_state(doc.get("storage_state_handle") or
                                 session_key(target, account))
    except (Exception, SystemExit):
        # The 3-minute Scheduler runs as the unprivileged openbot user and
        # cannot read the root-only Vault.  It must use the stored session
        # metadata for admission; the Broker (root) still re-reads and
        # re-assesses the actual Vault state before every authenticated
        # request.  Fail closed only on an explicitly stale material record,
        # never by crashing the whole tick.
        stored = None
    if not stored:
        material = doc.get("auth_material") or {}
        if auth_material.metadata_reason(doc, target, account, db.utcnow()):
            return False
        return bool(material.get("usable"))
    material = doc.get("auth_material") or {}
    # Anchor readiness on the one first-party cookie that proves this origin's
    # authenticated session.  Never pin the entire historical cookie list: a
    # legitimate rotation (Dell drops di_te_sid, Wien rotates stdpsession) must
    # not make a live Vault state look missing.
    if target == auth_material.DIGICERT_ORIGIN:
        required = [name for name in (material.get("cookie_names") or ())
                    if not auth_material.auxiliary(name)]
    elif target == "www.dell.com":
        required = ["di_dwa"]
    elif target == "mein.wien.gv.at":
        required = ["meinwien_session"]
    else:
        required = []
    fresh = auth_material.assess(
        stored,
        str(material.get("scope_url") or doc.get("login_url") or
            "https://" + target + "/"),
        origin=target, account=account,
        application=bool(material.get("application")),
        portal=bool(material.get("portal")),
        required_names=required,
        now=db.utcnow())
    if not fresh.get("usable"):
        return False
    # Keep the full cookie metadata for refresh/reporting, while readiness was
    # decided by the single anchor above.
    report = fresh
    if target != auth_material.DIGICERT_ORIGIN:
        report = auth_material.assess(
            stored,
            str(material.get("scope_url") or doc.get("login_url") or
                "https://" + target + "/"),
            origin=target, account=account,
            application=bool(material.get("application")),
            portal=bool(material.get("portal")), required_names=[],
            now=db.utcnow())
        if not report.get("usable"):
            report = fresh
    if (material.get("usable_until") != report.get("usable_until") or
            material.get("cookie_names") != report.get("cookie_names") or
            material.get("usable") is not True):
        db.auth_sessions().update_one(
            {"session_id": doc.get("session_id")},
            {"$set": {"auth_material": report, "updated_at": db.utcnow()}})
    return True


def sessions(limit: int = 50) -> list[dict[str, Any]]:
    return list(db.auth_sessions().find(
        {}, {"_id": 0, "storage_state_file": 0}).sort("updated_at", -1).limit(limit))


def mark_expired(session_id: str) -> None:
    db.auth_sessions().update_one(
        {"session_id": session_id},
        {"$set": {"status": "expired", "updated_at": db.utcnow()}})
    doc = db.auth_sessions().find_one({"session_id": session_id})
    if doc:
        from . import notify

        notify.queue(kind="session_expired", title="Authenticated session expired",
                     body=f"Session for {doc.get('target')} ({doc.get('account')}) expired.",
                     ref={"session_id": session_id, "target": doc.get("target"),
                          "account": doc.get("account")})
        # Only tasks that used this context are suspended/resumed; everything
        # else continues. create_request deduplicates the account-level need,
        # so repeated health checks cannot manufacture login work.
        test = testmode.is_test_target(str(doc.get("target") or ""))
        create_request(task_id="", target=doc.get("target") or "",
                       account=doc.get("account") or "",
                       reason="session_expired", requested_by="auth-broker",
                       test_mode=bool(test))
