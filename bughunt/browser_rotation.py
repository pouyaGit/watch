"""Continuous, bounded browser-capture rotation for the live programs.

The rest of the queue is deliberately strict: a surface without a measured
control does not become a hunt.  That is correct, but it leaves the team idle
when the strict queues are empty.  This module supplies the missing *evidence
feed*: one short-lived browser capture of a real page/API at a bounded interval.
It never sends an attack payload, never clicks a form and never creates a
finding.  The capture produces the same retained API exchanges and workflows
that the existing discovery/capacity lanes consume.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from . import auth, coverage, db, intel, tasks

INTERVAL_HOURS = 1

# Anonymous browser captures only.  Authenticated browser navigation is
# intentionally disabled by the Broker (`/v1/browser` is task-unmetered);
# authenticated evidence is acquired through the task-bound Broker request
# lane below.  The rotation never guesses a route.
TARGETS: tuple[dict[str, Any], ...] = (
    {"program": "wien", "host": "vorteilsclub.wien.at",
     "url": "https://vorteilsclub.wien.at/suche", "account": "",
     "method": "GET"},
    {"program": "digicert", "host": "www.digicert.com",
     "url": "https://www.digicert.com/", "account": "", "method": "GET"},
)

# Read-only authenticated API observations.  These run through the existing
# task-bound Broker request lane, which has the Vault access the agent browser
# does not.  No writes and no guessed objects.
AUTH_TARGETS: tuple[dict[str, Any], ...] = (
    {"program": "digicert", "host": "accounts.digicert.com",
     "url": "https://accounts.digicert.com/app/account/api/v1/user/me",
     "account": "tester2"},
    {"program": "digicert", "host": "accounts.digicert.com",
     "url": "https://accounts.digicert.com/app/account/ui-api/v1/environment/config",
     "account": "pouyabehnia"},
    {"program": "dell", "host": "www.dell.com",
     "url": "https://www.dell.com/delltechsp/api/profile",
     "account": "behnia"},
    {"program": "wien", "host": "mein.wien.gv.at",
     "url": "https://mein.wien.gv.at/Mein-Profil",
     "account": "pouyabehnia"},
)


def _recent_task(target: dict[str, Any]) -> dict[str, Any] | None:
    return db.tasks().find_one({
        "metadata.browser_capture": True,
        "metadata.browser_capture_url": target["url"],
        "test_mode": {"$ne": True},
        "created_at": {"$gte": db.utcnow() - timedelta(hours=12)},
    }, {"_id": 0, "task_id": 1, "status": 1})


def ensure_task(*, force: bool = False) -> dict[str, Any] | None:
    """Create one capture Task when the previous rotation slot is empty."""
    if db.get_state("paused", False):
        return None
    open_capture = db.tasks().find_one({
        "metadata.browser_capture": True,
        "status": {"$in": ["queued", "assigned", "running"]},
        "test_mode": {"$ne": True},
    }, {"_id": 0, "task_id": 1, "status": 1})
    if open_capture and not force:
        return {"skipped": "open_browser_capture", "task_id": open_capture["task_id"]}
    last = db.tasks().find_one({
        "metadata.browser_capture": True,
        "test_mode": {"$ne": True},
    }, {"_id": 0, "task_id": 1, "created_at": 1}, sort=[("created_at", -1)])
    if last and not force:
        stamp = last.get("created_at")
        if stamp and (db.utcnow().replace(tzinfo=None) -
                      stamp.replace(tzinfo=None)) < timedelta(hours=INTERVAL_HOURS):
            return {"skipped": "rotation_interval", "last_task": last["task_id"]}
    from . import resource_guard
    sample = db.get_state("resource_guard") or {}
    if resource_guard.dispatch_ceiling(sample) < 2:
        return {"skipped": "resource_guard", "dispatch_ceiling": sample.get("dispatch_ceiling")}
    for target in TARGETS:
        program, host, url = target["program"], target["host"], target["url"]
        account = target.get("account") or ""
        if account and not auth.session_active(host, account):
            continue
        if not auth.host_in_program_scope(program, host):
            continue
        if coverage.host_blocked(program, host):
            continue
        if coverage.host_transport_blocked(program, host):
            continue
        record = intel.get(program, host, url.split(host, 1)[-1].split("?", 1)[0],
                           target.get("method") or "GET") or {}
        status = record.get("observed_status") or record.get("final_status")
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None
        if status is None or not (200 <= status < 400):
            continue
        if _recent_task(target):
            continue
        brief = (
            "BROWSER CAPTURE — bounded application evidence acquisition. "
            "This is not a vulnerability test and cannot create a finding.\n"
            f"Program: {program}\nHost: {host}\n"
            f"URL: {url}\n"
            f"Account: {account or 'anonymous'}\n\n"
            "Run exactly one capture through the existing agent browser:\n"
            f"  bb intel capture --program {program} --host {host} --url \"{url}\" "
            f"{'--account ' + account + ' ' if account else ''}"
            f"--max-requests 40 --wait-ms 8000 --task-id <this-task>\n"
            "Do not click, submit a form, change the URL, follow an external redirect "
            "or add parameters. The capture retains same-origin API exchanges only.\n"
            "Read the returned capture result. If it is BLOCKED_AUTH, capture_error, "
            "RESOURCE_GUARD or OUT_OF_SCOPE, report that exact stop reason. Otherwise "
            "record DISCOVERY_COMPLETE with the evidence path and request count.\n"
            "Finish with `bb task result` and the exact capture evidence path; keep "
            "the capture's request/response facts, do not infer a vulnerability."
        )
        doc, made = tasks.create(
            program=program, asset=host, endpoint=url,
            category="WATCH_ENRICHMENT", agent_role="WATCH_SECURITY_RESEARCH",
            title=f"Browser capture rotation: {host}{url.split(host, 1)[-1][:40]}",
            brief=brief, priority=50, parameter="browser_capture",
            behavior="browser_capture_rotation",
            auth_required=bool(account), auth_target=host, auth_account=account,
            authenticated_account=account, max_requests=40, timeout_minutes=25,
            created_by="browser-rotation", force=True,
            quality_gate_passed=True,
            quality_gate={"ok": True, "action": "discovery", "missing": [],
                          "category": "WATCH_ENRICHMENT",
                          "auth_level": "authenticated" if account else "anonymous"},
            target_intel={"method": "GET", "host": host,
                          "normalized_endpoint": url.split(host, 1)[-1].split("?", 1)[0],
                          "endpoint": url, "observed_status": status,
                          "content_type": record.get("content_type") or "",
                          "known_functionality": "browser page/API capture"},
            metadata={"browser_capture": True,
                      "browser_capture_url": url,
                      "browser_capture_account": account,
                      "browser_capture_source": "rotation"})
        if not made:
            continue
        db.event(doc["task_id"], "browser_capture_rotation",
                 {"program": program, "host": host, "url": url,
                  "account": account}, actor="browser-rotation")
        return {"task_id": doc["task_id"], "program": program, "host": host,
                "url": url, "account": account}
    return None


AUTH_INTERVAL_HOURS = 0.5


def ensure_auth_task(*, force: bool = False) -> dict[str, Any] | None:
    """Queue one bounded authenticated read-only observation for the Broker.

    The browser cannot decrypt the Vault from an Agent shell; the existing
    task-bound Broker request path can, and it is already metered by Guard.
    This is the authenticated half of the continuous evidence feed.
    """
    if db.get_state("paused", False):
        return None
    open_auth = db.tasks().find_one({
        "metadata.auth_surface_rotation": True,
        "status": {"$in": ["queued", "assigned", "running"]},
        "test_mode": {"$ne": True},
    }, {"_id": 0, "task_id": 1, "status": 1})
    if open_auth and not force:
        return {"skipped": "open_auth_surface", "task_id": open_auth["task_id"]}
    last = db.tasks().find_one({
        "metadata.auth_surface_rotation": True,
        "test_mode": {"$ne": True},
    }, {"_id": 0, "task_id": 1, "created_at": 1}, sort=[("created_at", -1)])
    if last and not force:
        stamp = last.get("created_at")
        if stamp and (db.utcnow().replace(tzinfo=None) -
                      stamp.replace(tzinfo=None)) < timedelta(hours=AUTH_INTERVAL_HOURS):
            return {"skipped": "auth_rotation_interval", "last_task": last["task_id"]}
    from . import resource_guard
    sample = db.get_state("resource_guard") or {}
    if resource_guard.dispatch_ceiling(sample) < 1:
        return {"skipped": "resource_guard", "dispatch_ceiling": sample.get("dispatch_ceiling")}
    for target in AUTH_TARGETS:
        program, host, url = target["program"], target["host"], target["url"]
        account = target["account"]
        if not auth.session_active(host, account):
            continue
        if not auth.host_in_program_scope(program, host):
            continue
        if coverage.host_blocked(program, host):
            continue
        if coverage.host_transport_blocked(program, host):
            continue
        path = url.split(host, 1)[-1].split("?", 1)[0]
        record = intel.get(program, host, path, "GET") or {}
        status = record.get("observed_status") or record.get("final_status")
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None
        if status is None or not (200 <= status < 400):
            continue
        prior = db.tasks().find_one({
            "metadata.auth_surface_rotation_url": url,
            "created_at": {"$gte": db.utcnow() - timedelta(hours=24)},
            "test_mode": {"$ne": True},
        }, {"_id": 0, "task_id": 1})
        if prior:
            continue
        brief = (
            "AUTHENTICATED READ-ONLY OBSERVATION — not a vulnerability test. "
            "This task cannot create a finding by itself.\n"
            f"Program: {program}\nHost: {host}\nAccount: {account}\n"
            f"Exact verified surface: GET {url}\n\n"
            "Use only the existing Broker session, through the task-bound "
            "authenticated request lane:\n"
            f"  bb auth request --task-id <this-task> --target {host} "
            f"--account {account} --method GET --url \"{url}\" "
            "--max-bytes 40000 --describe-binding\n"
            "Run the exact returned --prepare command as ONE native exec call, "
            "then the same command without --prepare ONCE. Do not follow "
            "redirects, change the path, add parameters or try a sibling.\n"
            "Record status, content-type, whether this is a real application "
            "response or an auth/login/error shell, any object id and any "
            "explicit owner/principal field. If 401/403/login -> BLOCKED_AUTH; "
            "404/410 or an empty SPA shell -> ENDPOINT_NOT_FOUND; otherwise "
            "DISCOVERY_COMPLETE. Keep the retained evidence path.\n"
            "Finish with `bb task result`; do not infer ownership from a "
            "pseudonymous/profile id."
        )
        doc, made = tasks.create(
            program=program, asset=host, endpoint=url,
            category="WATCH_ENRICHMENT", agent_role="WATCH_SECURITY_RESEARCH",
            title=f"Authenticated rotation: {host}{path[:50]}",
            brief=brief, priority=48, parameter="authenticated_surface",
            behavior="authenticated_surface_rotation",
            auth_required=True, auth_target=host, auth_account=account,
            authenticated_account=account, max_requests=3, timeout_minutes=20,
            created_by="auth-rotation", force=True,
            quality_gate_passed=True,
            quality_gate={"ok": True, "action": "discovery", "missing": [],
                          "category": "WATCH_ENRICHMENT",
                          "auth_level": "authenticated"},
            target_intel={"method": "GET", "host": host,
                          "normalized_endpoint": path, "endpoint": url,
                          "observed_status": status,
                          "content_type": record.get("content_type") or "",
                          "known_functionality": "authenticated API observation"},
            metadata={"auth_surface_rotation": True,
                      "auth_surface_rotation_url": url,
                      "auth_surface_rotation_account": account,
                      "auth_surface_discovery": True})
        if not made:
            continue
        db.event(doc["task_id"], "auth_surface_rotation",
                 {"program": program, "host": host, "url": url,
                  "account": account}, actor="auth-rotation")
        return {"task_id": doc["task_id"], "program": program, "host": host,
                "url": url, "account": account}
    return None
