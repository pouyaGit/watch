"""Durable task queue for the Watch bug-hunter agents.

The queue is deliberately independent of any single agent process: a task
survives an OpenBot restart, a crashed specialist turn, and a lost LLM reply.
Every state change is atomic and every transition is appended to
``task_events`` for audit.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from . import config, db, hypotheses, intel, testmode

TERMINAL = {"completed", "failed", "cancelled", "timeout", "rejected", "blocked_waf", "blocked_rate_limit", "not_sent"}
ACTIVE = {"assigned", "running"}
OPEN_STATES = {"queued", "assigned", "running", "blocked_auth",
               "waiting_for_human", "needs_review"}
# Non-hunt work has its own durable output (research notes, validation state),
# so it is not held to the request/response evidence rule for a hunt.
NON_HUNT_CATEGORIES = {"AUTH_LOGIN", "VALIDATION", "WATCH_SECURITY_RESEARCH",
                       "WATCH_PRIORITIZER", "WATCH_ENRICHMENT"}

ROLE_AGENT_FALLBACK = {
    "WATCH_COORDINATOR": "WATCH_COORDINATOR",
    "WATCH_PRIORITIZER": "Prioritizer & High-Value Target Finder",
    "WATCH_IDOR_BAC": "IDOR & Broken Access Control",
    "WATCH_SSRF": "SSRF & Blind SSRF",
    "WATCH_XSS": "XSS & Client-Side Injection",
    "WATCH_MASS_ASSIGNMENT": "Mass Assignment & Parameter Pollution",
}


def _verified_target_survives_host_cooldown(task: dict[str, Any]) -> bool:
    """Allow a fresh healthy path through an unrelated host-wide block."""
    record = task.get("target_intel") or {}
    if record.get("observation_level") != "http_verified":
        return False
    if record.get("endpoint_valid") is False or record.get("waf_blocked") is True:
        return False
    status = record.get("final_status") or record.get("observed_status")
    if status in (403, 406, 404, 410, 429):
        return False
    observed = record.get("last_observed") or record.get("updated_at")
    if observed is None:
        return False
    try:
        now = db.utcnow().replace(tzinfo=None)
        if isinstance(observed, str):
            from datetime import datetime
            observed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        if getattr(observed, "tzinfo", None) is not None:
            observed = observed.replace(tzinfo=None)
        return now - observed <= timedelta(days=7)
    except (TypeError, ValueError):
        return False


def _reconcile_validation_outcome(reported: str, *, tested_with_evidence: bool,
                                  conclusion: str, blocked: set[str] | None = None) -> str:
    """Do not let a stale default hide an evidence-backed conclusion."""
    if reported in {"UNTESTED", "NOT_TESTED"} and tested_with_evidence:
        return conclusion
    return reported


def _id() -> str:
    return f"T-{db.utcnow():%Y%m%d}-{secrets.token_hex(3)}"


def dedupe_key(program: str, asset: str, endpoint: str, category: str,
               parameter: str = "", behavior: str = "", *, method: str = "",
               location: str = "") -> str:
    raw = "|".join(x.strip().lower() for x in
                   (program, asset, endpoint, category, parameter, behavior))
    # Keep legacy GET/query identities stable. Observed body requests need a
    # separate execution identity so GET, POST and input locations cannot
    # accidentally consume each other's work.
    if method or location:
        raw += "|" + method.strip().lower() + "|" + location.strip().lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def create(*, program: str, asset: str, endpoint: str, category: str,
           agent_role: str, title: str, brief: str, priority: int = 50,
           parameter: str = "", behavior: str = "", auth_required: bool = False,
           auth_target: str = "", auth_account: str = "",
           created_by: str = "system", parent_task_id: str | None = None,
           finding_id: str | None = None, force: bool = False,
           timeout_minutes: int | None = None,
           max_requests: int = 200, test_mode: bool | None = None,
           vulnerability_hypothesis: str = "",
           attack_preconditions: str = "",
           proposed_safe_test: str = "",
           expected_secure_behavior: str = "",
           observed_behavior: str = "",
           evidence_references: Iterable[str] | None = None,
           authenticated_account: str = "",
           owner_account: str = "",
           baseline_plan: str = "",
           validation_criteria: str = "",
           target_intel: dict[str, Any] | None = None,
           quality_gate: dict[str, Any] | None = None,
           quality_gate_passed: bool = False,
           intel_confidence: float | None = None,
           hypotheses_list: list[dict[str, Any]] | None = None,
           pilot_id: str = "",
           metadata: dict[str, Any] | None = None) -> tuple[dict[str, Any], bool]:
    """Create a task. Returns (task, created). Existing duplicates are returned."""
    if test_mode is None:
        test_mode = testmode.is_test_target(asset, program=program)
    # Prioritizer items carry a generated hypothesis.  Manual task creation
    # may omit it, but such a task is intentionally not dispatchable.
    hypothesis = {
        "vulnerability_hypothesis": str(vulnerability_hypothesis or "").strip(),
        "attack_preconditions": str(attack_preconditions or "").strip(),
        "proposed_safe_test": str(proposed_safe_test or "").strip(),
        "expected_secure_behavior": str(expected_secure_behavior or "").strip(),
        "baseline_plan": str(baseline_plan or "").strip(),
        "validation_criteria": str(validation_criteria or "").strip(),
    }
    authenticated_account = authenticated_account or auth_account
    method = str((target_intel or {}).get("method") or "GET").upper()
    location = str((metadata or {}).get("test_location") or "").lower()
    if not location and parameter:
        location = ("body" if parameter.lower() in
                    [str(name).lower() for name in
                     (target_intel or {}).get("observed_body_parameters") or []]
                    else "query")
    scoped = method != "GET" or location == "body"
    key = dedupe_key(program, asset, endpoint, category, parameter, behavior,
                     method=method if scoped else "",
                     location=location if scoped else "")
    if scoped and not force:
        legacy = db.tasks().find_one({"dedupe_key": dedupe_key(
            program, asset, endpoint, category, parameter, behavior)})
        if isinstance(legacy, dict):
            legacy_intel = legacy.get("target_intel") or {}
            legacy_method = str(legacy.get("method") or
                                legacy_intel.get("method") or "GET").upper()
            legacy_location = str(legacy.get("input_location") or
                                  (legacy.get("metadata") or {}).get("test_location") or
                                  ("body" if parameter and parameter.lower() in
                                   [str(name).lower() for name in
                                    legacy_intel.get("observed_body_parameters") or []]
                                   else "query")).lower()
            if legacy_method == method and legacy_location == (location or "query"):
                return legacy, False
    if force:
        key = hashlib.sha256(f"{key}|{db.iso()}|{secrets.token_hex(4)}".encode()).hexdigest()[:40]
    now = db.utcnow()
    timeout = timeout_minutes or config.get_int("BUGHUNT_TASK_TIMEOUT_MINUTES", 45)
    doc = {
        "task_id": _id(),
        "dedupe_key": key,
        "program_name": program,
        "asset": asset,
        "target": asset,
        "endpoint": endpoint,
        "method": method,
        "input_location": location,
        "parameter": parameter,
        "test_behavior": behavior,
        "category": category,
        "title": title,
        "brief": brief,
        "priority": max(0, min(100, int(priority))),
        "agent_role": agent_role,
        "auth_required": bool(auth_required),
        "auth_target": auth_target,
        "auth_account": auth_account,
        "authenticated_account": authenticated_account,
        "owner_account": owner_account,
        "baseline_plan": hypothesis["baseline_plan"],
        "validation_criteria": hypothesis["validation_criteria"],
        "target_intel": target_intel or {},
        "quality_gate": quality_gate or {},
        "quality_gate_passed": bool(quality_gate_passed),
        "intel_confidence": intel_confidence,
        "hypothesis": hypothesis,
        "hypotheses": hypotheses_list or [hypothesis],
        **hypothesis,
        "observed_behavior": observed_behavior,
        "evidence_references": [config.redact(str(p)) for p in (evidence_references or [])][:50],
        "validation_outcome": "UNTESTED",
        "pilot_id": pilot_id or None,
        "metadata": metadata or {},
        "status": "queued",
        "attempts": 0,
        "max_attempts": config.get_int("BUGHUNT_TASK_MAX_ATTEMPTS", 2),
        "budget": {"timeout_minutes": timeout, "max_requests": max_requests},
        "created_by": created_by,
        "test_mode": bool(test_mode),
        "created_at": now,
        "updated_at": now,
        "assigned_at": None,
        "deadline": None,
        "lease_until": None,
        "agent_id": None,
        "delivery_id": None,
        "result": None,
        "validation": None,
        "tested": None,
        "parent_task_id": parent_task_id,
        "finding_id": finding_id,
    }
    doc["contract"] = hypotheses.contract(doc)
    try:
        db.tasks().insert_one(doc)
    except DuplicateKeyError:
        existing = db.tasks().find_one({"dedupe_key": key})
        if existing:
            return existing, False
        raise
    db.event(doc["task_id"], "created", {"role": agent_role, "priority": doc["priority"]},
             actor=created_by)
    return doc, True


def get(task_id: str) -> dict[str, Any] | None:
    return db.tasks().find_one({"task_id": task_id})


def list_tasks(status: str | None = None, program: str | None = None,
               role: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    query: dict[str, Any] = {}
    if status == "open":
        query["status"] = {"$in": list(OPEN_STATES)}
    elif status:
        query["status"] = status
    if program:
        query["program_name"] = program
    if role:
        query["agent_role"] = role
    return list(db.tasks().find(query, {"_id": 0}).sort(
        [("priority", -1), ("created_at", 1)]).limit(limit))


def claim(task_id: str, agent_id: str | None = None) -> dict[str, Any] | None:
    """A specialist starts work. Idempotent."""
    now = db.utcnow()
    doc = db.tasks().find_one_and_update(
        {"task_id": task_id, "status": {"$in": ["queued", "assigned"]}},
        {"$set": {"status": "running", "agent_id": agent_id,
                  "started_at": now, "updated_at": now},
         "$inc": {"attempts": 1}},
        return_document=ReturnDocument.AFTER,
    )
    if doc:
        db.event(task_id, "started", {"agent_id": agent_id}, actor=agent_id or "agent")
    return doc


def note(task_id: str, text: str, actor: str = "agent") -> None:
    db.tasks().update_one({"task_id": task_id},
                          {"$set": {"last_note": config.redact(text)[:2000],
                                    "updated_at": db.utcnow()}})
    db.event(task_id, "note", {"text": config.redact(text)[:2000]}, actor=actor)


def complete(task_id: str, *, status: str, summary: str,
             confidence: float | None = None,
             evidence: Iterable[str] | None = None,
             details: dict[str, Any] | None = None,
             agent_id: str | None = None) -> dict[str, Any] | None:
    if status not in {"completed", "failed", "needs_review"}:
        raise SystemExit("result status must be completed, failed or needs_review")
    now = db.utcnow()
    task_doc = db.tasks().find_one({"task_id": task_id})
    effective_status = status
    effective_summary = summary
    paths: list[str] = []
    for item in (evidence or []):
        raw = config.redact(str(item))
        candidate = Path(raw)
        if not candidate.is_absolute():
            # Agents run in their own workspace; resolve now so later audits
            # from the operator cwd can still find the evidence.
            if candidate.exists():
                raw = str(candidate.resolve())
            else:
                report_copy = config.REPORTS / raw
                if report_copy.exists():
                    raw = str(report_copy)
        paths.append(raw)
    paths = paths[:50]
    from . import coverage
    from . import validity

    details = details or {}
    details = dict(details)
    if confidence is not None:
        details.setdefault('confidence', confidence)
    observed = str(details.get("observed_behavior") or "").strip()
    reported_outcome = str(details.get("validation_outcome") or "UNTESTED").strip()
    audit = coverage.audit_evidence(paths, details)
    strict = bool(task_doc and task_doc.get("category") not in
                  NON_HUNT_CATEGORIES and
                  not task_doc.get("test_mode") and
                  task_doc.get("created_by") != "test")
    contract_missing = []
    conclusion = coverage.conclusion_for(
        task_doc or {}, status=status, summary=summary, audit=audit, details=details)
    contract = coverage.completion_contract(task_doc or {}, details, audit, conclusion)
    validity_result = validity.classify(
        task_doc or {}, details=details, audit=audit, conclusion=conclusion)
    if (task_doc or {}).get('category') in {'AUTH_LOGIN','VALIDATION'}:
        # Authentication commit and validator state retain their existing
        # dedicated checks; the new HTTP schema does not change sessions.
        contract = {'kind':'existing_workflow','required':[],'missing':[],'complete':True}
    if status == 'completed':
        contract_missing = contract['missing']
    if conclusion in coverage.BLOCKED_CONCLUSIONS and not contract['missing']:
        effective_status = {'BLOCKED_WAF':'blocked_waf','RATE_LIMITED':'blocked_rate_limit',
                            'NOT_SENT':'not_sent'}.get(conclusion, 'failed')
    if strict and status == "completed" and audit["files"] == 0 and conclusion not in coverage.BLOCKED_CONCLUSIONS:
        # A completed hunt without any evidence file is not a test.
        effective_status = "needs_review"
        effective_summary = (summary + " [no evidence file: completion held for "
                                       "review; completed is not tested]")
    if strict and status == "completed" and audit["files"] and not audit["tested_with_evidence"]:
        effective_summary = (summary + " [evidence has no HTTP request marker: "
                                       "recon only, not a tested result]")
    if status == "completed" and not observed and (task_doc or {}).get('category') not in {'AUTH_LOGIN','VALIDATION'}:
        effective_status = "needs_review"
        effective_summary = (effective_summary +
                             " [observed_behavior is required by the result contract]")
    if status == "completed" and contract_missing:
        effective_status = "needs_review"
        effective_summary = (effective_summary +
                             " [result contract missing: " +
                             ", ".join(contract_missing) + "]")
    if (task_doc and task_doc.get("category") == "AUTH_LOGIN"
            and status == "completed" and not task_doc.get("test_mode")):
        from . import auth
        if not auth.session_active(task_doc.get("asset") or "",
                                   task_doc.get("auth_account") or ""):
            effective_status = "needs_review"
            effective_summary = (summary + " [session not committed: "
                                 "identity/session verification required]")
    validation = (coverage.TESTED_WITH_EVIDENCE if audit["tested_with_evidence"]
                  else coverage.NOT_TESTED) if strict else None
    legacy_validation = ("tested" if audit["tested_with_evidence"]
                         else "not_tested") if strict else None
    if not details.get("validation_outcome"):
        # The stored outcome must agree with the evidence-backed conclusion;
        # callers need not duplicate the same field under two names. A held
        # completion still must not turn missing evidence into a success.
        reported_outcome = ("UNTESTED" if effective_status == "needs_review" and
                            (contract_missing or not audit["tested_with_evidence"])
                            else conclusion)
    elif audit["tested_with_evidence"]:
        # Agents commonly echo the task's initial default. Once the evidence
        # audit proves that HTTP was sent, reconcile that stale value with the
        # evidence-backed conclusion.
        reported_outcome = _reconcile_validation_outcome(
            reported_outcome, tested_with_evidence=True, conclusion=conclusion,
            blocked=coverage.BLOCKED_CONCLUSIONS)
    result = {
        "status": effective_status,
        "summary": config.redact(effective_summary)[:8000],
        "confidence": confidence,
        "evidence": paths,
        "details": details,
        "at": now,
        "agent_id": agent_id,
        "tested": audit["tested_with_evidence"] if strict else None,
        "validation": legacy_validation,
        "validation_outcome": reported_outcome,
        "conclusion": conclusion,
        "original_conclusion": conclusion,
        "test_validity": validity_result,
        "coverage_interpretation": validity_result.get("status"),
        "coverage_eligible": validity_result.get("coverage_eligible"),
        "coverage_outcome": validity_result.get("coverage_outcome"),
        "result_contract": {
            "kind": contract['kind'],
            "required": contract['required'],
            "missing": contract_missing,
            "complete": not contract_missing,
            "baseline_request": details.get("baseline_request") or "",
            "test_request": details.get("test_request") or "",
            "actual_response": details.get("actual_response") or "",
            "expected_behavior": details.get("expected_behavior") or "",
            "observed_behavior": observed,
            "test_coverage": details.get("test_coverage") or "",
            "conclusion": conclusion,
            "confidence": confidence if confidence is not None else details.get("confidence"),
        },
        "evidence_criterion": validation,
        "evidence_audit": audit,
    }
    doc = db.tasks().find_one_and_update(
        {"task_id": task_id},
        {"$set": {"status": effective_status, "result": result, "updated_at": now,
                  "finished_at": now, "lease_until": None,
                  "tested": result["tested"],
                  "validation": result["validation"],
                  "validation_outcome": result["validation_outcome"],
                  "conclusion": result["conclusion"],
                  "original_conclusion": result["original_conclusion"],
                  "test_validity": result["test_validity"],
                  "coverage_interpretation": result["coverage_interpretation"],
                  "coverage_eligible": result["coverage_eligible"],
                  "coverage_outcome": result["coverage_outcome"],
                  "result_contract": result["result_contract"],
                  "evidence_criterion": result["evidence_criterion"],
                  "observed_behavior": observed,
                  "evidence_references": paths}},
        return_document=ReturnDocument.AFTER,
    )
    if doc:
        db.event(task_id, f"result:{effective_status}",
                 {"summary": result["summary"][:500], "confidence": confidence},
                 actor=agent_id or "agent")
        if (doc.get("category") not in NON_HUNT_CATEGORIES
                and not doc.get("test_mode")
                and not (result.get("details") or {}).get("agent_unavailable")):
            outcome = ("no_evidence" if strict and audit["files"] == 0 else
                       validity_result.get("coverage_outcome") or
                       coverage.classify_outcome(result["summary"],
                                                 tested=audit["tested_with_evidence"],
                                                 path=doc.get("endpoint") or ""))
            coverage.record(doc, tested=audit["tested_with_evidence"], outcome=outcome,
                            validity=validity_result)
            try:
                from . import learning
                learning.record(doc, outcome=outcome, audit=audit,
                                observed_behavior=observed)
            except Exception:
                # Learning is advisory; it must never prevent result closure.
                pass
        if doc.get('category') == 'WATCH_ENRICHMENT' and conclusion in {'BLOCKED_WAF','RATE_LIMITED'}:
            coverage.record(doc, tested=False, outcome='waf_block' if conclusion=='BLOCKED_WAF' else 'rate_limited')
        # Review is not a terminal login failure. Preserve the attempt/context
        # when a task lacks identity proof instead of consuming failure quota.
        if doc.get("category") == "AUTH_LOGIN" and effective_status in {"completed", "failed"}:
            # A result that is not a committed session must release the shared
            # browser for the next queued login. A commit has already set
            # AUTHENTICATED; never downgrade that.
            attempt = db.db()["login_attempts"].find_one({"task_id": task_id})
            if attempt and attempt.get("state") not in ("AUTHENTICATED", "LOGIN_FAILED"):
                db.db()["login_attempts"].update_one(
                    {"attempt_id": attempt["attempt_id"]},
                    {"$set": {"state": "LOGIN_FAILED",
                              "last_error": result["summary"][:1200],
                              "updated_at": now, "completed_at": now}},
                )
                db.event(task_id, "auth_attempt_closed",
                         {"attempt_state": "LOGIN_FAILED",
                          "reason": "task closed without committed session"},
                         actor=agent_id or "agent")
    return doc


def need_auth(task_id: str, *, target: str, account: str, reason: str,
              agent_id: str | None = None) -> dict[str, Any]:
    """Suspend only this task, after proving the program session cannot help.

    The agent's requested host is mapped to its Watch program and existing
    identities.  If the stored session really authenticates the host, the task
    is not blocked at all.  Otherwise one program-level request is created and
    stamped with the exact verification reason.  A new account is never asked
    for merely because the host is a different subdomain.
    """
    from . import auth

    task = get(task_id) or {}
    host = (target or "").strip().lower()
    AUTH_CATEGORIES = {"WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT",
                       "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD",
                       "WATCH_AUTH_SESSION"}
    if (task and not task.get("auth_required")
            and task.get("category") not in AUTH_CATEGORIES):
        # XSS/SSRF/injection are tested unauthenticated.  A login is not a
        # prerequisite, so do not create a per-subdomain account request.
        db.event(task_id, "auth_not_applicable",
                 {"host": host, "category": task.get("category")},
                 actor=agent_id or "agent")
        return {"ok": True, "usable": False, "request_id": None,
                "note": "This category is tested unauthenticated; do not block "
                        "or request an account. Continue with the unauth probe."}
    identity = auth.resolve_identity(host, account or None)
    check: dict[str, Any] = {}
    if identity:
        check = auth.verify_host(host, account=identity["account"],
                                 url=task.get("endpoint"),
                                 program=task.get("program_name") or None)
        if check.get("usable") is True:
            db.event(task_id, "auth_not_needed",
                     {"host": host, "origin": identity["origin"],
                      "account": identity["account"],
                      "status": check.get("status")},
                     actor=agent_id or "agent")
            return {"ok": True, "usable": True, "request_id": None,
                    "target": identity["origin"], "account": identity["account"],
                    "note": "The stored program session is verified for this host; "
                            "use bb auth request with the program identity."}
        if not check.get("error") and check.get("reason"):
            reason = f"{reason} | host verification: {check['reason']}"
    now = db.utcnow()
    req = auth.create_request(task_id=task_id, target=host, account=account,
                              reason=reason, requested_by=agent_id or "agent")
    db.tasks().update_one(
        {"task_id": task_id},
        {"$set": {"status": "blocked_auth", "auth_target": req["target"],
                  "auth_account": req["account"], "auth_request_id": req["request_id"],
                  "auth_program": req.get("program"), "auth_host": host,
                  "blocked_reason": req["reason"],
                  "updated_at": now, "lease_until": None}},
    )
    db.event(task_id, "blocked_auth",
             {"target": req["target"], "host": host,
              "account": req["account"], "program": req.get("program"),
              "reason": req["reason"]}, actor=agent_id or "agent")
    return req


def resume_after_auth(target: str, account: str) -> int:
    """Resume only hosts that the freshly stored origin session actually covers.

    A session for accounts.digicert.com proves nothing about an unrelated
    authentication origin such as demo.one.digicert.com.  Those tasks stay
    blocked and are re-verified by auth.reconcile_blocked().
    """
    target = (target or "").strip().lower()
    now = db.utcnow()
    resumed = 0
    for doc in db.tasks().find({"status": "blocked_auth", "auth_account": account}):
        host = str(doc.get("asset") or "").strip().lower()
        if not host:
            continue
        if host != target and not host.endswith("." + target):
            continue
        if db.tasks().update_one(
                {"task_id": doc["task_id"], "status": "blocked_auth"},
                {"$set": {"status": "queued", "updated_at": now,
                          "delivery_id": None, "agent_id": None,
                          "assigned_at": None, "deadline": None,
                          "auth_target": target, "auth_account": account,
                          "auth_request_id": None,
                          "blocked_reason": None}}).modified_count:
            db.event(doc["task_id"], "resumed_after_auth",
                     {"target": target, "host": host}, actor="auth-broker")
            resumed += 1
    return resumed


def _auth_attempt(task_id: str) -> dict[str, Any] | None:
    return db.db()["login_attempts"].find_one({"task_id": task_id})


def _close_auth_attempt(task_id: str, reason: str):
    """Give an expired/failed login attempt a terminal state with the task."""
    attempt = _auth_attempt(task_id)
    if not attempt or attempt.get("state") in ("LOGIN_FAILED", "AUTHENTICATED"):
        return True
    now = db.utcnow()
    from . import login
    if attempt.get("backend") == "playwright_dell" and (
            login.identity_lease_active(attempt, now) or
            (attempt.get("expires_at") and attempt["expires_at"].replace(tzinfo=None) > now.replace(tzinfo=None))):
        return False
    history = list(attempt.get("history") or [])
    history.append({"state": "LOGIN_FAILED", "at": now,
                    "evidence": config.redact(reason)[:1200]})
    changed = db.db()["login_attempts"].update_one(
        {"attempt_id": attempt["attempt_id"], "state": attempt["state"],
         "expires_at": attempt.get("expires_at")},
        {"$set": {"state": "LOGIN_FAILED", "last_error": config.redact(reason)[:1200],
                  "updated_at": now, "completed_at": now, "history": history[-20:]}},
    )
    if changed.modified_count != 1:
        return False
    # Reconcile can run after a process restart, before the Broker watcher gets
    # a turn. Release the persistent per-account login reservation as well.
    try:
        from . import login
        login._release_account(attempt, reason)
    except Exception:
        # The task must still be closed; the next Broker admission check will
        # retain the durable lock if the release could not be recorded.
        pass
    return True


def reconcile() -> dict[str, int]:
    """Recover tasks whose agent turn died, overran, or was never delivered."""
    now = db.utcnow()
    # MongoDB stores naive UTC datetimes (tz_aware=False); compare in the same
    # domain or Python raises "can't compare offset-naive and offset-aware".
    naive_now = now.replace(tzinfo=None)
    recovered = 0
    timed_out = 0
    failed_auth = 0
    recovery_after = config.get_int("BUGHUNT_DISPATCH_RECOVERY_SECONDS", 120)

    # An AUTH_LOGIN task whose attempt expired/failed must reach a terminal
    # state; it must not sit queued or assigned forever.
    for task in db.tasks().find({"category": "AUTH_LOGIN",
                                 "status": {"$in": list(ACTIVE) + ["queued"]}}):
        attempt = _auth_attempt(task["task_id"])
        if attempt is not None:
            from . import login
            if login.identity_lease_active(attempt, now):
                continue
        expired = attempt is None or (
            attempt.get("expires_at") and attempt["expires_at"] < naive_now)
        terminal = attempt is not None and attempt.get("state") in (
            "LOGIN_FAILED", "AUTHENTICATED")
        if attempt is not None and attempt.get("state") == "AUTHENTICATED":
            # The agent may still be committing; do not fail it here.
            continue
        if expired or terminal:
            state = (attempt or {}).get("state", "MISSING")
            reason = f"login attempt {state} before the task completed"
            if _close_auth_attempt(task["task_id"], reason) is False:
                continue
            complete(task["task_id"], status="failed", summary=reason,
                     confidence=0.0, agent_id="reconciler")
            db.event(task["task_id"], "auth_attempt_closed",
                     {"attempt_state": state}, actor="reconciler")
            failed_auth += 1

    # A specialist whose OpenBot turn ended without `bb task result` leaves the
    # task "running" until the 45-minute deadline.  Detect the completed turn
    # and release the slot now.
    from . import openbot

    grace = config.get_int("BUGHUNT_RESULT_GRACE_SECONDS", 90)
    for task in db.tasks().find({
            "status": {"$in": ["assigned", "running"]},
            "category": {"$ne": "AUTH_LOGIN"},
            "delivery_id": {"$ne": None}}):
        if openbot.delivery_status(task["delivery_id"]) != "completed":
            continue
        stamp = task.get("updated_at") or task.get("assigned_at")
        if stamp and (now.replace(tzinfo=None)
                      - stamp.replace(tzinfo=None)).total_seconds() < grace:
            continue
        attempts = int(task.get("attempts") or 0)
        if attempts < int(task.get("max_attempts") or 2):
            db.tasks().update_one(
                {"task_id": task["task_id"],
                 "status": {"$in": ["assigned", "running"]}},
                {"$set": {"status": "queued", "updated_at": now,
                          "assigned_at": None, "deadline": None,
                          "lease_until": None, "agent_id": None,
                          "delivery_id": None},
                 "$inc": {"recoveries": 1}})
            db.event(task["task_id"], "turn_ended_without_result",
                     {"delivery_id": task["delivery_id"],
                      "attempts": attempts}, actor="reconciler")
            recovered += 1
        else:
            complete(task["task_id"], status="failed",
                     summary="agent turn ended without a task result after max attempts",
                     confidence=0.0, agent_id="reconciler")
            recovered += 1

    # A full tick leases a task, then the Coordinator sends it. If no delivery
    # was recorded, put it back in the queue instead of waiting for the deadline.
    for task in db.tasks().find({"status": "assigned", "delivery_id": None,
                                 "assigned_at": {"$ne": None,
                                                 "$lt": now - timedelta(seconds=recovery_after)}}):
        if task.get("category") == "AUTH_LOGIN":
            attempt = _auth_attempt(task["task_id"])
            if not attempt or (attempt.get("expires_at") and
                               attempt["expires_at"] < naive_now):
                if _close_auth_attempt(task["task_id"],
                                    "login attempt expired before delivery") is False:
                    continue
                complete(task["task_id"], status="failed",
                         summary="login attempt expired before delivery",
                         confidence=0.0, agent_id="reconciler")
                failed_auth += 1
                continue
        db.tasks().update_one(
            {"task_id": task["task_id"], "status": "assigned",
             "delivery_id": None},
            {"$set": {"status": "queued", "updated_at": now,
                      "assigned_at": None, "deadline": None,
                      "lease_until": None, "agent_id": None},
             "$inc": {"recoveries": 1}},
        )
        db.event(task["task_id"], "dispatch_recovered",
                 {"reason": "no delivery recorded"}, actor="tick")
        recovered += 1

    for task in db.tasks().find({"status": {"$in": list(ACTIVE)},
                                 "deadline": {"$ne": None, "$lt": now}}):
        if task.get("category") == "AUTH_LOGIN":
            attempt = _auth_attempt(task["task_id"])
            if attempt is not None and attempt.get("state") == "AUTHENTICATED":
                continue
            if attempt is not None and attempt.get("state") not in {"LOGIN_FAILED", "AUTHENTICATED"}:
                from . import login
                valid = (attempt.get("expires_at") and attempt["expires_at"].replace(tzinfo=None) > naive_now)
                if valid or login.identity_lease_active(attempt, now):
                    review = attempt.get("state") in login.REVIEW_STATES and not login.identity_lease_active(attempt, now)
                    db.tasks().update_one({"task_id": task["task_id"]}, {"$set": {
                        "status": "needs_review" if review else "running",
                        "deadline": None if review else attempt.get("expires_at"), "updated_at": now}})
                    # This is the same login's active/review lifecycle. Never
                    # route it through the generic hunting-task retry below.
                    continue
            if attempt is None or attempt.get("state") in ("LOGIN_FAILED",) or (
                    attempt.get("expires_at") and attempt["expires_at"] < naive_now):
                if _close_auth_attempt(
                    task["task_id"],
                    "login attempt expired or failed before the task ended") is False:
                    continue
                complete(task["task_id"], status="failed",
                         summary="login attempt expired or failed before the task ended",
                         confidence=0.0, agent_id="reconciler")
                failed_auth += 1
                continue
        attempts = int(task.get("attempts") or 0)
        max_attempts = int(task.get("max_attempts") or 2)
        if attempts < max_attempts:
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": {"$in": list(ACTIVE)}},
                {"$set": {"status": "queued", "updated_at": now, "lease_until": None,
                          "agent_id": None},
                 "$inc": {"recoveries": 1}},
            )
            db.event(task["task_id"], "recovered", {"attempts": attempts}, actor="tick")
            recovered += 1
        else:
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": {"$in": list(ACTIVE)}},
                {"$set": {"status": "timeout", "updated_at": now, "lease_until": None}},
            )
            db.event(task["task_id"], "timeout", {"attempts": attempts}, actor="tick")
            timed_out += 1

    # An auth block has no deadline.  Reuse only a session that is proven to
    # authenticate the blocked host; otherwise keep one precise, deduped need.
    from . import auth
    auth_state = auth.reconcile_blocked()
    return {"recovered": recovered, "timed_out": timed_out,
            "resumed": auth_state.get("resumed", 0),
            "auth_waiting": auth_state.get("waiting", 0),
            "failed_auth": failed_auth}


def assign_for_dispatch(task_id: str, agent_id: str,
                        timeout_minutes: int | None = None) -> dict[str, Any] | None:
    """Lease a queued task to one agent immediately (used by native send)."""
    now = db.utcnow()
    task = db.tasks().find_one({"task_id": task_id, "status": "queued"})
    if not task:
        return None
    timeout = timeout_minutes or int(
        (task.get("budget") or {}).get("timeout_minutes")
        or config.get_int("BUGHUNT_TASK_TIMEOUT_MINUTES", 45))
    # AUTH_LOGIN gets a dispatch grace; its real deadline is set when the agent
    # actually starts, so time spent waiting in OpenBot's memory queue does not
    # consume the operational TTL.
    deadline_minutes = timeout + (30 if task.get("category") == "AUTH_LOGIN" else 0)
    updated = db.tasks().find_one_and_update(
        {"task_id": task_id, "status": "queued"},
        {"$set": {"status": "assigned", "assigned_at": now, "updated_at": now,
                  "deadline": now + timedelta(minutes=deadline_minutes),
                  "lease_until": now + timedelta(minutes=deadline_minutes + 10),
                  "agent_id": agent_id}},
        return_document=ReturnDocument.AFTER,
    )
    if updated:
        db.event(task_id, "dispatched", {"role": updated["agent_role"],
                                          "direct": True}, actor="login")
    return updated


def record_delivery(task_id: str, delivery_id: str, agent_id: str | None = None) -> None:
    db.tasks().update_one(
        {"task_id": task_id},
        {"$set": {"delivery_id": delivery_id, "updated_at": db.utcnow(),
                  **({"agent_id": agent_id} if agent_id else {})}})
    db.event(task_id, "delegated", {"delivery_id": delivery_id},
             actor="login")


def dispatch_failed(task_id: str, reason: str) -> None:
    db.tasks().update_one(
        {"task_id": task_id, "status": "assigned", "delivery_id": None},
        {"$set": {"status": "queued", "updated_at": db.utcnow(),
                  "assigned_at": None, "deadline": None, "lease_until": None,
                  "agent_id": None}})
    db.event(task_id, "dispatch_failed", {"reason": reason[:300]}, actor="login")


def _running_counts() -> tuple[int, dict[str, int], dict[str, int], int]:
    total = 0
    auth_running = 0
    per_program: dict[str, int] = {}
    per_agent: dict[str, int] = {}
    for doc in db.tasks().find({"status": {"$in": ["assigned", "running"]}},
                               {"program_name": 1, "category": 1,
                                "agent_role": 1}):
        total += 1
        if doc.get("category") == "AUTH_LOGIN":
            auth_running += 1
            continue
        key = doc.get("program_name") or "?"
        per_program[key] = per_program.get(key, 0) + 1
        role = doc.get("agent_role") or "?"
        per_agent[role] = per_agent.get(role, 0) + 1
    return total, per_program, per_agent, auth_running


def dispatch_plan(limit: int | None = None, roles: set[str] | None = None,
                  include_test: bool = True) -> list[dict[str, Any]]:
    """Lease tasks while holding a dispatch lock, so two ticks cannot overlap."""
    lock = db.acquire_lock("dispatch", 60)
    if not lock:
        return []
    try:
        return _dispatch_plan_locked(limit=limit, roles=roles,
                                     include_test=include_test)
    finally:
        db.release_lock("dispatch", lock)


def _dispatch_plan_locked(limit: int | None = None, roles: set[str] | None = None,
                          include_test: bool = True) -> list[dict[str, Any]]:
    """Atomically lease the next tasks that fit the two-worker budget.

    Pass 1 preserves fairness: at most one task per program while another
    program has queued work.  Pass 2 fills the remaining worker slot from the
    same program only when no other program can use it, so an idle worker is
    never left behind by a purely cosmetic fairness rule.

    AUTH_LOGIN is not an investigation: it bypasses the per-program limit and
    may use one reserved/overflow slot so a session refresh is not stuck behind
    two 45-minute hunts.
    """
    max_running = config.get_int("BUGHUNT_MAX_RUNNING", 2)
    resource = db.get_state('resource_guard',{})
    if isinstance(resource,dict) and resource.get('at') and (db.utcnow().replace(tzinfo=None)-resource['at'].replace(tzinfo=None)).total_seconds()<600:
        max_running=min(max_running,int(resource.get('dispatch_ceiling',2)))
    if max_running <= 0:
        return []
    per_program_max = config.get_int("BUGHUNT_MAX_PER_PROGRAM", 1)
    auth_overflow = config.get_int("BUGHUNT_AUTH_OVERFLOW", 1) == 1
    want = limit if limit is not None else config.get_int("BUGHUNT_DISPATCH_PER_TICK", 2)
    total, per_program, per_agent, auth_running = _running_counts()

    now = db.utcnow()
    plan: list[dict[str, Any]] = []
    # AUTH_LOGIN is owned by login.promote_next(), which enforces one shared
    # browser flow at a time. The generic dispatcher must never lease several.
    query: dict[str, Any] = {"status": "queued", "auth_required": False,
                             "category": {"$ne": "AUTH_LOGIN"}}
    if not include_test:
        query["test_mode"] = {"$ne": True}
    if roles is not None:
        query["agent_role"] = {"$in": sorted(roles)}
    raw_candidates = list(db.tasks().find(query, {"_id": 0}).sort(
        [("priority", -1), ("created_at", 1)]).limit(80))
    candidates: list[dict[str, Any]] = []
    for task in raw_candidates:
        from . import coverage
        if (coverage.host_blocked(task.get('program_name') or '', task.get('asset') or '')
                and not _verified_target_survives_host_cooldown(task)):
            continue
        if str(task.get("category") or "").upper() in intel.SECURITY_CATEGORIES:
            task = intel.ensure_task_intel(task)
            if not task.get("quality_gate_passed"):
                gate = task.get("quality_gate") or {}
                signature = '|'.join(sorted(gate.get('missing') or []))
                if task.get('last_gate_signature') != signature:
                    db.event(task["task_id"], "quality_gate_blocked",
                             {"missing": gate.get("missing") or [],
                              "action": gate.get("action")}, actor="tick")
                    db.tasks().update_one({'task_id':task['task_id']}, {'$set':{'last_gate_signature':signature}})
                if gate.get("action") == "enrichment":
                    discovery_id = intel.ensure_enrichment_task(task, action="enrichment")
                    discovery = get(discovery_id) if discovery_id else None
                    if discovery and discovery.get('status') in TERMINAL and not (discovery.get('result') or {}).get('conclusion') in {'BLOCKED_WAF','RATE_LIMITED'}:
                        db.tasks().update_one({'task_id':task['task_id'],'status':'queued'},
                            {'$set':{'status':'needs_review','completion_review':{
                                'reason':'discovery_finished_but_hypothesis_not_testable',
                                'discovery_task_id':discovery_id,'missing':gate.get('missing') or [],
                                'at':db.utcnow()}}})
                    elif not discovery_id and intel._noise_path(task.get('endpoint') or ''):
                        db.tasks().update_one({'task_id':task['task_id'],'status':'queued'},
                            {'$set':{'status':'needs_review','completion_review':{
                                'reason':'non_testable_noise_surface','missing':gate.get('missing') or [],
                                'at':db.utcnow()}}})
                continue
        if not hypotheses.is_dispatchable(task):
            # Keep underspecified work visible, but never hand it to a
            # specialist until the four-part security hypothesis is complete.
            contract = hypotheses.contract(task)
            if task.get("contract") != contract:
                db.tasks().update_one(
                    {"task_id": task["task_id"]},
                    {"$set": {"contract": contract, "updated_at": db.utcnow()}})
            continue
        candidates.append(task)

    planned: set[str] = set()

    def lease(task: dict[str, Any], per_program_limit: int,
              per_agent_limit: int = 1) -> bool:
        nonlocal total, auth_running
        if len(plan) >= want or total >= max_running:
            return False
        is_auth = task.get("category") == "AUTH_LOGIN"
        program = task.get("program_name") or "?"
        role = task.get("agent_role") or "?"
        if is_auth:
            if auth_running >= 1:
                return False
            if total >= max_running and not auth_overflow:
                return False
        else:
            if per_program.get(program, 0) >= per_program_limit:
                return False
            if per_agent.get(role, 0) >= per_agent_limit:
                return False
        timeout = int((task.get("budget") or {}).get("timeout_minutes") or
                      config.get_int("BUGHUNT_TASK_TIMEOUT_MINUTES", 45))
        updated = db.tasks().find_one_and_update(
            {"task_id": task["task_id"], "status": "queued"},
            {"$set": {"status": "assigned", "assigned_at": now, "updated_at": now,
                      "deadline": now + timedelta(minutes=timeout),
                      "lease_until": now + timedelta(minutes=timeout + 10)}},
            return_document=ReturnDocument.AFTER,
        )
        if not updated:
            return False
        if is_auth:
            auth_running += 1
        else:
            per_program[program] = per_program.get(program, 0) + 1
            per_agent[role] = per_agent.get(role, 0) + 1
        total += 1
        planned.add(task["task_id"])
        plan.append(updated)
        db.event(updated["task_id"], "dispatched", {"role": updated["agent_role"]},
                 actor="tick")
        return True

    # Fair pass: one per program and one per specialist agent.
    for task in candidates:
        if len(plan) >= want or total >= max_running:
            break
        lease(task, max(1, per_program_max), 1)
    # Utilisation pass: fill the second (and any remaining) worker slot when
    # no other program/agent has work.
    if len(plan) < want and total < max_running:
        for task in candidates:
            if task["task_id"] in planned:
                continue
            if len(plan) >= want or total >= max_running:
                break
            lease(task, max_running, max_running)
    return plan


def agent_packet(task: dict[str, Any], agent_id: str | None = None) -> str:
    """The exact message the Coordinator sends to a specialist."""
    from urllib.parse import urlparse

    task_id = task["task_id"]
    endpoint = task.get("endpoint") or ""
    parsed = urlparse(endpoint if "://" in endpoint else f"//{endpoint}")
    data_path = parsed.path or endpoint
    lines = [
        f"TASK {task_id} [{task['agent_role']}]" + (" [TEST MODE]" if task.get("test_mode") else ""),
        f"Program: {task['program_name']} | Asset: {task['asset']}",
        f"Category: {task['category']} | Priority: {task['priority']}",
        f"Target: {task.get('endpoint') or task['asset']}"
        + (f" | Parameter: {task['parameter']}" if task.get("parameter") else ""),
        "",
        "BRIEF:",
        task.get("brief") or task.get("title") or "",
        "",
        f"Budget: <= {task['budget'].get('max_requests', 200)} HTTP requests, "
        f"{task['budget'].get('timeout_minutes', 45)} minutes.",
        f"Start: bb task claim {task_id}",
        f"Read data: bb db endpoint --program \"{task['program_name']}\" --path \"{data_path}\"",
        f"Asset host: {task['asset']}",
        "",
        "SECURITY HYPOTHESIS:",
        task.get("vulnerability_hypothesis") or
        (task.get("hypothesis") or {}).get("vulnerability_hypothesis") or "",
        "Attack preconditions: " + (task.get("attack_preconditions") or
                                    (task.get("hypothesis") or {}).get("attack_preconditions") or ""),
        "Proposed safe test: " + (task.get("proposed_safe_test") or
                                  (task.get("hypothesis") or {}).get("proposed_safe_test") or ""),
        "Expected secure behavior: " + (task.get("expected_secure_behavior") or
                                        (task.get("hypothesis") or {}).get("expected_secure_behavior") or ""),
        "Baseline plan: " + (task.get("baseline_plan") or
                             (task.get("hypothesis") or {}).get("baseline_plan") or ""),
        "Validation criteria: " + (task.get("validation_criteria") or
                                   (task.get("hypothesis") or {}).get("validation_criteria") or ""),
    ]
    intel = task.get("target_intel") or {}
    if intel:
        lines.extend([
            "",
            "TARGET INTELLIGENCE:",
            f"source={intel.get('discovery_source')} kind={intel.get('url_kind')} "
            f"status={intel.get('observed_status')} "
            f"content_type={intel.get('content_type') or 'unknown'} "
            f"confidence={intel.get('confidence_score')}",
            f"known_functionality={intel.get('known_functionality')}",
            f"observed_parameters={', '.join(intel.get('observed_parameters') or []) or 'none'}",
            f"previously_tested={intel.get('previously_tested_hypotheses') or []}",
        ])
    from . import hypotheses as _hyp
    checklist = _hyp.QUALITY_CHECKLISTS.get(str(task.get("category") or "").upper()) or []
    if checklist:
        lines.append("")
        lines.append("QUALITY CHECKLIST:")
        lines.extend(f"- {item}" for item in checklist)
    from . import auth as _auth
    contexts = _auth.program_contexts(task.get("program_name") or "")
    if contexts:
        origin = contexts[0]["origin"]
        names = ", ".join(row["account"] for row in contexts[0]["accounts"])
        lines.append(
            f"Auth identities: {names} (program {task['program_name']}, "
            f"origin {origin}). Reuse them with bb auth request --target "
            f"{task['asset']} --account <name>. Never ask for a new account "
            f"because the host is a new subdomain; the broker verifies the "
            f"existing session against this host.")
    lines.extend([
        "Rules: /opt/watch/bug-hunters/AGENT_RULES.md . Only in-scope programs. "
        "Never contact the owner directly. Authenticated requests only through the broker "
        "(bb auth request ...). If authentication is missing: bb task need-auth ...",
        f"Finish: bb task result {task_id} --status completed --summary \"...\" "
        f"--confidence 0.0-1.0 --evidence <path> --details <json>",
        "Evidence format: for every exchange write a line 'REQUEST: <METHOD> <url>' "
        "and a line 'STATUS: <code>', plus the relevant response header/body excerpt. "
        "A summary such as 'P1 HTTP 302' alone is not auditable.",
        "Result contract: include baseline_request, test_request, actual_response, "
        "expected_behavior, observed_behavior, test_coverage, conclusion and confidence. "
        "Allowed conclusions: CONFIRMED_VULNERABILITY, CANDIDATE, TESTED_NEGATIVE, "
        "INCONCLUSIVE, BLOCKED_AUTH, BLOCKED_WAF, RATE_LIMITED, ACCESS_DENIED_UNCLASSIFIED, "
        "NOT_SENT, DISCOVERY_COMPLETE, ENDPOINT_NOT_FOUND, OUT_OF_SCOPE, TOOL_ERROR. "
        "For a stopped/not-sent test provide stop_reason, observed_behavior, test_coverage, "
        "confidence and the real evidence path; omit HTTP fields that never happened.",
        "Example details JSON: {\"baseline_request\":\"GET /path\","
        "\"test_request\":\"GET /path?param=marker\",\"actual_response\":\"HTTP 200 ...\","
        "\"expected_behavior\":\"...\",\"observed_behavior\":\"...\","
        "\"test_coverage\":\"what was and was not tested\","
        "\"conclusion\":\"TESTED_NEGATIVE\",\"confidence\":0.7}",
        "UA/WAF policy: read /opt/watch/bug-hunters/agents/HTTP_WAF_POLICY.md. "
        "Use bb intel observe; it records effective UA, transport, redirects, request count and block signals. "
        "A one-time --compare-ua is only for permitted client compatibility diagnosis; stop on denial, CAPTCHA or 429. "
        "A WAF block is BLOCKED_WAF, never TESTED_NEGATIVE. Report actual coverage and move to another task.",
    ])
    if task.get('category') in {'WATCH_PRIORITIZER','WATCH_SECURITY_RESEARCH','AUTH_LOGIN','VALIDATION'}:
        lines = [line for line in lines if not line.startswith(('Result contract:', 'Example details JSON:', 'Evidence format:'))]
        lines.append('Non-HTTP result schema: observed_behavior, test_coverage, confidence, conclusion and output_reference (created task IDs/research note/report path). Do not fabricate HTTP baseline/test fields. Attach the real output artifact as --evidence when available.')
    if task.get("test_mode"):
        lines.insert(1, "TEST MODE: fixture/integration task. Never notify the owner; "
                        "never request a real OTP; the broker uses the fixture source.")
    return "\n".join(lines)


def audit_completed(apply: bool = False) -> dict[str, Any]:
    """Re-check completed hunt tasks for real request evidence and validity.

    ``completed`` is a workflow state.  ``TESTED_WITH_EVIDENCE`` proves that an
    HTTP exchange exists.  ``VALID_NEGATIVE`` additionally proves that the
    claimed security behavior was reached.  Existing task status and historical
    conclusion are not rewritten by the audit; only the coverage meaning is
    corrected, with an append-only audit trail.
    """
    from . import coverage, validity

    rows = []
    tested = recon = no_evidence = meaningful = blocked_egress = incomplete = 0
    invalid_coverage = 0
    for task in db.tasks().find({"status": "completed",
                                 "category": {"$nin": list(NON_HUNT_CATEGORIES)},
                                 "test_mode": {"$ne": True}}, {"_id": 0}):
        result = task.get("result") or {}
        audit = coverage.audit_evidence(result.get("evidence") or [],
                                        result.get("details") or {})
        criterion = (coverage.TESTED_WITH_EVIDENCE
                     if audit["tested_with_evidence"] else coverage.NOT_TESTED)
        decision = validity.classify(
            task, details=result.get("details") or {}, audit=audit,
            conclusion=result.get("conclusion"))
        outcome = decision["coverage_outcome"]
        if not audit["tested_with_evidence"] and audit["files"]:
            result_quality = "INCOMPLETE_EVIDENCE"
            incomplete += 1
        elif not audit["files"]:
            result_quality = "NO_EVIDENCE"
        elif decision["status"] == validity.BLOCKED:
            result_quality = "BLOCKED"
        elif decision["status"] == validity.INSUFFICIENT:
            result_quality = "INSUFFICIENT_EVIDENCE"
            invalid_coverage += 1
        elif decision["status"] == validity.INCONCLUSIVE:
            result_quality = "INCONCLUSIVE"
            invalid_coverage += 1
        elif decision["status"] == validity.CANDIDATE:
            result_quality = "CANDIDATE"
        elif decision["status"] == validity.VALID_NEGATIVE:
            result_quality = criterion
        else:
            result_quality = "UNKNOWN"
            invalid_coverage += 1
        hypothesis = task.get("hypothesis") or {}
        row = {"task_id": task["task_id"], "agent": task.get("agent_role"),
               "program": task.get("program_name"), "asset": task.get("asset"),
               "url": task.get("endpoint"), "endpoint": task.get("endpoint"),
               "account": task.get("authenticated_account") or task.get("auth_account"),
               "hypothesis": task.get("vulnerability_hypothesis") or
               hypothesis.get("vulnerability_hypothesis") or "",
               "safe_test": task.get("proposed_safe_test") or
               hypothesis.get("proposed_safe_test") or "",
               "expected_behavior": task.get("expected_secure_behavior") or
               hypothesis.get("expected_secure_behavior") or "",
               "observed_behavior": task.get("observed_behavior") or
               (result.get("details") or {}).get("observed_behavior") or "",
               "evidence": result.get("evidence") or [],
               "criterion": criterion, "result_quality": result_quality,
               "tested": audit["tested_with_evidence"],
               "validity_status": decision["status"],
               "coverage_eligible": decision["coverage_eligible"],
               "security_behavior_reached": decision["security_behavior_reached"],
               "validity_reasons": decision["reasons"],
               "files": audit["files"], "request_lines": audit["request_lines"],
               "request_count": audit.get("request_count", 0),
               "outcome": outcome,
               "summary": (result.get("summary") or "")[:160]}
        rows.append(row)
        if audit["tested_with_evidence"]:
            tested += 1
            if decision["status"] == validity.BLOCKED:
                blocked_egress += 1
            elif decision["status"] == validity.VALID_NEGATIVE:
                meaningful += 1
            elif result_quality == "RECON_ONLY":
                recon += 1
        elif audit["files"] == 0:
            no_evidence += 1
        else:
            recon += 1
        if apply:
            db.tasks().update_one(
                {"task_id": task["task_id"]},
                {"$set": {"tested": audit["tested_with_evidence"],
                          "validation": ("tested" if audit["tested_with_evidence"]
                                         else "not_tested"),
                          "evidence_criterion": criterion,
                          "evidence_audit": audit,
                          "test_validity": decision,
                          "coverage_interpretation": decision["status"],
                          "coverage_eligible": decision["coverage_eligible"],
                          "coverage_outcome": outcome}})
            coverage.record(task, tested=audit["tested_with_evidence"],
                            outcome=outcome, validity=decision)
    return {"tasks": len(rows), "tested": tested,
            "tested_with_evidence": tested,
            "meaningful": meaningful, "waf_blocked": blocked_egress,
            "invalid_coverage": invalid_coverage,
            "recon_or_not_applicable": recon, "incomplete_evidence": incomplete,
            "no_evidence": no_evidence,
            "applied": apply, "rows": rows}


def _failure_class(task: dict[str, Any]) -> str:
    """Classify a failure from durable task/result/event facts, not guesses."""
    category = str(task.get("category") or "").upper()
    result = task.get("result") or {}
    text = " ".join(str(value or "") for value in (
        result.get("summary"), task.get("blocked_reason"),
        (result.get("details") or {}).get("reason"))).lower()
    if category == "AUTH_LOGIN" or any(word in text for word in (
            "login", "authentication", "authorization", "session", "otp",
            "cookie", "identity", "password")):
        return "AUTHENTICATION"
    if any(word in text for word in ("dispatch", "delivery", "no agent",
                                     "send_error", "not delivered")):
        return "DISPATCH"
    if any(word in text for word in ("openbot", "cdp", "agent turn", "timeout",
                                     "tool", "browser", "model")):
        return "TOOL_OR_MODEL"
    return "UNKNOWN"


def audit_lifecycle(apply: bool = False) -> dict[str, Any]:
    """Audit completed evidence and explain failed/timeout task causes."""
    result = audit_completed(apply=apply)
    failed_rows: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for task in db.tasks().find({"status": {"$in": ["failed", "timeout"]}},
                                {"_id": 0}):
        kind = _failure_class(task)
        counts[kind] = counts.get(kind, 0) + 1
        task_result = task.get("result") or {}
        failed_rows.append({
            "task_id": task.get("task_id"), "program": task.get("program_name"),
            "agent": task.get("agent_role"), "category": task.get("category"),
            "status": task.get("status"), "failure_class": kind,
            "summary": str(task_result.get("summary") or
                            task.get("blocked_reason") or "")[:500],
            "evidence": task_result.get("evidence") or [],
        })
    result.update({"failed_tasks": len(failed_rows),
                   "failed_by_reason": counts, "failed_rows": failed_rows})
    return result


def stats() -> dict[str, Any]:
    pipeline = [{"$group": {"_id": "$status", "n": {"$sum": 1}}}]
    counts = {row["_id"]: row["n"] for row in db.tasks().aggregate(pipeline)}
    return {
        "counts": counts,
        "open": sum(counts.get(s, 0) for s in OPEN_STATES),
        "running": counts.get("running", 0),
        "assigned": counts.get("assigned", 0),
        "blocked_auth": counts.get("blocked_auth", 0),
        "blocked_waf": counts.get('blocked_waf',0),
        "blocked_rate_limit": counts.get('blocked_rate_limit',0),
        "blocked": sum(counts.get(s,0) for s in ('blocked_auth','blocked_waf','blocked_rate_limit','waiting_for_human')),
        "needs_review": counts.get("needs_review", 0),
        "completed": counts.get("completed", 0),
        "completed_tested": db.tasks().count_documents(
            {"status": "completed", "category": {"$ne": "AUTH_LOGIN"},
             "$or": [{"evidence_criterion": "TESTED_WITH_EVIDENCE"},
                     {"evidence_criterion": {"$exists": False},
                      "validation": "tested"}]}),
        "completed_untested": db.tasks().count_documents(
            {"status": "completed", "category": {"$ne": "AUTH_LOGIN"},
             "$nor": [{"evidence_criterion": "TESTED_WITH_EVIDENCE"},
                      {"evidence_criterion": {"$exists": False},
                       "validation": "tested"}]}),
        "hypothesis_required": db.tasks().count_documents(
            {"status": "queued", "contract.ready": {"$ne": True},
             "category": {"$nin": ["AUTH_LOGIN", "VALIDATION"]}}),
        "failed": counts.get("failed", 0) + counts.get("timeout", 0),
    }
