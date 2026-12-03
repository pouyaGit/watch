"""Durable task queue for the Watch bug-hunter agents.

The queue is deliberately independent of any single agent process: a task
survives an OpenBot restart, a crashed specialist turn, and a lost LLM reply.
Every state change is atomic and every transition is appended to
``task_events`` for audit.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from . import config, coverage, db, hypotheses, intel, ownership, testmode


def _waf_egress_proxies_for(host: str):
    """True-ish if `host` is routed through the clean WAF egress (proxy)."""
    if not host:
        return None
    try:
        from . import http_policy
        return http_policy._waf_egress_proxies(host)
    except Exception:
        return None

TERMINAL = {"completed", "failed", "cancelled", "timeout", "rejected", "blocked_waf", "blocked_rate_limit", "not_sent"}
ACTIVE = {"assigned", "running"}
OPEN_STATES = {"queued", "assigned", "running", "blocked_auth",
               "waiting_for_human", "needs_review"}
# Non-hunt work has its own durable output (research notes, validation state),
# so it is not held to the request/response evidence rule for a hunt.
NON_HUNT_CATEGORIES = {"AUTH_LOGIN", "VALIDATION", "WATCH_SECURITY_RESEARCH",
                       "WATCH_PRIORITIZER", "WATCH_ENRICHMENT",
                       "WATCH_DISCOVERY", "WATCH_INVESTIGATION"}

ROLE_AGENT_FALLBACK = {
    "WATCH_COORDINATOR": "WATCH_COORDINATOR",
    "WATCH_PRIORITIZER": "Prioritizer & High-Value Target Finder",
    "WATCH_IDOR_BAC": "IDOR & Broken Access Control",
    "WATCH_SSRF": "SSRF & Blind SSRF",
    "WATCH_XSS": "XSS & Client-Side Injection",
    "WATCH_MASS_ASSIGNMENT": "Mass Assignment & Parameter Pollution",
}


_WAF_PROXY_AVAILABLE: bool | None = None


def _waf_proxy_available() -> bool:
    """True when a clean SOCKS5 egress is configured for WAF-blocked hosts
    (the Guard routes those through it). Read once from /etc/bughunt/proxy.env."""
    global _WAF_PROXY_AVAILABLE
    if _WAF_PROXY_AVAILABLE is None:
        ok = False
        try:
            with open("/etc/bughunt/proxy.env", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip().startswith("HUNT_PROXY_HOST=") and line.strip() != "HUNT_PROXY_HOST=":
                        ok = True
                        break
        except OSError:
            ok = False
        _WAF_PROXY_AVAILABLE = ok
    return _WAF_PROXY_AVAILABLE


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


def checker_readiness(task: dict[str, Any], *, broker_health=None) -> dict[str, Any]:
    """Read the public checker's prerequisites without leasing or probing it."""
    from . import auth, checker_baseline
    try:
        result = checker_baseline.readiness(task)
    except Exception:
        # A malformed deferred packet must not interrupt unrelated dispatch.
        result = {"ready": False, "reason": "checker_readiness_unavailable",
                  "blockers": ["checker_readiness_unavailable"], "checks": {}}
    try:
        health = broker_health if broker_health is not None else auth.broker_call("/health", timeout=3)
    except Exception:
        health = {}
    health = health if isinstance(health, dict) else {}
    capabilities = health.get("capabilities")
    capabilities = capabilities if isinstance(capabilities, dict) else {}
    usable = (health.get("status") == "ok" and
              capabilities.get("checker_baseline_v1") == checker_baseline.VERSION)
    blockers = list(result.get("blockers") or [])
    if not result.get("ready") and not blockers:
        blockers.append(result.get("reason") or "checker_prerequisites_missing")
    if not usable:
        blockers.append("broker_execution_unavailable")
    result = {**result, "ready": not blockers, "blockers": blockers,
              "reason": blockers[0] if blockers else "ready",
              "checks": {**(result.get("checks") or {}), "broker_execution_usable": usable},
              "checked_at": db.utcnow(), "request_count": 0}
    return result


def _record_checker_readiness(task: dict[str, Any], result: dict[str, Any]) -> None:
    """Keep deferred work queued, recording only changed admission reasons."""
    stable = {key: result.get(key) for key in ("ready", "reason", "blockers", "checks", "retry_at")}
    signature = hashlib.sha256(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()
    previous = (task.get("metadata") or {}).get("checker_readiness") or {}
    if previous.get("signature") == signature:
        return
    state = {**result, "signature": signature}
    changed = db.tasks().update_one(
        {"task_id": task["task_id"], "status": "queued"},
        {"$set": {"metadata.checker_readiness": state}})
    if changed.modified_count:
        db.event(task["task_id"], "discovery_ready" if result["ready"] else "discovery_deferred",
                 {"reason": result["reason"], "blockers": result["blockers"],
                  "retry_at": result.get("retry_at"), "request_count": 0}, actor="scheduler")


def defer_checker(task: dict[str, Any], agent_id: str, gate: dict[str, Any]) -> bool:
    """Return an assigned but provably unsent checker to prerequisite waiting."""
    from . import checker_baseline
    if (not checker_baseline.is_checker_task(task) or task.get("agent_id") != agent_id or
            task.get("status") not in ACTIVE or "checker_baseline_attempt" in task):
        return False
    try:
        attempts = int(task.get("attempts") or 0)
    except (TypeError, ValueError):
        return False
    changes = {"status": "queued", "agent_id": None, "delivery_id": None,
               "assigned_at": None, "started_at": None, "deadline": None,
               "lease_until": None, "updated_at": db.utcnow(),
               "metadata.checker_readiness": gate}
    # claim() increments attempts when it changes assigned -> running. Return
    # that worker claim only when no transport reservation ever existed.
    if task["status"] == "running" and attempts > 0:
        changes["attempts"] = attempts - 1
    result = db.tasks().update_one(
        {"task_id": task["task_id"], "status": task["status"], "agent_id": agent_id,
         "attempts": task.get("attempts", 0), "checker_baseline_attempt": {"$exists": False}},
        {"$set": changes})
    if not result.modified_count:
        return False
    db.event(task["task_id"], "discovery_deferred", {
        "reason": gate.get("reason"), "blockers": gate.get("blockers") or [],
        "request_count": 0, "worker_claim_returned": task["status"] == "running"}, actor=agent_id)
    return True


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


def _lab_task_intel(program: str, asset: str, endpoint: str,
                    target_intel: dict[str, Any] | None) -> dict[str, Any] | None:
    """Attach only an existing exact-path GET observation to manual lab tasks."""
    from urllib.parse import urlsplit
    from . import lab_scope
    if not lab_scope.enabled() or target_intel:
        return target_intel
    parsed = urlsplit(endpoint)
    record = intel.get(program, asset, parsed.path or "/", method="GET")
    if not isinstance(record, dict) or record.get("observation_level") != "http_verified":
        return target_intel
    if record.get("endpoint_valid") is False or record.get("waf_blocked") is True:
        return target_intel
    status = record.get("final_status") or record.get("observed_status")
    if not isinstance(status, int) or not 200 <= status < 300:
        return target_intel
    return record


def _recoverable_duplicate(existing: dict[str, Any], candidate: dict[str, Any],
                           key: str) -> dict[str, Any] | None:
    """Create a bounded new Task only for a never-delivered operational failure.

    A retry requires fresh verified Watch evidence, a passing quality gate,
    current scope, an automatable specialist and ready authentication when
    needed. Old Task results and evidence are left intact.
    """
    result = existing.get("result") or {}
    details = result.get("details") or {}
    evidence = result.get("evidence") or []
    intel_doc = candidate.get("target_intel") or {}
    if (existing.get("status") != "failed" or
            details.get("agent_unavailable") is not True or
            existing.get("delivery_id") or int(existing.get("request_count") or 0) > 0 or
            evidence or candidate.get("quality_gate_passed") is not True or
            intel_doc.get("observation_level") != "http_verified"):
        return None
    observed = intel_doc.get("last_observed")
    if isinstance(observed, str):
        try:
            observed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not observed:
        return None
    now = db.utcnow()
    observed_at = observed.replace(tzinfo=None) if getattr(observed, "tzinfo", None) else observed
    if not isinstance(observed_at, datetime) or (now.replace(tzinfo=None)-observed_at) > timedelta(hours=24):
        return None
    program, asset = str(candidate.get("program_name") or ""), str(candidate.get("asset") or "")
    from urllib.parse import urlsplit
    host = (urlsplit(candidate.get("endpoint") or "").hostname or asset).lower()
    try:
        from . import auth, openbot, ownership
        if not auth.host_in_program_scope(program, host):
            return None
        specialist = openbot.resolve(candidate.get("agent_role") or "") or {}
        if not specialist.get("agent_id") or not specialist.get("allow_automation"):
            return None
        if candidate.get("auth_required") is True and _auth_dispatch_problem(candidate):
            return None
        decision = ownership.evaluate(candidate)
        if not decision.get("allowed"):
            return None
    except Exception:
        return None
    root_task = (existing.get("metadata") or {}).get("recovery_of") or existing.get("task_id")
    recoveries = list(db.tasks().find({"metadata.recovery_of": root_task},
        {"_id": 0, "task_id": 1, "status": 1, "created_at": 1,
         "result.details.agent_unavailable": 1}).sort("created_at", -1).limit(3))
    if len(recoveries) >= 2 or any(row.get("status") in
            {"queued", "assigned", "running"} for row in recoveries):
        return None
    delay = timedelta(minutes=15 if recoveries else 5)
    last_at = (recoveries[0].get("created_at") if recoveries else
               existing.get("finished_at") or existing.get("updated_at") or existing.get("created_at"))
    if last_at and (now.replace(tzinfo=None)-last_at.replace(tzinfo=None)) < delay:
        return None
    revision = (intel_doc.get("material_evidence_revision") or
        intel_doc.get("response_fingerprint") or intel_doc.get("body_fingerprint") or
        str(intel_doc.get("observed_status") or "")+":"+
        ",".join(sorted(str(x).lower() for x in intel_doc.get("observed_parameters") or [])))
    attempt_number = len(recoveries)+1
    candidate["dedupe_key"] = hashlib.sha256(
        f"{key}|recovery:{root_task}:{attempt_number}:{revision}".encode()).hexdigest()[:40]
    candidate["parent_task_id"] = existing.get("task_id")
    candidate.setdefault("metadata", {}).update({
        "recovery_of": root_task, "recovery_attempt": attempt_number,
        "recovery_reason": "prior specialist was unavailable before delivery",
        "recovery_evidence_revision": hashlib.sha256(str(revision).encode()).hexdigest()[:24]})
    candidate["title"] = (str(candidate.get("title") or "Investigation")+
                           f" (bounded recovery {attempt_number})")[:200]
    return existing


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
    from . import lab_scope
    lab_problem = lab_scope.task_spec_problem(program, asset, endpoint)
    if lab_problem:
        raise ValueError(lab_problem)
    target_intel = _lab_task_intel(program, asset, endpoint, target_intel)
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
    task_context = coverage.context_key({"metadata": metadata or {},
        "auth_account": auth_account, "authenticated_account": authenticated_account,
        "owner_account": owner_account})
    if task_context:
        key = hashlib.sha256(f"{key}|context={task_context}".encode()).hexdigest()[:40]
    if scoped and not force and not task_context:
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
    metadata = dict(metadata or {})
    # An owner-created run Task carries the run id without requiring every
    # caller to repeat it in metadata.  The Tool Runner and Guard use this to
    # share the owner's run-level request ceiling.
    if "run_id" not in metadata and str(created_by).startswith("owner:"):
        run_id = str(created_by).split(":", 1)[1].strip()
        if run_id:
            metadata["run_id"] = run_id
    if str(category or "").upper() in (intel.SECURITY_CATEGORIES |
                                       {"WATCH_INVESTIGATION"}):
        # New tasks participate in shared hypothesis ownership. Historical
        # queued work keeps its old identity and is not mass-cancelled.
        metadata.setdefault("ownership_v1", True)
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
        "metadata": metadata,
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
    if lab_scope.enabled():
        doc["lab_context"] = lab_scope.CONTEXT
    doc["contract"] = hypotheses.contract(doc)
    try:
        db.tasks().insert_one(doc)
        if lab_scope.enabled():
            lab_scope.initialize_budget(doc["task_id"], max_requests)
    except DuplicateKeyError:
        existing = db.tasks().find_one({"dedupe_key": key})
        if existing:
            recovered = _recoverable_duplicate(existing, doc, key)
            if recovered:
                try:
                    db.tasks().insert_one(doc)
                    if lab_scope.enabled():
                        lab_scope.initialize_budget(doc["task_id"], max_requests)
                    db.event(doc["task_id"], "created", {
                        "role": agent_role, "priority": doc["priority"],
                        "recovery_of": existing.get("task_id"),
                        "recovery_attempt": (doc.get("metadata") or {}).get("recovery_attempt")},
                        actor="bounded-operational-recovery")
                    return doc, True
                except DuplicateKeyError:
                    # A racing Scheduler already created the same recovery.
                    duplicate = db.tasks().find_one({
                        "metadata.recovery_of": (existing.get("metadata") or {}).get(
                            "recovery_of") or existing.get("task_id"),
                        "metadata.recovery_attempt": (doc.get("metadata") or {}).get(
                            "recovery_attempt")})
                    if duplicate:
                        return duplicate, False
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
    """A specialist starts work. Idempotent.

    The ownership check is a second line of defence after dispatch: it stops a
    duplicate task that was leased before the shared claim existed, and it lets
    an explicit independent validation share the claim without creating a
    duplicate Finding.
    """
    from . import lab_scope
    from . import ownership
    held = lab_scope.hold_problem("Task claim") if lab_scope.enabled() else None
    if held:
        db.event(task_id, "claim_denied_operator_hold",
                 {"reason": held}, actor=agent_id or "agent")
        return None
    existing = db.tasks().find_one({"task_id": task_id})
    if existing:
        assigned = existing.get("agent_id")
        if assigned and agent_id and assigned != agent_id:
            db.event(task_id, "claim_denied_wrong_agent",
                     {"assigned_agent_id": assigned,
                      "claiming_agent_id": agent_id}, actor=agent_id or "agent")
            return None
        if existing.get("auth_required") is True:
            # An authenticated Task may only be claimed from the native
            # delivery the Scheduler actually sent. A direct chat self-claim,
            # an old delivery or a delivery addressed to another Agent cannot
            # manufacture the ownership that the Broker/Guard require.
            from . import openbot
            if not agent_id:
                db.event(task_id, "claim_denied_agent_required",
                         {"reason": "authenticated task claim requires the native Agent"},
                         actor="agent")
                return None
            delivery_id = str(existing.get("delivery_id") or "")
            if not delivery_id:
                db.event(task_id, "claim_denied_delivery_required",
                         {"reason": "authenticated task requires a Scheduler delivery"},
                         actor=agent_id)
                return None
            if not openbot.delivery_is_active_for_agent(agent_id, delivery_id):
                db.event(task_id, "claim_denied_stale_delivery",
                         {"delivery_id": delivery_id},
                         actor=agent_id)
                return None
    if existing and str(existing.get("category") or "").upper() in (
            intel.SECURITY_CATEGORIES | {"WATCH_INVESTIGATION"}):
        decision = ownership.evaluate(existing, agent_id=agent_id or "")
        if not decision.get("allowed"):
            db.event(task_id, "claim_denied_duplicate_hypothesis",
                     {"reason": decision.get("reason"),
                      "owner_task_id": decision.get("owner_task_id"),
                      "root_cause_key": decision.get("root_cause_key"),
                      "duplicate_finding_id": decision.get("duplicate_finding_id")},
                     actor=agent_id or "agent")
            raise SystemExit(
                "hypothesis_duplicate: " + str(decision.get("reason")) +
                "; owner=" + str(decision.get("owner_task_id") or
                                  decision.get("duplicate_finding_id") or "unknown"))
        db.tasks().update_one(
            {"task_id": task_id},
            {"$set": {"metadata.ownership": decision,
                      "metadata.ownership_v1": True}})
    now = db.utcnow()
    lease = {}
    if existing and not existing.get("deadline"):
        deadline = now + timedelta(minutes=int(
            (existing.get("budget") or {}).get("timeout_minutes") or 45))
        lease = {"deadline": deadline, "lease_until": deadline}
    doc = db.tasks().find_one_and_update(
        {"task_id": task_id, "status": {"$in": ["queued", "assigned"]}},
        {"$set": {"status": "running", "agent_id": agent_id,
                  "started_at": now, "updated_at": now, **lease},
         "$inc": {"attempts": 1}},
        return_document=ReturnDocument.AFTER,
    )
    if doc:
        if str(doc.get("category") or "").upper() in (
                intel.SECURITY_CATEGORIES | {"WATCH_INVESTIGATION"}):
            decision = ownership.claim(doc, agent_id or "")
            if not decision.get("allowed"):
                db.tasks().update_one({"task_id": task_id, "status": "running", "agent_id": agent_id},
                                      {"$set": {"status": "queued", "agent_id": None,
                                                "started_at": None, "lease_until": None,
                                                "deadline": None, "updated_at": db.utcnow()}})
                db.event(task_id, "claim_denied_ownership_race", decision, actor=agent_id or "agent")
                return None
        db.event(task_id, "started", {"agent_id": agent_id}, actor=agent_id or "agent")
    return doc


def note(task_id: str, text: str, actor: str = "agent") -> None:
    db.tasks().update_one({"task_id": task_id},
                          {"$set": {"last_note": config.redact(text)[:2000],
                                    "updated_at": db.utcnow()}})
    db.event(task_id, "note", {"text": config.redact(text)[:2000]}, actor=actor)


_EVIDENCE_MAX_FILES = 50
_EVIDENCE_MAX_BYTES = 50 * 1024 * 1024


def normalize_evidence_paths(task_id: str,
                             evidence: Iterable[str] | None) -> tuple[list[str], list[str], list[str]]:
    """Make every evidence reference real and readable by the next Agent.

    Agents execute in their own OpenBot workspace, so a result can reference a
    file there while its final answer cites a canonical report path that does
    not exist (the T-20261105-a226fb failure).  Keep the original artifact,
    copy it under ``REPORTS/evidence/<task_id>/`` when it lives outside the
    reports tree, and drop unresolved paths from the stored result instead of
    handing a fabricated reference to the Coordinator or Validator.
    """
    reports = config.REPORTS.resolve()
    target = reports / "evidence" / task_id
    paths: list[str] = []
    missing: list[str] = []
    copied: list[str] = []
    budget = _EVIDENCE_MAX_BYTES
    for raw in (evidence or []):
        raw_text = config.redact(str(raw))
        source = Path(raw_text)
        if not source.is_absolute() and source.exists():
            source = source.resolve()
        if not source.exists():
            alternate = config.REPORTS / raw_text
            if alternate.exists():
                source = alternate
        if not source.exists():
            missing.append(raw_text)
            continue
        try:
            resolved = source.resolve()
        except OSError:
            resolved = source
        if str(resolved).startswith(str(reports) + os.sep):
            paths.append(str(resolved))
            continue
        if resolved.is_dir():
            files = [row for row in resolved.rglob("*") if row.is_file()][:_EVIDENCE_MAX_FILES]
            relative_root = resolved
        else:
            files = [resolved]
            relative_root = resolved.parent
        for artifact in files:
            try:
                size = artifact.stat().st_size
            except OSError:
                missing.append(str(artifact))
                continue
            if size > budget:
                missing.append(f"{artifact} (evidence copy budget exceeded)")
                continue
            budget -= size
            try:
                relative = artifact.relative_to(relative_root)
            except ValueError:
                relative = Path(artifact.name)
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
            if not destination.exists():
                try:
                    shutil.copy2(artifact, destination)
                except OSError:
                    missing.append(str(artifact))
                    continue
            try:
                destination.chmod(0o640)
                if os.geteuid() == 0:
                    import grp
                    os.chown(destination, -1, grp.getgrnam("openbot").gr_gid)
            except (OSError, KeyError):
                pass
            if str(destination) not in paths:
                paths.append(str(destination))
            if str(destination) not in copied:
                copied.append(str(destination))
    return list(dict.fromkeys(paths)), missing, copied


def _premature_empty_completion(task: dict[str, Any] | None, *, status: str,
                                summary: str, evidence: Iterable[str] | None,
                                details: dict[str, Any] | None,
                                now) -> bool:
    """Detect a ``done`` result sent before the Agent ran anything.

    T-20261105-d7728d was dispatched at 15:20:22.330 and stored as
    ``completed``/``done`` ten milliseconds later with no HTTP, no evidence and
    no details.  That is not a test; it permanently consumed a discovery slot.
    Requeue this narrow class once.  A real negative, an explicit stop, or an
    empty result after a normal work interval still goes through the normal
    contract/needs_review path.
    """
    if status != "completed" or not task or task.get("test_mode"):
        return False
    if list(evidence or []) or (details or {}):
        return False
    if str(summary or "").strip().lower() not in {"done", "completed", "ok", "finished"}:
        return False
    if task.get("category") not in (intel.SECURITY_CATEGORIES | {"WATCH_ENRICHMENT"}):
        return False
    # Only a task that actually went through dispatch is eligible.  A manual
    # task/test completing immediately must keep the existing review path.
    if not db.task_events().find_one(
            {"task_id": task.get("task_id"), "kind": "dispatched"}, {"_id": 1}):
        return False
    assigned = task.get("assigned_at") or task.get("updated_at")
    if not assigned:
        return False
    try:
        elapsed = (now.replace(tzinfo=None) - assigned.replace(tzinfo=None)).total_seconds()
    except (TypeError, AttributeError):
        return False
    if elapsed > 120:
        return False
    return int(task.get("premature_requeues") or 0) < 1


def request_accounting(task_id: str, details: dict[str, Any] | None) -> dict[str, Any] | None:
    """Reconcile the Agent's own count with the root-owned Guard ledger."""
    try:
        from . import guard
        usage = guard.usage(task_id)
        if not isinstance(usage, dict) or usage.get("ok") is False or "used" not in usage:
            return None
        reported = (details or {}).get("request_count")
        if reported is None:
            reported = (details or {}).get("requests")
        try:
            reported_int = int(reported) if reported is not None else None
        except (TypeError, ValueError):
            reported_int = None
        used = int(usage.get("used") or 0)
        return {
            "authority": "watch-guard-sqlite",
            "guard_used": used,
            "guard_limit": int(usage.get("limit") or 0),
            "guard_admitted": int(usage.get("admitted") or 0),
            "guard_denied": int(usage.get("denied") or 0),
            "guard_refunded": int(usage.get("refunded") or 0),
            "agent_reported": reported_int,
            "delta": (used - reported_int if reported_int is not None else None),
        }
    except Exception:
        return None


SPECIALTY_EVIDENCE_CATEGORIES = {
    "WATCH_XSS", "WATCH_SSRF", "WATCH_IDOR_BAC", "WATCH_INJECTION",
    "WATCH_MASS_ASSIGNMENT", "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD",
}
CLAIM_CONCLUSIONS = {"TESTED_NEGATIVE", "CANDIDATE", "CONFIRMED_VULNERABILITY"}


def _evidence_rework_task(task: dict[str, Any], missing: list[str],
                          reason: str) -> str | None:
    """Queue one bounded evidence-acquisition successor for a failed claim.

    A completed claim that the validity classifier cannot support must not sit
    forever in ``needs_review``.  The successor is read-only, owned by the same
    specialist, capped to six requests, and records the missing evidence
    contract explicitly.  It never fabricates a clean result.
    """
    if not task or task.get("test_mode"):
        return None
    category = str(task.get("category") or "").upper()
    if category not in SPECIALTY_EVIDENCE_CATEGORIES:
        return None
    if (task.get("metadata") or {}).get("rework_of"):
        return None
    existing = db.tasks().find_one(
        {"metadata.rework_of": task.get("task_id"),
         "status": {"$in": list(OPEN_STATES)}}, {"task_id": 1})
    if existing:
        return existing.get("task_id")
    missing = [str(item) for item in missing if str(item).strip()][:8]
    brief = (
        "EVIDENCE REWORK — read-only baseline/control acquisition. "
        "Do not send attack payloads.\n"
        f"Original Task: {task.get('task_id')}\n"
        f"Target: {task.get('endpoint') or task.get('asset')}\n"
        f"Reason: {reason}\n"
        f"Missing evidence: {', '.join(missing) or 'two attributable exchanges'}\n"
        "Record a baseline request and one benign control/probe in the same "
        "evidence file with explicit lines `REQUEST: <METHOD> <url>` and "
        "`STATUS: <code>`, plus the relevant response body/headers. For a "
        "negative or candidate, retain both application responses; a summary "
        "string or request counter is not evidence. Keep every request inside "
        "the Task budget and the Guard. Finish with `bb task result` and state "
        "the actual observed behavior, or stop with the precise blocked reason."
    )
    try:
        doc, made = create(
            program=str(task.get("program_name") or ""),
            asset=str(task.get("asset") or ""),
            endpoint=str(task.get("endpoint") or ""),
            category="WATCH_ENRICHMENT",
            agent_role=str(task.get("agent_role") or "WATCH_SECURITY_RESEARCH"),
            title=f"Evidence rework: {task.get('task_id')}",
            brief=brief, priority=max(55, int(task.get("priority") or 50)),
            parameter=str(task.get("parameter") or ""),
            behavior=str(task.get("test_behavior") or ""),
            auth_required=bool(task.get("auth_required")),
            auth_target=str(task.get("auth_target") or ""),
            auth_account=str(task.get("auth_account") or ""),
            authenticated_account=str(task.get("authenticated_account") or ""),
            owner_account=str(task.get("owner_account") or ""),
            created_by="evidence-rework",
            parent_task_id=task.get("task_id"),
            target_intel=task.get("target_intel") or {},
            max_requests=6, timeout_minutes=20,
            metadata={"rework_of": task.get("task_id"),
                      "evidence_rework": True, "missing": missing,
                      "reason": reason},
            force=True,
        )
    except Exception:
        return None
    task_id = doc.get("task_id") if made else None
    if task_id:
        db.event(task_id, "evidence_rework_created",
                 {"original_task": task.get("task_id"), "reason": reason,
                  "missing": missing}, actor="result-contract")
    return task_id


def complete(task_id: str, *, status: str, summary: str,
             confidence: float | None = None,
             evidence: Iterable[str] | None = None,
             details: dict[str, Any] | None = None,
             agent_id: str | None = None) -> dict[str, Any] | None:
    if status not in {"completed", "failed", "needs_review"}:
        raise SystemExit("result status must be completed, failed or needs_review")
    now = db.utcnow()
    task_doc = db.tasks().find_one({"task_id": task_id})
    if _premature_empty_completion(task_doc, status=status, summary=summary,
                                   evidence=evidence, details=details, now=now):
        db.tasks().update_one(
            {"task_id": task_id, "status": {"$in": ["assigned", "running", "queued"]}},
            {"$set": {"status": "queued", "assigned_at": None, "deadline": None,
                      "lease_until": None, "agent_id": None, "delivery_id": None,
                      "last_note": "premature empty completion requeued once",
                      "updated_at": now},
             "$inc": {"premature_requeues": 1}})
        db.event(task_id, "premature_completion_requeued",
                 {"summary": str(summary)[:200], "elapsed_seconds": round(
                     (now.replace(tzinfo=None) - (task_doc.get("assigned_at") or now)
                      .replace(tzinfo=None)).total_seconds(), 3)},
                 actor=agent_id or "reconciler")
        return db.tasks().find_one({"task_id": task_id})
    effective_status = status
    effective_summary = summary
    paths, evidence_missing, evidence_copied = normalize_evidence_paths(task_id, evidence)
    paths = paths[:50]
    if evidence_missing:
        effective_summary = (
            f"{effective_summary} [evidence path missing: {', '.join(evidence_missing[:3])}]")
    from . import coverage
    from . import validity

    details = details or {}
    details = dict(details)
    if confidence is not None:
        details.setdefault('confidence', confidence)
    # Structured tests may carry the baseline/probe pair while --evidence only
    # names one artifact.  Normalize and retain every referenced file.
    structured = details.get("test_coverage")
    entries = (structured.get("tests") if isinstance(structured, dict) else
               structured if isinstance(structured, list) else [])
    extra_references: list[str] = []
    for entry in entries:
        if isinstance(entry, dict):
            extra_references.extend(str(path) for path in (entry.get("evidence") or []) if path)
    extra_references.extend(str(path) for path in (details.get("oracle_evidence") or []) if path)
    if extra_references:
        extra_paths, extra_missing, extra_copied = normalize_evidence_paths(
            task_id, extra_references)
        paths = list(dict.fromkeys(paths + extra_paths))
        evidence_missing = list(dict.fromkeys(evidence_missing + extra_missing))
        evidence_copied = list(dict.fromkeys(evidence_copied + extra_copied))
    observed = str(details.get("observed_behavior") or "").strip()
    reported_outcome = str(details.get("validation_outcome") or "UNTESTED").strip()
    audit = coverage.audit_evidence(paths, details, expected_host=(
        (task_doc or {}).get("asset") or "") if (
            bool((task_doc or {}).get("lab_context")) or
            (task_doc or {}).get("category") in
            intel.SECURITY_CATEGORIES | {"WATCH_ENRICHMENT"}) else "",
        not_before=(task_doc or {}).get("started_at") or (task_doc or {}).get("assigned_at")
        or (task_doc or {}).get("created_at"))
    strict = bool(task_doc and task_doc.get("category") not in
                  NON_HUNT_CATEGORIES and
                  not task_doc.get("test_mode") and
                  task_doc.get("created_by") != "test")
    # The result schema asks for an explicit evidence reference.  A tool or
    # browser result often supplies the same path through --evidence only;
    # normalize that one field instead of parking a completed run in review.
    if paths and not str(details.get('http_evidence_reference') or '').strip():
        details = {**details, 'http_evidence_reference': paths[0]}
    contract_missing = []
    conclusion = coverage.conclusion_for(
        task_doc or {}, status=status, summary=summary, audit=audit, details=details)
    contract = coverage.completion_contract(task_doc or {}, details, audit, conclusion)
    validity_result = validity.classify(
        task_doc or {}, details=details, audit=audit, conclusion=conclusion)
    # The authoritative validity classifier owns coverage.  A Hunter's
    # TESTED_NEGATIVE claim must not survive when the evidence only supports
    # INCONCLUSIVE/INSUFFICIENT/BLOCKED.  Preserve the original claim for
    # audit, but persist a compatible conclusion and bounded confidence.
    original_conclusion = conclusion
    if (conclusion == 'TESTED_NEGATIVE' and
            validity_result.get('status') != validity.VALID_NEGATIVE):
        conclusion = 'INCONCLUSIVE'
        if isinstance(confidence, (int, float)) and confidence > 0.5:
            confidence = 0.5
        details = {**details, 'validity_reconciled': True,
                   'claimed_conclusion': original_conclusion,
                   'reconciled_conclusion': conclusion,
                   'reconciled_from_validity': validity_result.get('status')}
        # The contract must describe the conclusion that will be persisted,
        # not the unsupported claim that validity just rejected.
        contract = coverage.completion_contract(
            task_doc or {}, details, audit, conclusion)
    elif (conclusion == 'INCONCLUSIVE' and
            validity_result.get('status') == validity.VALID_NEGATIVE):
        # Symmetric upgrade to the downgrade above: the authoritative validity
        # classifier found a retained baseline/control + security probe that
        # reached the application with no vulnerability signal, so a Hunter's
        # cautious "inconclusive" is really a tested negative. Persist it so it
        # records negative coverage (72h TTL) instead of being re-queued, and
        # keep the stored conclusion consistent with the coverage decision.
        conclusion = 'TESTED_NEGATIVE'
        details = {**details, 'validity_reconciled': True,
                   'claimed_conclusion': original_conclusion,
                   'reconciled_conclusion': conclusion,
                   'reconciled_from_validity': validity_result.get('status')}
        contract = coverage.completion_contract(
            task_doc or {}, details, audit, conclusion)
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
    # A completed security claim that the validity classifier cannot support
    # must not be counted as a successful test.  Hold it for review and queue
    # one bounded read-only evidence rework for the same specialist.  This
    # keeps the 24/7 loop moving without turning an unsupported claim into
    # coverage or a Finding.
    task_category = str((task_doc or {}).get("category") or "").upper()
    claim_review: dict[str, Any] | None = None
    claim_rework_id: str | None = None
    if status == "completed" and task_category in SPECIALTY_EVIDENCE_CATEGORIES:
        unsupported_claim = (
            original_conclusion in CLAIM_CONCLUSIONS and
            validity_result.get("status") not in {validity.VALID_NEGATIVE,
                                                   validity.CANDIDATE})
        if unsupported_claim:
            effective_status = "needs_review"
            missing_claim = list(validity_result.get("required_evidence") or [])
            if original_conclusion in {"CANDIDATE", "CONFIRMED_VULNERABILITY"}:
                missing_claim.append("two_measured_application_exchanges")
            if not missing_claim:
                missing_claim = list(validity_result.get("reasons") or [])
            claim_review = {
                "reason": "claim_not_supported_by_evidence",
                "claim": original_conclusion,
                "validity_status": validity_result.get("status"),
                "missing": list(dict.fromkeys(missing_claim))[:8],
                "at": now,
            }
            effective_summary = (effective_summary +
                                 " [claim not supported by validity: " +
                                 str(validity_result.get("status") or "UNKNOWN") + "]")
            claim_rework_id = _evidence_rework_task(
                task_doc or {}, claim_review["missing"],
                "claim_not_supported_by_evidence")
        elif effective_status == "needs_review":
            # Missing baseline/control, observed_behavior, HTTP markers or a
            # complete result contract is also an acquirable evidence gap,
            # not a dead-end review item.
            missing_contract = list(contract_missing or [])
            if not audit.get("tested_with_evidence"):
                missing_contract.append("retained_request_and_response")
            if not observed:
                missing_contract.append("observed_behavior")
            claim_review = {
                "reason": "result_contract_incomplete",
                "claim": original_conclusion,
                "validity_status": validity_result.get("status"),
                "missing": list(dict.fromkeys(missing_contract))[:8],
                "at": now,
            }
            claim_rework_id = _evidence_rework_task(
                task_doc or {}, claim_review["missing"],
                "result_contract_incomplete")
        if claim_review is not None:
            claim_review["rework_task_id"] = claim_rework_id
            effective_summary = (effective_summary +
                                 " [evidence rework: " + (claim_rework_id or "not_available") + "]")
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
        "evidence_missing": evidence_missing[:50],
        "evidence_copied": evidence_copied[:50],
        "details": details,
        "at": now,
        "agent_id": agent_id,
        "tested": audit["tested_with_evidence"] if strict else None,
        "validation": legacy_validation,
        "validation_outcome": reported_outcome,
        "conclusion": conclusion,
        "original_conclusion": original_conclusion,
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
    if claim_review is not None:
        result["completion_review"] = claim_review
    # The Guard remains authoritative for isolated-lab transport; a mismatch
    # is recorded, not silently rewritten into the Agent's claim.
    if (task_doc or {}).get("lab_context"):
        accounting = request_accounting(task_id, details)
        if accounting:
            result["request_accounting"] = accounting
    doc = db.tasks().find_one_and_update(
        {"task_id": task_id},
        {"$set": {"status": effective_status, "result": result, "updated_at": now,
                  "finished_at": now, "lease_until": None,
                  # A hunter may legitimately finish without a separate
                  # `bb task claim`; the operational start is the lease it was
                  # delivered under, not a zero-value metric.
                  "started_at": ((task_doc or {}).get("started_at") or
                                 (task_doc or {}).get("assigned_at") or now),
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
                  "evidence_references": paths,
                  **({"completion_review": claim_review}
                     if claim_review is not None else {})}},
        return_document=ReturnDocument.AFTER,
    )
    if doc:
        if (doc.get("category") in {"WATCH_INVESTIGATION", "WATCH_DISCOVERY"}
                and details.get("discovered_surfaces")):
            try:
                conversion = intel.ingest_investigation(doc, details, paths)
            except Exception as exc:
                conversion = {"accepted": [], "hypotheses": [],
                              "error": type(exc).__name__, "rejected": [
                                  {"reason": "conversion failed; original task evidence retained for review"}]}
            db.tasks().update_one({"task_id": task_id}, {"$set": {
                "result.investigation_conversion": conversion}})
            doc["result"]["investigation_conversion"] = conversion
            db.event(task_id, "investigation_evidence_converted", conversion,
                     actor=agent_id or "agent")
        if effective_status in TERMINAL:
            try:
                ownership.release(task_id, reason=f"result:{effective_status}",
                                  actor=agent_id or "agent")
            except Exception:
                pass
        if task_doc and task_doc.get("lab_context"):
            from . import lab_scope
            lab_scope.clear_session(task_id)
        db.event(task_id, f"result:{effective_status}",
                 {"summary": result["summary"][:500], "confidence": confidence},
                 actor=agent_id or "agent")
        if (task_doc and task_doc.get("category") == "WATCH_ENRICHMENT"
                and isinstance(details.get("semantic_oracle"), bool)):
            try:
                intel.record_semantic_oracle(task_doc, details, paths)
                db.event(task_id, "semantic_oracle_recorded",
                         {"semantic_oracle": details["semantic_oracle"]},
                         actor=agent_id or "agent")
            except Exception as exc:  # pragma: no cover - telemetry only
                db.set_state("semantic_oracle_error",
                             {"task_id": task_id, "error": type(exc).__name__,
                              "at": db.iso(now)})
        if doc and not doc.get("test_mode") and not doc.get("lab_context"):
            try:
                feedback = intel.record_input_behavior(doc, details, paths)
                if feedback.get("entries"):
                    db.event(task_id, "input_behavior_recorded",
                             {"entries": feedback["entries"],
                              "records": feedback.get("records") or []},
                             actor=agent_id or "agent")
            except Exception as exc:  # pragma: no cover - telemetry only
                db.set_state("input_behavior_error",
                             {"task_id": task_id, "error": type(exc).__name__,
                              "at": db.iso(now)})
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
        try:
            from . import evograph
            evograph.ingest_task(doc)
        except Exception:
            # Graph persistence is advisory; authoritative Task closure wins.
            pass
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
    from . import auth
    program = db.resolve_watch_program(target)
    if not program or not auth.session_active(target, account):
        return 0
    now = db.utcnow()
    resumed = 0
    for doc in db.tasks().find({"status": "blocked_auth", "auth_account": account}):
        host = str(doc.get("asset") or "").strip().lower()
        if not host:
            continue
        if host != target and not host.endswith("." + target):
            continue
        if (doc.get('program_name') != program or doc.get('auth_target') != target or
                not auth.host_in_program_scope(program, host)):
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


STALE_REVIEW_CATEGORIES = {
    "WATCH_ENRICHMENT", "WATCH_DISCOVERY", "WATCH_INVESTIGATION",
    "WATCH_PRIORITIZER", "WATCH_SECURITY_RESEARCH",
}


def review_backlog(*, older_than_days: int = 7, limit: int = 500,
                   apply: bool = False) -> dict[str, Any]:
    """Close or classify review items whose evidence age makes them moot.

    ``needs_review`` is a live operator queue, not an archive.  Legacy Tasks
    that completed before the evidence contract, and stale enrichment/
    discovery handoffs, otherwise accumulate forever and hide real review
    work.  Closing them is explicit and auditable; no Task is deleted and no
    security claim becomes tested or negative by this operation.
    """
    from . import validity
    now = db.utcnow()
    cutoff = now - timedelta(days=max(1, int(older_than_days)))
    counts = Counter()
    samples: dict[str, list[str]] = {}
    closed_ids: list[str] = []
    kept: list[dict[str, Any]] = []
    query = {"status": "needs_review", "test_mode": {"$ne": True},
             "created_at": {"$lt": cutoff}}
    for task in db.tasks().find(query, {"_id": 0}).sort("created_at", 1):
        if len(closed_ids) >= limit or len(kept) >= limit:
            break
        task_id = task.get("task_id") or ""
        category = str(task.get("category") or "").upper()
        if task.get("finding_id"):
            kept.append({"task_id": task_id, "reason": "has_finding"})
            continue
        open_child = db.tasks().find_one(
            {"parent_task_id": task_id, "status": {"$in": list(OPEN_STATES)}},
            {"task_id": 1})
        if open_child:
            kept.append({"task_id": task_id, "reason": "open_child"})
            continue
        if category in STALE_REVIEW_CATEGORIES:
            reason = "stale_non_security_review"
        elif category == "AUTH_LOGIN":
            kept.append({"task_id": task_id, "reason": "auth_lifecycle"})
            continue
        elif category in SPECIALTY_EVIDENCE_CATEGORIES:
            validity_status = str((task.get("test_validity") or {}).get("status") or "")
            if validity_status == validity.CANDIDATE:
                kept.append({"task_id": task_id, "reason": "credible_candidate"})
                continue
            reason = ("legacy_inconclusive_review"
                      if validity_status == validity.INCONCLUSIVE
                      else "legacy_unverifiable_review")
        else:
            kept.append({"task_id": task_id, "reason": "unsupported_category"})
            continue
        counts[reason] += 1
        samples.setdefault(reason, []).append(task_id)
        closed_ids.append(task_id)
    if apply and closed_ids:
        db.tasks().update_many(
            {"task_id": {"$in": closed_ids}, "status": "needs_review"},
            {"$set": {"status": "cancelled", "updated_at": now,
                      "review_resolution": {
                          "action": "cancelled",
                          "reason": "review_backlog_age",
                          "at": now,
                          "older_than_days": int(older_than_days)}},
             "$unset": {"lease_until": ""}})
        for task_id in closed_ids:
            db.event(task_id, "review_backlog_cancelled",
                     {"reason": "older_than_days", "days": int(older_than_days)},
                     actor="review-audit")
    return {
        "at": now, "apply": bool(apply), "older_than_days": int(older_than_days),
        "cutoff": cutoff, "examined_limit": limit,
        "cancelled": len(closed_ids),
        "by_reason": dict(sorted(counts.items())),
        "samples": {key: values[:12] for key, values in samples.items()},
        "kept": kept[:20],
        "remaining_needs_review": db.tasks().count_documents(
            {"status": "needs_review", "test_mode": {"$ne": True}}),
        "note": ("Closes stale review queue items by age. Security claims are "
                 "marked unverifiable/inconclusive, never tested-negative."),
    }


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

    # Direct claims predate dispatch leasing (notably OOB self-tests). Repair
    # their missing lease from the original start, never from this tick.
    for task in db.tasks().find({"status": "running", "deadline": None,
                                 "category": {"$ne": "AUTH_LOGIN"}}):
        started = task.get("started_at") or task.get("assigned_at") or task.get("created_at")
        if not started:
            continue
        deadline = started + timedelta(minutes=int(
            (task.get("budget") or {}).get("timeout_minutes") or 45))
        db.tasks().update_one({"task_id": task["task_id"], "status": "running", "deadline": None},
                              {"$set": {"deadline": deadline, "lease_until": deadline}})
        db.event(task["task_id"], "missing_lease_reconciled",
                 {"original_start": str(started), "deadline": str(deadline)}, actor="reconciler")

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
                 "$inc": {"attempts": 1, "recoveries": 1}})
            db.event(task["task_id"], "turn_ended_without_result",
                     {"delivery_id": task["delivery_id"],
                      "attempts": attempts}, actor="reconciler")
            recovered += 1
        else:
            complete(task["task_id"], status="failed",
                     summary="agent turn ended without a task result after max attempts",
                     confidence=0.0, agent_id="reconciler")
            recovered += 1

    # A failed OpenBot delivery (provider stall/turn failure) is not an agent
    # result.  Requeue immediately instead of leaving the Task blocked for its
    # whole deadline; max_attempts still bounds the retries.
    for task in db.tasks().find({
            "status": {"$in": ["assigned", "running"]},
            "category": {"$ne": "AUTH_LOGIN"},
            "delivery_id": {"$ne": None}}):
        if openbot.delivery_status(task["delivery_id"]) != "failed":
            continue
        stamp = task.get("updated_at") or task.get("assigned_at")
        if stamp and (naive_now - stamp.replace(tzinfo=None)).total_seconds() < grace:
            continue
        attempts = int(task.get("attempts") or 0)
        if attempts < int(task.get("max_attempts") or 2):
            result = db.tasks().update_one(
                {"task_id": task["task_id"],
                 "status": {"$in": ["assigned", "running"]},
                 "delivery_id": task["delivery_id"]},
                {"$set": {"status": "queued", "updated_at": now,
                          "assigned_at": None, "deadline": None,
                          "lease_until": None, "agent_id": None,
                          "delivery_id": None},
                 "$inc": {"attempts": 1, "recoveries": 1}})
            if result.modified_count:
                db.event(task["task_id"], "delivery_recovered",
                         {"reason": "delivery failed",
                          "delivery_id": task["delivery_id"],
                          "attempts": attempts}, actor="reconciler")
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
        attempts = int(task.get("attempts") or 0)
        if attempts >= int(task.get("max_attempts") or 2):
            complete(task["task_id"], status="failed",
                     summary="dispatch never recorded a delivery after max attempts",
                     confidence=0.0, agent_id="reconciler")
            recovered += 1
            continue
        db.tasks().update_one(
            {"task_id": task["task_id"], "status": "assigned",
             "delivery_id": None},
            {"$set": {"status": "queued", "updated_at": now,
                      "assigned_at": None, "deadline": None,
                      "lease_until": None, "agent_id": None},
             "$inc": {"attempts": 1, "recoveries": 1}},
        )
        db.event(task["task_id"], "dispatch_recovered",
                 {"reason": "no delivery recorded", "attempts": attempts},
                 actor="tick")
        recovered += 1

    for task in db.tasks().find({"status": {"$in": list(ACTIVE)},
                                 "deadline": {"$ne": None, "$lt": now}}):
        if (task.get("metadata") or {}).get("mode") == "oob-infrastructure-self-test":
            # No callback is not a transport success and retrying a new task
            # cannot validate the old token. Preserve its original history.
            db.db()["oob_tokens"].update_many(
                {"task_id": task["task_id"], "active": True},
                {"$set": {"active": False, "revoked_at": now, "reason": "self_test_timeout"}})
            complete(task["task_id"], status="failed", confidence=0.0,
                     summary="OOB self-test timed out without a correlated callback",
                     details={"conclusion": "INCONCLUSIVE", "confidence": 0.0,
                              "observed_behavior": "No correlated receiver event before the original five-minute deadline",
                              "test_coverage": "Infrastructure callback only; no security hypothesis tested"},
                     agent_id="reconciler")
            timed_out += 1
            continue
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
                 "$inc": {"attempts": 1, "recoveries": 1}},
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
    try:
        from . import evograph
        evograph.ingest_task(task_id, include_runtime=False)
    except Exception:
        pass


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
    # Production and isolated benchmark Tasks use separate Mongo namespaces,
    # while OpenBot worker deliveries are shared. Count live deliveries as a
    # floor so either scheduler reserves slots already occupied by the other.
    try:
        from . import openbot
        active_workers = openbot.active_worker_count()
        if active_workers is not None:
            total = max(total, active_workers)
    except Exception:
        pass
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


def _auth_dispatch_problem(task: dict[str, Any]) -> str | None:
    """Why an authenticated Task cannot be leased by the normal Scheduler.

    ``auth_required`` means the Task needs a stored session; it must not be a
    permanent exclusion from dispatch. The Task is still not leased unless its
    attachment and the live session are present. Final admission remains in
    the Broker/Guard, which re-check the delivery, cookie Domain, host and
    budget for every request.
    """
    if task.get("auth_required") is not True:
        return None
    origin = str(task.get("auth_target") or "").strip().lower()
    account = str(task.get("auth_account") or "").strip()
    program = str(task.get("program_name") or "").strip()
    if not origin or not account:
        return "auth_attachment_missing"
    if task.get("quality_gate_passed") is not True:
        return "auth_quality_gate_required"
    from . import auth, readiness
    try:
        state = readiness.session_readiness(origin, account).get("state")
        if state not in {"ACTIVE", "REFRESHABLE"}:
            return {"TEMPORARILY_UNAVAILABLE": "auth_temporarily_unavailable",
                    "AUTH_REQUIRED": "auth_required",
                    "BLOCKED_BY_POLICY": "auth_blocked_by_policy"}.get(
                        state, "auth_state_unavailable")
        if (not task.get("test_mode") and program
                and not auth.host_in_program_scope(program, origin)):
            return "auth_origin_outside_program_scope"
    except Exception:
        return "auth_state_unavailable"
    return None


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
    from . import lab_scope
    if lab_scope.enabled() and lab_scope.hold_problem("Scheduler dispatch"):
        return []
    max_running = config.get_int("BUGHUNT_MAX_RUNNING", 2)
    resource = db.get_state('resource_guard',{})
    resource_fresh = (isinstance(resource, dict) and resource.get('at') and
                      (db.utcnow().replace(tzinfo=None) -
                       resource['at'].replace(tzinfo=None)).total_seconds() < 600)
    if resource_fresh:
        max_running=min(max_running,int(resource.get('dispatch_ceiling',2)))
    from . import lab_scope
    if lab_scope.enabled():
        # A separate lab database must share the host's real worker ceiling.
        # OpenBot's local delivery projection is independent of Mongo DB names.
        from . import openbot
        active_workers = openbot.active_worker_count()
        if not resource_fresh or active_workers is None:
            max_running = 0
        else:
            # ``_running_counts`` below already raises ``total`` to the live
            # OpenBot delivery count.  Do not subtract it again here: doing so
            # double-counted a single queued Coordinator routine and left the
            # lab with zero capacity even when Resource Guard allowed two
            # workers.
            max_running = min(max_running,
                              int(resource.get('dispatch_ceiling', 0)))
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
    query: dict[str, Any] = {"status": "queued",
                             "category": {"$ne": "AUTH_LOGIN"}}
    if not include_test:
        query["test_mode"] = {"$ne": True}
    if roles is not None:
        query["agent_role"] = {"$in": sorted(roles)}
    raw_candidates = list(db.tasks().find(query, {"_id": 0}).sort(
        [("priority", -1), ("created_at", 1)]).limit(80))
    candidates: list[dict[str, Any]] = []
    checker_broker_health = None
    scope_cache: dict[tuple[str, str], bool] = {}
    for task in raw_candidates:
        from . import run_budget
        run_id = run_budget.run_id_for_task(task)
        if run_id and not run_budget.task_admission_ready(
                run_id, str(task.get("task_id") or "")):
            db.event(task["task_id"], "dispatch_deferred",
                     {"reason": "run_task_not_attached_or_run_closed",
                      "run_id": run_id}, actor="tick")
            continue
        if task.get("lab_context"):
            from . import lab_scope
            issue = lab_scope.task_spec_problem(task.get("program_name") or "",
                                                task.get("asset") or "",
                                                task.get("endpoint") or "")
            if issue:
                db.event(task["task_id"], "dispatch_deferred",
                         {"reason": "exact_lab_scope_not_admitted"}, actor="tick")
                continue
        from . import coverage
        from . import checker_baseline
        if (task.get("metadata") or {}).get("browser_capture"):
            from . import browser_capture
            browser_block = browser_capture._resource_block(browser_capture._mem_available_kib())
            if browser_block:
                saved = (task.get("metadata") or {}).get("browser_readiness") or {}
                if saved.get("reason") != browser_block.get("reason"):
                    db.tasks().update_one({"task_id": task["task_id"], "status": "queued"},
                        {"$set": {"metadata.browser_readiness": {**browser_block, "at": now}}})
                    db.event(task["task_id"], "discovery_deferred", browser_block, actor="tick")
                continue
        # Recon and queued intel are historical. Current Watch scope and
        # program activation must still admit the concrete target at lease.
        category = str(task.get("category") or "").upper()
        if (category in intel.SECURITY_CATEGORIES |
                {"WATCH_ENRICHMENT", "WATCH_DISCOVERY", "WATCH_INVESTIGATION"}
                and not task.get("test_mode") and task.get("created_by") != "test"):
            from . import auth
            from urllib.parse import urlparse
            program, host = task.get("program_name") or "", task.get("asset") or ""
            key = (program, host)
            if key not in scope_cache:
                try:
                    scope_cache[key] = auth.host_in_program_scope(program, host)
                except Exception:
                    scope_cache[key] = False
            url_host = urlparse(task.get("endpoint") or "").hostname
            allowed = scope_cache[key] and (not url_host or url_host.lower() == host.lower())
            admission = "current_scope_admitted" if allowed else "current_scope_or_program_not_admitted"
            if (task.get("dispatch_admission") or {}).get("reason") != admission:
                db.tasks().update_one({"task_id": task["task_id"], "status": "queued"},
                                     {"$set": {"dispatch_admission": {
                                         "allowed": allowed, "reason": admission,
                                         "checked_at": now}}})
                if not allowed:
                    db.event(task["task_id"], "dispatch_deferred",
                             {"reason": admission}, actor="tick")
            if not allowed:
                continue
        auth_problem = _auth_dispatch_problem(task)
        if auth_problem:
            signature = str((task.get("dispatch_auth_admission") or {}).get("reason") or "")
            if signature != auth_problem:
                db.tasks().update_one(
                    {"task_id": task["task_id"], "status": "queued"},
                    {"$set": {"dispatch_auth_admission": {
                        "allowed": False, "reason": auth_problem,
                        "checked_at": now}}})
                db.event(task["task_id"], "dispatch_deferred",
                         {"reason": auth_problem}, actor="tick")
            continue
        if task.get("auth_required") is True:
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": "queued"},
                {"$set": {"dispatch_auth_admission": {
                    "allowed": True, "reason": "auth_ready",
                    "checked_at": now}}})
        if checker_baseline.is_checker_task(task):
            if checker_broker_health is None:
                from . import auth
                try:
                    checker_broker_health = auth.broker_call("/health", timeout=3)
                except Exception:
                    checker_broker_health = {}
            readiness = checker_readiness(task, broker_health=checker_broker_health)
            _record_checker_readiness(task, readiness)
            if not readiness["ready"]:
                continue
        blocked = coverage.host_blocked(task.get('program_name') or '',
                                        task.get('asset') or '')
        if blocked and not _verified_target_survives_host_cooldown(task):
            if task.get('category') == 'AUTH_LOGIN':
                continue
            outcome = str(blocked.get('outcome') or 'waf_block')
            # A clean SOCKS5 egress (the Guard proxies WAF-blocked hosts)
            # bypasses IP-reputation WAF/access denials, so such a host is
            # dispatchable again. Rate-limit / auth blocks are per-target and
            # the proxy does not help, so they still hold.
            # Also covers shared-gateway ZONE WAF cooldowns: a clean exit IP
            # bypasses the gateway WAF regardless of host- vs zone-level block.
            if (outcome in {'waf_block', 'access_denied'}
                    and _waf_proxy_available()):
                blocked = None
        if blocked and not _verified_target_survives_host_cooldown(task):
            outcome = str(blocked.get('outcome') or 'waf_block')
            status = ('blocked_rate_limit' if outcome == 'rate_limited'
                      else 'blocked_waf')
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": "queued"},
                {"$set": {"status": status,
                          "blocked_reason": f"host_cooldown:{outcome}",
                          "cooldown_until": blocked.get("until"),
                          "updated_at": now}})
            db.event(task["task_id"], "blocked_by_host_cooldown",
                     {"outcome": outcome, "until": str(blocked.get("until")),
                      "task_id": blocked.get("task_id")}, actor="tick")
            continue
        transport_block = coverage.host_transport_blocked(
            task.get('program_name') or '', task.get('asset') or '')
        if transport_block:
            if task.get('category') == 'AUTH_LOGIN':
                continue
            reason = str(transport_block.get('reason') or 'transport failure')
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": "queued"},
                {"$set": {"status": "failed",
                          "blocked_reason": "host_transport_blocked",
                          "cooldown_until": transport_block.get("until"),
                          "finished_at": now, "updated_at": now,
                          "result": {"status": "failed",
                                     "summary": "Host transport is unavailable: " + reason[:300],
                                     "conclusion": "TOOL_ERROR",
                                     "details": {"stop_reason": reason[:1000]},
                                     "at": now}}})
            db.event(task["task_id"], "blocked_by_transport_cooldown",
                     {"reason": reason[:300],
                      "until": str(transport_block.get("until"))}, actor="tick")
            continue
        # Coordinator production role: orchestration only.  A security hunt or
        # lead-investigation task may be assigned to the Coordinator only when
        # an owner/operator explicitly marked it.  Normal scheduler-generated
        # work is routed to a specialist instead of silently becoming an extra
        # unrestricted Hunter.
        if (str(task.get("agent_role") or "") == "WATCH_COORDINATOR"
                and category in (intel.SECURITY_CATEGORIES |
                                 {"WATCH_INVESTIGATION", "WATCH_DISCOVERY"})
                and not (task.get("metadata") or {}).get(
                    "allow_coordinator_investigation")):
            db.tasks().update_one(
                {"task_id": task["task_id"], "status": "queued"},
                {"$set": {"status": "needs_review",
                          "completion_review": {
                              "reason": "coordinator_cannot_hunt",
                              "at": now}}})
            db.event(task["task_id"], "coordinator_hunt_refused",
                     {"category": category}, actor="tick")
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
                if gate.get("action") in {"enrichment", "defer_boundary"}:
                    discovery_id = intel.ensure_enrichment_task(
                        task, action=("enrichment"
                                      if gate.get("action") == "enrichment"
                                      else "defer_boundary"))
                    discovery = get(discovery_id) if discovery_id else None
                    if discovery and discovery.get('status') in TERMINAL and not (discovery.get('result') or {}).get('conclusion') in {'BLOCKED_WAF','RATE_LIMITED'}:
                        db.tasks().update_one({'task_id':task['task_id'],'status':'queued'},
                            {'$set':{'status':'needs_review','completion_review':{
                                'reason':'discovery_finished_but_hypothesis_not_testable',
                                'discovery_task_id':discovery_id,'missing':gate.get('missing') or [],
                                'at':db.utcnow()}}})
                    elif discovery_id:
                        # The prerequisite observation is already open.  Do not
                        # leave this hypothesis in the queued set where it
                        # blocks its host and is re-gated on every tick.
                        db.tasks().update_one({'task_id':task['task_id'],'status':'queued'},
                            {'$set':{'status':'needs_review','completion_review':{
                                'reason':'awaiting_enrichment',
                                'discovery_task_id':discovery_id,
                                'missing':gate.get('missing') or [],
                                'at':db.utcnow()}}})
                    else:
                        # No bounded discovery could be created for this
                        # surface; retain the evidence gap for review instead
                        # of an eternal queued row.
                        db.tasks().update_one({'task_id':task['task_id'],'status':'queued'},
                            {'$set':{'status':'needs_review','completion_review':{
                                'reason':('awaiting_owned_resource'
                                          if gate.get('action') == 'defer_boundary'
                                          else 'non_testable_noise_surface'
                                          if intel._noise_path(task.get('endpoint') or '')
                                          else 'enrichment_not_available'),
                                'missing':gate.get('missing') or [],
                                'at':db.utcnow()}}})
                continue
        # Bounded API discovery and read-only application mapping are not
        # vulnerability hunts; they do not need a four-part attack hypothesis.
        if category in {"WATCH_DISCOVERY", "WATCH_INVESTIGATION"}:
            decision = ownership.evaluate(task)
            if not decision.get("allowed"):
                db.tasks().update_one(
                    {"task_id": task["task_id"], "status": "queued"},
                    {"$set": {"status": "needs_review",
                              "completion_review": {
                                  "reason": "duplicate_hypothesis",
                                  "ownership": decision,
                                  "at": now}}})
                db.event(task["task_id"], "duplicate_hypothesis_deferred",
                         decision, actor="tick")
                continue
            db.tasks().update_one(
                {"task_id": task["task_id"]},
                {"$set": {"metadata.ownership": decision}})
            candidates.append(task)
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
        _is_dom_xss = (str(task.get("behavior") or "").lower() == "dom_xss"
                       or str(task.get("created_by") or "") == "dom_xss_lane"
                       or any("jsflow" in str(ref)
                              for ref in (task.get("evidence_references") or [])))
        if (category in hypotheses.CONTROL_REQUIRED_CATEGORIES and not _is_dom_xss
                and not str(task.get("parameter") or "").strip()):
            # Defence in depth for the release-path check: a historical or
            # hand-created queued Task with no selected input has nothing to
            # mutate, so it cannot satisfy the experiment contract it carries.
            # A DOM/client-side XSS lead is exempt: its "input" is a traced DOM
            # source->sink flow (recorded in the hypothesis/evidence), not a
            # server request parameter, so requiring a selected `parameter`
            # would wrongly reset its contract to not-ready on every tick.
            contract = {"ready": False, "version": 1,
                        "missing": ["observed_test_parameter_not_selected"],
                        "validated_at": task.get("updated_at")}
            if task.get("contract") != contract:
                db.tasks().update_one(
                    {"task_id": task["task_id"]},
                    {"$set": {"contract": contract, "updated_at": now}})
            continue
        if (category in intel.SECURITY_CATEGORIES
                and (task.get("metadata") or {}).get("ownership_v1")):
            decision = ownership.evaluate(task)
            if not decision.get("allowed"):
                db.tasks().update_one(
                    {"task_id": task["task_id"], "status": "queued"},
                    {"$set": {"status": "needs_review",
                              "completion_review": {
                                  "reason": "duplicate_hypothesis",
                                  "ownership": decision,
                                  "at": now}}})
                db.event(task["task_id"], "duplicate_hypothesis_deferred",
                         decision, actor="tick")
                continue
            db.tasks().update_one(
                {"task_id": task["task_id"]},
                {"$set": {"metadata.ownership": decision}})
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
        from . import openbot
        resolved = openbot.resolve(role) or {}
        if (not resolved.get("agent_id") and not task.get("test_mode")
                and str(role).upper().startswith("WATCH_")):
            # A WATCH_* role that was never mapped to an OpenBot agent cannot
            # be delivered.  It must not be leased/recovered every few minutes
            # forever; leave a precise reviewable blocker instead.
            mapped = openbot.mapping() or {}
            if not mapped.get(role):
                db.tasks().update_one(
                    {"task_id": task["task_id"], "status": "queued"},
                    {"$set": {"status": "needs_review",
                              "completion_review": {
                                  "reason": "no_specialist_for_role",
                                  "role": role, "at": now}}})
                db.event(task["task_id"], "dispatch_deferred",
                         {"reason": "no_specialist_for_role", "role": role},
                         actor="tick")
            return False
        lease_fields: dict[str, Any] = {
            "status": "assigned", "assigned_at": now, "updated_at": now,
            "deadline": now + timedelta(minutes=timeout),
            "lease_until": now + timedelta(minutes=timeout + 10)}
        if resolved.get("agent_id"):
            lease_fields["agent_id"] = resolved["agent_id"]
        updated = db.tasks().find_one_and_update(
            {"task_id": task["task_id"], "status": "queued"},
            {"$set": lease_fields},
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
    # no other program has work. A native Agent executes its turns serially;
    # a second lease to that Agent would reserve a worker for queued delivery.
    if len(plan) < want and total < max_running:
        for task in candidates:
            if task["task_id"] in planned:
                continue
            if len(plan) >= want or total >= max_running:
                break
            lease(task, max_running, 1)
    return plan


def agent_packet(task: dict[str, Any], agent_id: str | None = None) -> str:
    """The exact message the Coordinator sends to a specialist."""
    from urllib.parse import urlparse

    task_id = task["task_id"]
    endpoint = task.get("endpoint") or ""
    budget = task.get("budget") if isinstance(task.get("budget"), dict) else {}
    budget_requests = budget.get("max_requests")
    if budget_requests is None:
        budget_requests = 200
    if task.get("lab_context"):
        metadata = task.get("metadata") or {}
        category = str(task.get("category") or "").upper()
        from . import lab_scope
        cli = os.environ.get("BUGHUNT_LAB_CLI", "bb-lab")
        lines = [
            f"TASK {task_id} [{task['agent_role']}]",
            f"Context: {lab_scope.CONTEXT} (isolated lab database)",
            f"Application: {lab_scope.BASE_URL}",
            f"Scope: exactly {lab_scope.BASE_URL} on {lab_scope.IP}:{lab_scope.PORT}",
            "Use only existing tools and bounded lab commands. Do not access source repositories, tutorial/instructor material, challenge definitions, Score Board, solutions, or answer-bearing scripts.",
            "Do not publish or create reports in production Watch.",
            f"Start with: /opt/watch/bug-hunters/bin/{cli} task claim " + task_id,
            f"Use `{cli}` for Task, HTTP observation, browser capture, tool execution, evidence, findings, and handoffs. Include this Task ID on every observation and scanner call.",
            f"Task-bound HTTP Observer: `{cli} intel observe --program {lab_scope.PROGRAM} --host {lab_scope.HOST} --url <exact-lab-url> --task-id {task_id}`. It meters each request, checks redirects, stores request/response evidence, and manages lab-issued auth within this Task. In the lab it supports GET/HEAD/POST/PUT/PATCH; use `{{{{LAB_EMAIL}}}}`, `{{{{LAB_USERNAME}}}}`, and `{{{{LAB_PASSWORD}}}}` placeholders for disposable test identities.",
            f"Available selection: HTTP Observer (`{cli} intel observe`), Browser (`{cli} intel capture`), Dalfox, Nuclei, and ZAP passive (`{cli} tool exec`). ZAP active scanning is disabled. In this lab, do not call scanners through direct MCP endpoints because they cannot carry this Task's ownership or budget. Use only task-bound `{cli} tool exec`, which records lab Tool Runs and evidence and charges the Task budget.",
            f"Budget: at most {min(200, budget_requests)} HTTP requests; one Hunting Worker; stop when request/time budget is exhausted.",
        ]
        if category == "VALIDATION":
            lines.extend([
                "Mode: post-blind validation of the named finding; this is not a fresh benchmark.",
                "Independently check the candidate, use only the least intrusive task-bound requests needed, then record the accurate verdict and evidence. Do not rely on the original verdict.",
                "VALIDATION BRIEF:", task.get("brief") or task.get("title") or "",
            ])
        elif metadata.get("post_blind_tool_access_verification"):
            lines.extend([
                "Mode: post-blind tool-access verification; this is not a fresh vulnerability benchmark.",
                "Review observable application behavior and choose whether Browser, HTTP Observer, Dalfox, Nuclei, or ZAP passive is appropriate. Explain your selection. Do not run irrelevant scanners, inspect challenge answers, or create a finding for this verification.",
                "VERIFICATION BRIEF:", task.get("brief") or task.get("title") or "",
            ])
        elif metadata.get("post_blind_specialist_handoff"):
            lines.extend([
                "Mode: post-blind specialist handoff; this is not a fresh blind benchmark.",
                "Independently review the supplied candidate evidence without relying on the original Coordinator or Validator conclusion. Use only task-owned lab tools and evidence. Do not create a duplicate finding or publish.",
                "SPECIALIST HANDOFF BRIEF:", task.get("brief") or task.get("title") or "",
            ])
        else:
            lines.extend([
                "Objective: find and reproduce real security vulnerabilities using live behavior.",
                "Choose your own safe tests. Record observed workflows, hypothesis, baseline, exact exchanges, analysis, and the next action or explicit stop decision. Send credible candidates to Validator through the lab workflow.",
                "No expected findings or challenge answers are provided.",
            ])
            if task.get("brief"):
                lines.extend(["TASK BRIEF:", str(task["brief"])])
        if task.get("last_note"):
            lines.extend(["", "OPERATOR NOTE:", str(task["last_note"])[:2000]])
        lines.append("Record tool choice, observed result, follow-up decision, evidence path, and remaining limitation.")
        return "\n".join(lines)
    parsed = urlparse(endpoint if "://" in endpoint else f"//{endpoint}")
    data_path = parsed.path or endpoint
    lines = [
        f"TASK {task_id} [{task['agent_role']}]" + (" [TEST MODE]" if task.get("test_mode") else ""),
        f"Program: {task['program_name']} | Asset: {task['asset']}",
        f"Category: {task['category']} | Priority: {task['priority']}",
        f"Target: {task.get('endpoint') or task['asset']}"
        + (f" | Parameter: {task['parameter']}" if task.get("parameter") else ""),
        *(["", "MODE: read-only API/resource discovery. Use only the bounded "
           "candidate list in the brief, one GET per path, task-bound observer. "
           "Do not send attack payloads, writes or cross-account requests; do "
           "not create a Finding. Report FEATURE_NOT_DISCOVERED when no live "
           "feature is found."]
          if str(task.get("category") or "").upper() in
          {"WATCH_DISCOVERY"} else []),
        *(["MODE: read-only application investigation. Inspect observed HTTP/Browser "
           "workflows, methods, request bodies, input locations, session requirements "
           "and resource identifiers. Do not send attack payloads or writes. Return "
           "discovered_surfaces=[{url,method,request_content_type,evidence:[original paths],"
           "workflow,session_requirements,security_hypotheses:[{category,parameter,location,"
           "behavior,vulnerability_hypothesis,attack_preconditions,proposed_safe_test,"
           "expected_secure_behavior,baseline_plan,validation_criteria}]}]. "
           "Propose a hypothesis only when an observed input/workflow supports a "
           "discriminating oracle; an input-free list is discovery only. The existing "
           "Scheduler and quality/auth gates admit the specialist hunt."]
          if task.get("category") == "WATCH_INVESTIGATION" else []),
        "",
        "BRIEF:",
        task.get("brief") or task.get("title") or "",
        *(["", "OPERATOR NOTE:", str(task["last_note"])[:2000]]
          if task.get("last_note") else []),
        "After bb task result, read its test_validity and coverage_eligible. "
        "Report the platform decision, the actual behavior reached and remaining "
        "dependency. An accepted completion or your declared TESTED_NEGATIVE is "
        "not evidence that the hypothesis was evaluated.",
        *(["", "SPECIALIST HANDOFF: independent review of an already-filed candidate. "
           "Do not create a duplicate finding or replace the Validator."]
          if (task.get("metadata") or {}).get("specialist_handoff") else []),
        "",
        f"Budget: <= {budget_requests} HTTP requests, "
        f"{budget.get('timeout_minutes', 45)} minutes.",
        f"Start: bb task claim {task_id}",
        f"Read data: bb db endpoint --program \"{task['program_name']}\" --path \"{data_path}\"",
        f"Asset host: {task['asset']}",
        *(["",
           "HOST REACHABILITY: this asset's earlier WAF/edge 403s and "
           "'unreachable' results were from the datacenter IP. The task-bound "
           "observer (`bb intel observe --task-id " + task_id + "`) now reaches "
           "this host through a clean metered transport. You MUST actually run "
           "the observation; do NOT conclude NOT_SENT, BLOCKED_WAF or "
           "'edge unreachable' from prior history without attempting it this run."]
          if _waf_egress_proxies_for(task.get("asset") or "") else []),
        *(["",
           "MUTATION CONTRACT: change exactly one observed input; preserve every other "
           "query/body field and its value byte-for-byte. Do not add or remove another "
           "field. A probe with a different input set is not attributable and will be "
           "stored as INSUFFICIENT_EVIDENCE. Execute every probe through "
           "`bb intel observe --task-id <this-task>` with the recorded method/body so the "
           "exchange is auditable; an ad-hoc transcript does not count as the test. "
           "Use `--role baseline` for the unmodified request, `--role control` for a "
           "benign comparison, and `--role security_probe` for each changed-input "
           "probe; never label a probe as discovery in a security task."]
          if str(task.get("category") or "").upper() in
          {"WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION",
           "WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT",
           "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD"} else []),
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
            "Observed method: " + str(intel.get("method") or task.get("method") or "GET"),
            "Observed request body (preserve its shape): " + str(intel.get("request_body_template") or "none"),
            "Request content type: " + str(intel.get("request_content_type") or "unknown"),
            "Parameter location: " + str(task.get("input_location") or "query"),
            "Original request provenance: " + str(intel.get("request_provenance") or {}),
            "Investigation context: " + str(intel.get("investigation_context") or {}),
            "Observed response fields and resource identifiers: " + str({
                "fields": intel.get("observed_response_fields") or [],
                "resource_ids": intel.get("observed_object_ids") or []}),
        ])
    if str(task.get("category") or "").upper() in hypotheses.SECURITY_ROLES:
        lines.extend([
            "INVESTIGATION LOOP: observe the real workflow, inspect the captured inputs, "
            "form/refine the hypothesis, choose the appropriate HTTP/Browser/assigned tool, "
            "test, interpret the measured result, then choose the next bounded test or stop. "
            "The specialist controls follow-ups within this task's hypothesis, scope, Guard, "
            "auth requirements and budgets. Record each tool choice, evidence and next decision "
            "as details.investigation_steps (array). A fixed request count never answers a hypothesis.",
            "Retain every baseline, benign control and probe artifact in --evidence. "
            "For JSON differentials, details.test_oracle={kind:json_field,path:<observed field>} "
            "must identify a measured semantic result changed by the benign control. "
            "For large responses, the Observer's measured SEMANTIC_RESPONSE fields "
            "(such as total or item_order_sha256) are also supported oracle paths. "
            "Identical errors, auth/prerequisite failures and app shells prove no negative. "
            "Use INCONCLUSIVE/BLOCKED_AUTH when the intended behavior remains untested. "
            "Send a credible Candidate through the existing Finding/Validator lifecycle.",
            "BEHAVIOR-REACHED RULE: a 401, 403, 404/410, login page, generic SPA shell, "
            "unchanged response or HTTP 200 by itself is not a valid negative and is not "
            "coverage. Record the exact intended application object/field that would show "
            "the behavior. If it is absent or the request never reached it, use "
            "INCONCLUSIVE_INSUFFICIENT_EVIDENCE or BLOCKED_AUTH and name the missing "
            "prerequisite. Never substitute a guessed identifier for an owned object.",
            "For BOLA/BAC: the test is valid only with a baseline read of the exact owned "
            "object by its owner and a controlled read of that same object by the other "
            "principal. A status-code difference alone is not a finding; compare the "
            "returned object identity and preserve both evidence paths."])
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
            f"origin {origin}). Reuse them with bb auth request --task-id {task_id} --target "
            f"{origin} --account <name> --url <Task endpoint> --describe-binding. Run the returned exact --prepare command as one native tool call, then run it without --prepare. Never ask for a new account "
            f"because the host is a new subdomain; the broker verifies the "
            f"existing session against this host.")
    lines.extend([
        "Rules: /opt/watch/bug-hunters/AGENT_RULES.md . Only in-scope programs. "
        "Never contact the owner directly. Authenticated requests only through the broker "
        f"(bb auth request --task-id {task_id} ...). Authenticated Browser remains closed. "
        f"Two-account read-only compare is available only in an explicit two-principal Task: "
        f"bb auth compare --task-id {task_id} ... --describe-binding. If authentication is missing: bb task need-auth ...",
        f"Finish: bb task result {task_id} --status completed --summary \"...\" "
        f"--confidence 0.0-1.0 --evidence <path> --details <json>",
        "Evidence format: for every exchange write a line 'REQUEST: <METHOD> <url>' "
        "and a line 'STATUS: <code>', plus the relevant response header/body excerpt. "
        "A summary such as 'P1 HTTP 302' alone is not auditable.",
        "Result contract: include baseline_request, test_request, actual_response, "
        "expected_behavior, observed_behavior, test_coverage, conclusion and confidence. "
        "Allowed conclusions: CONFIRMED_VULNERABILITY, CANDIDATE, TESTED_NEGATIVE, "
        "INCONCLUSIVE, BLOCKED_AUTH, BLOCKED_WAF, RATE_LIMITED, ACCESS_DENIED_UNCLASSIFIED, "
        "NOT_SENT, DISCOVERY_COMPLETE, FEATURE_NOT_DISCOVERED, ENDPOINT_NOT_FOUND, "
        "OUT_OF_SCOPE, TOOL_ERROR. "
        "Never report NO_VULNERABILITY unless the relevant behavior was actually "
        "exercised with a baseline, control and response evidence; when the "
        "feature was not located, report FEATURE_NOT_DISCOVERED and keep the "
        "untested class open for later discovery.",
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
    if task.get('category') in {'WATCH_PRIORITIZER','WATCH_SECURITY_RESEARCH',
                                'AUTH_LOGIN','VALIDATION','WATCH_DISCOVERY',
                                'WATCH_INVESTIGATION'}:
        lines = [line for line in lines if not line.startswith(('Result contract:', 'Example details JSON:', 'Evidence format:'))]
        lines.append('Non-HTTP result schema: observed_behavior, test_coverage, confidence, conclusion and output_reference (created task IDs/research note/report path). Do not fabricate HTTP baseline/test fields. Attach the real output artifact as --evidence when available.')
    if task.get("test_mode"):
        lines.insert(1, "TEST MODE: fixture/integration task. Never notify the owner; "
                        "never request a real OTP; the broker uses the fixture source.")
    from . import checker_baseline
    if checker_baseline.is_checker_task(task):
        lines = [line for line in lines if not line.startswith(("UA/WAF policy:", "Finish:"))]
        lines.append(
            f"CHECKER BASELINE EXECUTION: use only bb checker-baseline run {task_id}. "
            "The Broker owns the anonymous POST, single request budget, evidence and stored result. "
            "Do not substitute bb intel observe, bb auth request, curl, a browser or another client. "
            "Do not send any callback or security probe in this discovery task. "
            "If the Broker returns deferred/NOT_SENT, stop and preserve prerequisite waiting; "
            "do not mark the task failed or create another task. After a sent baseline the Broker "
            "has already recorded the outcome; cite it without overwriting its result.")
    # Recon/evidence-acquisition tasks also receive same-surface prior
    # outcomes.  Excluding WATCH_ENRICHMENT and WATCH_SECURITY_RESEARCH was the
    # concrete delivery gap: most naturally created Tasks are recon, so the
    # provider-visible memory statistic was structurally zero even though the
    # packet builder worked.  Coordinator/Prioritizer remain excluded because
    # they are orchestration turns, not investigations.
    if not task.get("test_mode") and task.get("category") not in {
            "WATCH_COORDINATOR", "WATCH_PRIORITIZER"}:
        try:
            from time import perf_counter
            from . import evograph
            memory_started = perf_counter()
            memory = evograph.context_for_task(task)
            memory_ms = int((perf_counter() - memory_started) * 1000)
            if memory:
                meta = evograph.context_metadata(task, memory)
                lines.extend(["", f"EVOGRAPH_CONTEXT_BEGIN sha256={meta['fingerprint']} chars={meta['length']} retrieval_ms={memory_ms}",
                              memory, "EVOGRAPH_CONTEXT_END"])
            evograph.ingest_task(task, include_runtime=False)
        except Exception:
            # Persistent memory is advisory and must not break dispatch.
            pass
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
