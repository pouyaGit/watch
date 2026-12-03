"""Shared hypothesis ownership and root-cause deduplication.

A scheduler can create more than one task for the same observed behavior from
different candidate feeds (crawl, intel, browser capture, x8 parameters,
research notes).  Executing both is wasteful and produces duplicate Findings.
This module owns one durable Mongo document per root cause and is consulted by
the Scheduler before leasing, by ``bb task claim`` before an Agent starts, and
by the finding lifecycle before a second Finding is created.

The identity is deliberately *behavioral*, not host-wide:

* program + host + normalized path (object identifiers collapsed);
* vulnerability category;
* tested parameter and input location;
* tested behavior (for example ``xss_reflection`` vs ``xss_stored``);
* HTTP method.

Two genuinely different vulnerabilities on one endpoint therefore remain
distinct.  A different endpoint or resource type on the same host also remains
distinct.  Only an equivalent root cause is suppressed.

An Agent may still run an explicitly marked independent validation.  In that
case the claim is shared and ``findings.create`` attaches the new evidence to
the existing finding instead of creating a second one.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import timedelta
from typing import Any

from . import coverage, db

VERSION = "hypothesis-ownership-v2"
CLAIMS = "hypothesis_claims"
HISTORY = "hypothesis_history"

_TERMINAL_TASK = {"completed", "failed", "cancelled", "timeout", "rejected",
                  "blocked_waf", "blocked_rate_limit", "not_sent"}
_ACTIVE_TASK = {"queued", "assigned", "running", "blocked_auth",
                "waiting_for_human", "needs_review"}
_ACTIVE_FINDING = {"CANDIDATE", "VALIDATING", "CONFIRMED", "NEEDS_REVIEW"}

_BEHAVIOR_HINTS = (
    ("stored", "stored"), ("persist", "stored"), ("dom", "dom"),
    ("reflect", "reflection"), ("nosql", "nosql_injection"),
    ("sql", "sql_injection"), ("template", "ssti"),
    ("command", "command_injection"), ("idor", "cross_account"),
    ("bola", "cross_account"), ("authorization", "cross_account"),
    ("mass assignment", "object_binding"), ("parameter pollution", "object_binding"),
    ("ssrf", "server_side_fetch"), ("redirect", "redirect"),
    ("upload", "upload"), ("workflow", "workflow"), ("race", "race"),
    ("wallet", "business_rule"), ("negative", "business_rule"),
    ("price", "business_rule"), ("coupon", "business_rule"),
)


def _text(value: Any) -> str:
    return str(value or "").strip()


def normalized_path(endpoint: str) -> str:
    return coverage.normalize_path(endpoint or "/")


def infer_behavior(*, category: str = "", title: str = "",
                   reproduction: str = "", observed: str = "") -> str:
    """A coarse, value-free behavior label used only for root-cause identity."""
    cat = str(category or "").upper()
    fixed = {
        "WATCH_IDOR_BAC": "cross_account",
        "IDOR": "cross_account",
        "BOLA": "cross_account",
        "BAC": "cross_account",
        "BROKEN_ACCESS_CONTROL": "cross_account",
        "WATCH_SSRF": "server_side_fetch",
        "SSRF": "server_side_fetch",
        "WATCH_MASS_ASSIGNMENT": "object_binding",
        "MASS_ASSIGNMENT": "object_binding",
        "WATCH_BUSINESS_LOGIC": "workflow",
        "BUSINESS_LOGIC": "workflow",
        "WATCH_FILE_UPLOAD": "upload",
        "FILE_UPLOAD": "upload",
        "WATCH_AUTH_SESSION": "authentication",
        "AUTH_SESSION": "authentication",
    }
    if cat in fixed:
        return fixed[cat]
    low = " ".join((title, reproduction, observed)).lower()
    for needle, label in _BEHAVIOR_HINTS:
        if needle in low:
            return label
    return {
        "WATCH_XSS": "xss_reflection",
        "XSS": "xss_reflection",
        "WATCH_INJECTION": "injection_generic",
        "INJECTION": "injection_generic",
        "SQL_INJECTION": "sql_injection",
    }.get(cat, cat.lower() or "generic")


def root_cause_key(*, program: str, host: str, endpoint: str, category: str,
                   parameter: str = "", behavior: str = "", method: str = "",
                   location: str = "", context: str = "") -> str:
    """Stable identity for one observable security root cause."""
    identity = {
        "program": _text(program).lower(),
        "host": _text(host).lower(),
        "path": normalized_path(endpoint),
        "category": _text(category).upper(),
        "parameter": _text(parameter).lower(),
        "behavior": _text(behavior).lower(),
        "method": _text(method).upper(),
        "location": _text(location).lower(),
    }
    if context:
        identity["context"] = context
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return "H-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def task_key(task: dict[str, Any]) -> str:
    intel = task.get("target_intel") or {}
    method = (_text(task.get("test_method")) or _text(task.get("method")) or
              _text(intel.get("method")) or "GET").upper()
    location = (_text(task.get("test_location")) or
                _text(task.get("input_location")))
    if not location and task.get("parameter"):
        body = {str(name).lower() for name in
                (intel.get("observed_body_parameters") or [])}
        location = "body" if str(task.get("parameter")).lower() in body else "query"
    hypothesis = task.get("hypothesis") or {}
    behavior = (_text(task.get("test_behavior")) or
                _text(task.get("vulnerability_hypothesis")) or
                _text(hypothesis.get("vulnerability_hypothesis")))
    if not behavior:
        category = _text(task.get("category"))
        behavior = infer_behavior(category=category,
                                  title=_text(task.get("title")),
                                  reproduction=_text(task.get("proposed_safe_test")))
    behavior = re.sub(r"\s+", " ", behavior.lower()).strip()
    return root_cause_key(
        program=task.get("program_name") or "",
        host=task.get("asset") or intel.get("host") or "",
        endpoint=task.get("endpoint") or intel.get("endpoint") or "/",
        category=task.get("category") or task.get("agent_role") or "",
        parameter=task.get("parameter") or "",
        behavior=behavior, method=method, location=location,
        context=coverage.context_key(task))


def investigation_fingerprint(task: dict[str, Any]) -> tuple[str, str, str]:
    """Stable per-hypothesis identity plus the material evidence revision."""
    root = task_key(task)
    intel = task.get("target_intel") or {}
    metadata = task.get("metadata") or {}
    revision = (metadata.get("evidence_revision") or
                (metadata.get("behavior_revision")
                 if metadata.get("behavior_revision_evidence") else None) or
                intel.get("material_evidence_revision"))
    if not revision:
        revision_data = {
            "parameters": sorted(str(x).lower() for x in
                (intel.get("observed_parameters") or [])),
            "status": intel.get("observed_status"),
            "final_status": intel.get("final_status"),
            "content_type": str(intel.get("content_type") or "").lower(),
            "functionality": _text(intel.get("known_functionality")).lower(),
            "response_fingerprint": (intel.get("response_fingerprint") or
                                      intel.get("body_fingerprint") or
                                      intel.get("content_hash") or ""),
            "etag": intel.get("etag") or "",
            "endpoint_valid": intel.get("endpoint_valid"),
            "change_events": int(intel.get("change_events") or 0),
            "response_fields": sorted(str(x).lower() for x in
                (intel.get("observed_response_fields") or [])),
            "object_count": len(intel.get("observed_object_ids") or []),
            "input_behavior_evidence": bool(intel.get("input_behavior_evidence")),
        }
        revision = hashlib.sha256(json.dumps(revision_data, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()[:24]
    raw = json.dumps({"root": root, "revision": str(revision),
        "auth_account": _text(task.get("authenticated_account") or task.get("auth_account")),
        "owner_account": _text(task.get("owner_account"))}, sort_keys=True,
        separators=(",", ":"))
    fingerprint = "I-" + hashlib.sha256(raw.encode()).hexdigest()[:40]
    return fingerprint, root, str(revision)


def _history_outcome(task: dict[str, Any]) -> dict[str, Any] | None:
    fingerprint, _, _ = investigation_fingerprint(task)
    return db.db()[HISTORY].find_one({"fingerprint": fingerprint}, {"_id": 0})


def finding_key(finding: dict[str, Any]) -> str:
    if finding.get("root_cause_key"):
        return finding["root_cause_key"]
    behavior = _text(finding.get("behavior"))
    if not behavior:
        behavior = infer_behavior(
            category=finding.get("category") or "",
            title=finding.get("title") or "",
            reproduction=finding.get("reproduction") or "",
            observed=finding.get("observed") or "")
    method = _text(finding.get("method")) or "GET"
    location = _text(finding.get("location"))
    if not location and _text(finding.get("parameter")):
        location = "query"
    return root_cause_key(
        program=finding.get("program_name") or "",
        host=finding.get("asset") or "",
        endpoint=finding.get("endpoint") or "/",
        category=finding.get("category") or "",
        parameter=finding.get("parameter") or "",
        behavior=behavior, method=method, location=location,
        context=coverage.context_key(finding))


def ensure_indexes() -> None:
    db.db()[CLAIMS].create_index("key", unique=True, name="hypothesis_claim_key")
    db.db()[CLAIMS].create_index([("task_id", 1)], name="hypothesis_claim_task")
    db.db()[CLAIMS].create_index([("status", 1), ("updated_at", -1)],
                                 name="hypothesis_claim_status")
    db.db()[HISTORY].create_index("fingerprint", unique=True,
                                  name="hypothesis_history_fingerprint")


def _claim_doc(task: dict[str, Any], key: str, agent_id: str) -> dict[str, Any]:
    now = db.utcnow()
    return {
        "key": key, "version": VERSION,
        "program": task.get("program_name") or "",
        "host": task.get("asset") or "",
        "endpoint": task.get("endpoint") or "",
        "path": normalized_path(task.get("endpoint") or "/"),
        "category": task.get("category") or "",
        "parameter": _text(task.get("parameter")).lower(),
        "behavior": _text(task.get("test_behavior")).lower(),
        "method": (_text(task.get("test_method")) or _text(task.get("method")) or
                   "GET").upper(),
        "task_id": task.get("task_id"),
        "agent_id": agent_id or task.get("agent_id") or "",
        "status": "active",
        "created_at": now, "updated_at": now,
        "expires_at": now + timedelta(hours=6),
    }


def _equivalent_finding(key: str) -> dict[str, Any] | None:
    """Find an existing finding with the same behavioral root cause."""
    # The key is deterministic but historical findings predate it.  Recompute
    # from the fields for a small, bounded recent window rather than scanning
    # the whole collection on every dispatch.
    for finding in db.findings().find(
            {"state": {"$in": sorted(_ACTIVE_FINDING)}},
            {"_id": 0, "finding_id": 1, "program_name": 1, "asset": 1,
             "endpoint": 1, "category": 1, "parameter": 1, "title": 1,
             "reproduction": 1, "observed": 1, "state": 1, "method": 1,
             "location": 1, "behavior": 1, "root_cause_key": 1,
             "metadata": 1, "auth_account": 1, "authenticated_account": 1,
             "owner_account": 1}).sort("created_at", -1).limit(400):
        if finding_key(finding) == key:
            return finding
    return None


def _active_claim(key: str, task_id: str) -> dict[str, Any] | None:
    now = db.utcnow()
    claim = db.db()[CLAIMS].find_one({"key": key, "status": "active",
                                      "task_id": {"$ne": task_id}})
    if not claim:
        return None
    if claim.get("expires_at") and claim["expires_at"].replace(tzinfo=None) < now.replace(tzinfo=None):
        return None
    owner = db.tasks().find_one({"task_id": claim.get("task_id")},
                                {"task_id": 1, "status": 1, "agent_role": 1,
                                 "endpoint": 1})
    if not owner or owner.get("status") in _TERMINAL_TASK:
        return None
    return {**claim, "owner_status": owner.get("status"),
            "owner_role": owner.get("agent_role")}


def _task_order(task: dict[str, Any]) -> tuple[str, str]:
    """Deterministic tie-break for two equivalent queued tasks."""
    created = task.get("created_at")
    return (str(created or ""), str(task.get("task_id") or ""))


def _active_task_owner(key: str, task: dict[str, Any]) -> dict[str, Any] | None:
    """Fallback for tasks created before the claim index existed.

    When several equivalent tasks are already queued, only the earliest one
    owns the root cause.  Without this tie-break two tasks evaluate each other
    as the owner and both are deferred.
    """
    matches: list[dict[str, Any]] = []
    for row in db.tasks().find(
            {"program_name": task.get("program_name") or "",
             "status": {"$in": sorted(_ACTIVE_TASK)},
             "task_id": {"$ne": task.get("task_id")}},
            {"_id": 0, "task_id": 1, "status": 1, "agent_role": 1,
             "program_name": 1, "created_at": 1,
             "asset": 1, "endpoint": 1, "category": 1, "parameter": 1,
             "method": 1, "test_method": 1, "test_behavior": 1,
             "test_location": 1, "input_location": 1, "target_intel": 1,
             "title": 1, "proposed_safe_test": 1, "metadata": 1,
             "auth_account": 1, "authenticated_account": 1, "owner_account": 1}).limit(500):
        if task_key(row) == key:
            matches.append(row)
    if not matches:
        return None
    matches.sort(key=_task_order)
    return matches[0]


def evaluate(task: dict[str, Any], *, agent_id: str = "") -> dict[str, Any]:
    """Decide whether this task may execute as a distinct hypothesis.

    Returns ``allowed`` plus the exact reason and owner identity.  The caller
    decides how to defer/cancel; this function never mutates a task.
    """
    key = task_key(task)
    prior = _history_outcome(task)
    if prior:
        outcome = prior.get("outcome")
        if outcome == "BLOCKED_AUTH":
            from . import readiness
            state = readiness.session_readiness(task.get("auth_target") or "",
                                                task.get("auth_account") or "")
            if state.get("state") in {"ACTIVE", "REFRESHABLE"}:
                pass
            else:
                return {"allowed": False, "reason": "blocked_auth_dependency_unavailable",
                        "root_cause_key": key, "owner_task_id": prior.get("task_id")}
        elif outcome == "FAILED_OPERATIONAL" and int(prior.get("recovery_count") or 0) < 2:
            pass
        else:
            return {"allowed": False, "reason": "unchanged_investigation_fingerprint",
                    "root_cause_key": key, "owner_task_id": prior.get("task_id"),
                    "prior_outcome": outcome, "evidence_revision": prior.get("evidence_revision")}
    metadata = task.get("metadata") or {}
    independent = bool(metadata.get("independent_validation") or
                       metadata.get("specialist_handoff"))
    try:
        # EvoGraph supplements the history fingerprint with evidence-backed
        # Task/Validator provenance. Same unchanged hypothesis is suppressed
        # before dispatch/claim; changed revisions remain eligible. It is a
        # fail-open derived layer and never changes Validator authority.
        from . import evograph
        memory_gate = evograph.dedup_decision(task, measurement_stage="claim")
        if not memory_gate.get("allowed"):
            return {"allowed": False,
                    "reason": "unchanged_investigation_fingerprint",
                    "root_cause_key": key,
                    "owner_task_id": memory_gate.get("prior_task_id"),
                    "prior_outcome": memory_gate.get("prior_state"),
                    "test_validity": memory_gate.get("validity_status"),
                    "evidence_revision": memory_gate.get("evidence_revision"),
                    "source": "evograph"}
    except Exception:
        # Mongo graph-memory outage must not block an otherwise eligible Task.
        pass
    confirmed = _equivalent_finding(key)
    if confirmed:
        # A different specialist may still independently reproduce a confirmed
        # root cause.  It must not create a second Finding; a normal duplicate
        # hunt is not dispatched again.
        return {
            "allowed": independent,
            "reason": ("independent_validation_of_confirmed"
                       if independent else "confirmed_root_cause_exists"),
            "root_cause_key": key,
            "owner_task_id": confirmed.get("task_id"),
            "duplicate_finding_id": confirmed.get("finding_id"),
            "finding_policy": "attach_to_existing",
            "independently_useful": True,
        }
    owner = _active_claim(key, task.get("task_id") or "")
    if not owner:
        other = _active_task_owner(key, task)
        if other and _task_order(task) < _task_order(other):
            # Deterministic ownership: the earliest equivalent task wins the
            # race before either has a durable claim.
            other = None
        if other:
            owner = {**other, "owner_status": other.get("status"),
                     "owner_role": other.get("agent_role")}
    if owner:
        return {
            "allowed": independent,
            "reason": ("independent_validation_of_active"
                       if independent else "equivalent_hypothesis_owned"),
            "root_cause_key": key,
            "owner_task_id": owner.get("task_id"),
            "owner_status": owner.get("owner_status") or owner.get("status"),
            "owner_role": owner.get("owner_role") or owner.get("agent_role"),
            "finding_policy": "attach_to_existing" if independent else "do_not_run",
            "independently_useful": True,
        }
    covered = coverage.covered(
        task.get("program_name") or "", task.get("asset") or "",
        normalized_path(task.get("endpoint") or "/"),
        task.get("category") or "",
        parameter=_text(task.get("parameter")).lower(),
        behavior=_text(task.get("test_behavior")).lower(),
        method=(_text(task.get("test_method")) or _text(task.get("method"))).upper(),
        location=_text(task.get("test_location") or task.get("input_location")).lower(),
        context=coverage.context_key(task))
    if covered:
        return {
            "allowed": independent,
            "reason": "valid_negative_coverage_exists",
            "root_cause_key": key,
            "owner_task_id": covered.get("task_id"),
            "coverage_outcome": covered.get("outcome"),
            "finding_policy": "do_not_run" if not independent else "attach_to_existing",
            "independently_useful": True,
        }
    return {"allowed": True, "reason": "unique_root_cause", "root_cause_key": key,
            "finding_policy": "normal", "independently_useful": False}


def claim(task: dict[str, Any], agent_id: str = "") -> dict[str, Any]:
    """Atomically record ownership for a task that may execute."""
    decision = evaluate(task, agent_id=agent_id)
    if not decision.get("allowed"):
        return decision
    key = decision["root_cause_key"]
    fingerprint, _, _ = investigation_fingerprint(task)
    prior = db.db()[HISTORY].find_one({"fingerprint": fingerprint}) or {}
    if prior.get("outcome") == "FAILED_OPERATIONAL":
        db.db()[HISTORY].update_one({"fingerprint": fingerprint},
                                    {"$inc": {"recovery_count": 1},
                                     "$set": {"updated_at": db.utcnow()}})
    now = db.utcnow()
    existing = db.db()[CLAIMS].find_one({"key": key})
    if existing and existing.get("status") == "active" and \
            existing.get("task_id") != task.get("task_id"):
        owner = db.tasks().find_one({"task_id": existing.get("task_id")},
                                    {"status": 1, "agent_role": 1})
        if owner and owner.get("status") not in _TERMINAL_TASK:
            if ((task.get("metadata") or {}).get("independent_validation") or
                    (task.get("metadata") or {}).get("specialist_handoff")):
                return {**decision, "shared_claim": True}
            decision["allowed"] = False
            decision["reason"] = "claim_race_owned"
            decision["owner_task_id"] = existing.get("task_id")
            decision["owner_status"] = owner.get("status")
            return decision
        db.db()[CLAIMS].update_one(
            {"key": key, "task_id": existing.get("task_id"), "status": "active"},
            {"$set": {"status": "released", "released_at": now,
                      "release_reason": "owner_terminal"}})
    doc = _claim_doc(task, key, agent_id)
    try:
        db.db()[CLAIMS].update_one(
            {"key": key, "$or": [{"status": {"$ne": "active"}},
                                    {"task_id": task.get("task_id")}]},
            {"$setOnInsert": {"created_at": now},
             "$set": {k: v for k, v in doc.items() if k != "created_at"}},
            upsert=True)
    except Exception as exc:  # pragma: no cover - defensive
        decision["allowed"] = False
        decision["reason"] = f"claim_write_failed:{type(exc).__name__}"
        return decision
    db.event(task.get("task_id") or "", "hypothesis_owned", {
        "root_cause_key": key, "reason": decision.get("reason"),
        "policy": decision.get("finding_policy")}, actor=agent_id or "scheduler")
    return decision


def release(task_id: str, *, reason: str = "task_closed",
            actor: str = "scheduler") -> int:
    if not task_id:
        return 0
    task = db.tasks().find_one({"task_id": task_id}) or {}
    result = db.db()[CLAIMS].update_many(
        {"task_id": task_id, "status": "active"},
        {"$set": {"status": "released", "release_reason": reason,
                  "released_at": db.utcnow()}})
    if result.modified_count:
        db.event(task_id, "hypothesis_released",
                 {"reason": reason}, actor=actor)
    if task:
        fingerprint, root, revision = investigation_fingerprint(task)
        result_doc = task.get("result") or {}
        validity = result_doc.get("test_validity") or task.get("test_validity") or {}
        details = result_doc.get("details") or {}
        conclusion = str(result_doc.get("conclusion") or task.get("conclusion") or "").upper()
        validation = str(result_doc.get("validation_outcome") or task.get("validation_outcome") or "").upper()
        if task.get("status") == "completed" and (
                conclusion in {"CONFIRMED", "VULNERABLE"} or validation == "CONFIRMED"):
            outcome = "CONFIRMED"
        elif (conclusion == "DUPLICATE" or validation == "DUPLICATE" or
              result_doc.get("duplicate_finding_id") or details.get("canonical_task_id")):
            outcome = "DUPLICATE"
        elif (validity.get("status") == "VALID_NEGATIVE" and
              validity.get("meaningful_negative") is True and
              result_doc.get("tested") is True):
            outcome = "TESTED_NEGATIVE"
        elif conclusion in {"BLOCKED_AUTH", "AUTH_REQUIRED"} or "auth" in str(reason).lower():
            outcome = "BLOCKED_AUTH"
        elif task.get("status") == "failed" and (
                (details.get("agent_unavailable") is True) or
                any(x in str(reason).lower() for x in ("operational", "worker", "delivery", "timeout"))):
            outcome = "FAILED_OPERATIONAL"
        elif conclusion in {"BLOCKED_AUTH", "BLOCKED_WAF", "BLOCKED_POLICY",
                            "RATE_LIMITED", "OUT_OF_SCOPE"}:
            outcome = "BLOCKED"
        elif task.get("status") in {"failed", "needs_review"}:
            outcome = "INCONCLUSIVE"
        else:
            outcome = "INCONCLUSIVE"
        blocker = str(details.get("blocker") or details.get("missing_evidence") or "")[:300]
        db.db()[HISTORY].update_one({"fingerprint": fingerprint}, {
            "$setOnInsert": {"created_at": db.utcnow(), "fingerprint": fingerprint,
                "root_cause_key": root, "evidence_revision": revision,
                "task_id": task_id, "program_name": task.get("program_name"),
                "asset": _text(task.get("asset")).lower(),
                "endpoint": normalized_path(task.get("endpoint") or "/"),
                "category": task.get("category"),
                "parameter": _text(task.get("parameter")).lower(),
                "auth_context": coverage.context_key(task)},
            "$set": {"outcome": outcome, "blocker": blocker,
                "updated_at": db.utcnow(), "task_id": task_id,
                "validation_outcome": validation or "UNTESTED",
                "test_validity": validity.get("status")}} , upsert=True)
    return result.modified_count


def reap(limit: int = 200) -> int:
    """Release claims whose task is terminal or whose TTL has expired."""
    released = 0
    now = db.utcnow()
    for claim in db.db()[CLAIMS].find({"status": "active"}).limit(limit):
        task = db.tasks().find_one({"task_id": claim.get("task_id")},
                                   {"status": 1})
        expired = bool(claim.get("expires_at") and claim["expires_at"].replace(tzinfo=None) < now.replace(tzinfo=None))
        if expired or not task or task.get("status") in _TERMINAL_TASK:
            result = db.db()[CLAIMS].update_one(
                {"_id": claim["_id"], "status": "active"},
                {"$set": {"status": "released",
                          "release_reason": "expired" if expired else "task_terminal",
                          "released_at": now}})
            released += result.modified_count
    return released


def attach_duplicate(finding: dict[str, Any], existing: dict[str, Any],
                     *, task_id: str = "", evidence: list[str] | None = None,
                     actor: str = "") -> dict[str, Any]:
    """Record an independent reproduction against the existing root cause."""
    now = db.utcnow()
    db.findings().update_one(
        {"finding_id": existing["finding_id"]},
        {"$addToSet": {"independent_reproductions": {
            "task_id": task_id, "evidence": [str(path) for path in (evidence or [])][:20],
            "at": now, "actor": actor or "agent"}},
         "$set": {"updated_at": now}})
    db.finding_event(existing["finding_id"], "independent_reproduction",
                     {"task_id": task_id,
                      "source_finding_id": finding.get("finding_id"),
                      "evidence": [str(path) for path in (evidence or [])][:20]},
                     actor=actor or "agent")
    return existing


def stats(*, limit: int = 20) -> dict[str, Any]:
    now = db.utcnow()
    return {
        "version": VERSION,
        "active": db.db()[CLAIMS].count_documents(
            {"status": "active", "expires_at": {"$gt": now}}),
        "released": db.db()[CLAIMS].count_documents({"status": "released"}),
        "recent": list(db.db()[CLAIMS].find(
            {}, {"_id": 0}).sort("updated_at", -1).limit(limit)),
    }
