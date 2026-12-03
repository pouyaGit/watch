"""Finding lifecycle: CANDIDATE -> VALIDATING -> CONFIRMED / REJECTED / NEEDS_REVIEW.

Findings live in the agent-owned ``bughunt.findings`` collection.  The Watch
production ``finding`` collection is never written by default; the optional
export is schema-checked, dry-run first, and gated behind an explicit env flag.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from . import config, coverage, db, tasks, testmode

STATES = ("CANDIDATE", "VALIDATING", "CONFIRMED", "REJECTED", "NEEDS_REVIEW")
SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
LOG = logging.getLogger("bughunt.findings")


def _id() -> str:
    return f"F-{db.utcnow():%Y%m%d}-{secrets.token_hex(3)}"


def dedupe(program: str, asset: str, endpoint: str, category: str,
           parameter: str = "") -> str:
    raw = "|".join(x.strip().lower() for x in (program, asset, endpoint, category, parameter))
    return hashlib.sha256(raw.encode()).hexdigest()[:40]


def create(*, program: str, asset: str, endpoint: str, category: str,
           title: str, task_id: str, agent_role: str,
           reproduction: str, expected: str, observed: str,
           evidence: list[str] | None = None,
           confidence: float = 0.5, impact: str = "unknown",
           severity: str = "unknown", auth_context: str = "",
           parameter: str = "", force: bool = False) -> tuple[dict[str, Any], bool]:
    source_task = tasks.get(task_id) or {}
    from . import lab_scope
    if lab_scope.enabled():
        asset, endpoint = _normalize_validation_target(
            {"asset": asset, "endpoint": endpoint})
    candidate_audit = coverage.audit_evidence(evidence or [])
    production_candidate = not bool(source_task.get("test_mode") or
                                    testmode.is_test_target(asset, program=program) or
                                    source_task.get("created_by") == "test")
    if production_candidate and not candidate_audit["tested_with_evidence"]:
        raise ValueError(
            "candidate requires TESTED_WITH_EVIDENCE: exact request and response evidence")
    key = dedupe(program, asset, endpoint, category, parameter)
    if force:
        key = hashlib.sha256(f"{key}|{db.iso()}".encode()).hexdigest()[:40]
    from . import ownership
    root_key = ownership.root_cause_key(
        program=program, host=asset, endpoint=endpoint, category=category,
        parameter=parameter,
        behavior=ownership.infer_behavior(
            category=category, title=title, reproduction=reproduction,
            observed=observed),
        method=str((source_task.get("test_method") or source_task.get("method") or
                    (source_task.get("target_intel") or {}).get("method") or "")),
        location=str(source_task.get("test_location") or
                     source_task.get("input_location") or ""),
        context=coverage.context_key(source_task))
    context = coverage.context_key(source_task)
    if context:
        key = hashlib.sha256(f"{key}|context={context}".encode()).hexdigest()[:40]
    if not force:
        existing = db.findings().find_one(
            {"root_cause_key": root_key,
             "state": {"$in": ["CANDIDATE", "VALIDATING", "CONFIRMED",
                               "NEEDS_REVIEW"]}},
            sort=[("created_at", 1)])
        if not existing:
            # Historical findings predate root_cause_key; compare their
            # normalized behavior with the new candidate.
            for row in db.findings().find(
                    {"state": {"$in": ["CANDIDATE", "VALIDATING", "CONFIRMED",
                                       "NEEDS_REVIEW"]}},
                    {"_id": 0}).sort("created_at", -1).limit(400):
                if ownership.finding_key(row) == root_key:
                    existing = row
                    break
        if existing:
            db.finding_event(existing["finding_id"], "duplicate_candidate",
                             {"task_id": task_id, "category": category,
                              "endpoint": endpoint, "root_cause_key": root_key,
                              "title": title[:300]}, actor=agent_role)
            if source_task.get("metadata", {}).get("independent_validation"):
                ownership.attach_duplicate(
                    {"finding_id": None}, existing, task_id=task_id,
                    evidence=evidence or [], actor=agent_role)
            return existing, False
    now = db.utcnow()
    doc = {
        "finding_id": _id(),
        "dedupe_key": key,
        "program_name": program,
        "asset": asset,
        "endpoint": endpoint,
        "parameter": parameter,
        "category": category,
        "root_cause_key": root_key,
        "behavior": ownership.infer_behavior(
            category=category, title=title, reproduction=reproduction,
            observed=observed),
        "method": str((source_task.get("test_method") or source_task.get("method") or
                       (source_task.get("target_intel") or {}).get("method") or "")),
        "location": str(source_task.get("test_location") or
                        source_task.get("input_location") or ""),
        "independent_reproductions": [],
        "title": config.redact(title)[:300],
        "task_id": task_id,
        "agent_role": agent_role,
        "auth_context": auth_context,
        "reproduction": config.redact(reproduction)[:8000],
        "expected": config.redact(expected)[:2000],
        "observed": config.redact(observed)[:4000],
        "evidence": [config.redact(e) for e in (evidence or [])][:30],
        "evidence_audit": candidate_audit,
        "request_count": candidate_audit.get("request_count", 0),
        "hypothesis": source_task.get("hypothesis") or {},
        "source_test_validity": (source_task.get("test_validity") or
                                 (source_task.get("result") or {}).get("test_validity") or {}),
        "confidence": max(0.0, min(1.0, float(confidence))),
        "impact": config.redact(impact)[:2000],
        "severity": severity if severity in SEVERITIES else "unknown",
        "state": "CANDIDATE",
        "validation": [],
        "published": False,
        "report_path": None,
        "created_at": now,
        "updated_at": now,
    }
    try:
        db.findings().insert_one(doc)
    except DuplicateKeyError:
        existing = db.findings().find_one({"dedupe_key": key})
        if existing:
            return existing, False
        raise
    db.finding_event(doc["finding_id"], "candidate",
                     {"task_id": task_id, "category": category}, actor=agent_role)
    try:
        _handoff_specialist_candidate(doc, source_task)
    except Exception:
        # The candidate is already durable.  A handoff/queue error must not
        # turn a successful candidate filing into a lost finding.
        LOG.exception("specialist handoff failed for %s", doc["finding_id"])
    return doc, True


SPECIALIST_BY_CATEGORY = {
    "SQL_INJECTION": "WATCH_INJECTION",
    "NOSQL_INJECTION": "WATCH_INJECTION",
    "SSTI": "WATCH_INJECTION",
    "COMMAND_INJECTION": "WATCH_INJECTION",
    "INJECTION": "WATCH_INJECTION",
    "XSS": "WATCH_XSS",
    "SSRF": "WATCH_SSRF",
    "IDOR": "WATCH_IDOR_BAC",
    "BOLA": "WATCH_IDOR_BAC",
    "BAC": "WATCH_IDOR_BAC",
    "BROKEN_ACCESS_CONTROL": "WATCH_IDOR_BAC",
    "MASS_ASSIGNMENT": "WATCH_MASS_ASSIGNMENT",
    "FILE_UPLOAD": "WATCH_FILE_UPLOAD",
    "BUSINESS_LOGIC": "WATCH_BUSINESS_LOGIC",
    "AUTH": "WATCH_AUTH_SESSION",
    "AUTH_SESSION": "WATCH_AUTH_SESSION",
}


def _specialist_for(category: str) -> str | None:
    value = str(category or "").strip().upper()
    if value in SPECIALIST_BY_CATEGORY:
        return SPECIALIST_BY_CATEGORY[value]
    for prefix in ("WATCH_",):
        if value.startswith(prefix):
            value = value[len(prefix):]
    return SPECIALIST_BY_CATEGORY.get(value)


def _handoff_specialist_candidate(finding: dict[str, Any],
                                  source_task: dict[str, Any]) -> str | None:
    """Queue an independent specialist review without stopping discovery.

    A broad Task can discover a candidate outside the specialist's assigned
    lane.  A narrow enrichment Task keeps the discovering Agent's work intact
    while routing the hypothesis through the existing Scheduler/Broker to the
    existing specialist for that category.  The same path works in the lab and
    in production; it never creates a second finding and never replaces the
    Validator.
    """
    from . import lab_scope
    from urllib.parse import urlsplit
    role = _specialist_for(finding.get("category") or "")
    if not role:
        return None
    if source_task.get("agent_role") == role:
        return None
    if source_task.get("created_by") == "specialist-handoff":
        return None
    lab = lab_scope.enabled()
    if lab:
        if source_task.get("lab_context") != lab_scope.CONTEXT:
            return None
        if lab_scope.hold_problem("specialist handoff"):
            return None
        asset = lab_scope.HOST
        endpoint = lab_scope.BASE_URL + "/"
        program = finding.get("program_name") or lab_scope.PROGRAM
    else:
        program = finding.get("program_name") or ""
        asset = finding.get("asset") or ""
        endpoint = str(finding.get("endpoint") or "")
        if not endpoint.startswith(("http://", "https://")):
            if endpoint.startswith("/"):
                endpoint = f"https://{asset}{endpoint}" if asset else ""
            else:
                endpoint = f"https://{asset}/" if asset else ""
        host = (urlsplit(endpoint).hostname or "").lower()
        from . import auth
        if not program or not host or not auth.host_in_program_scope(program, host):
            return None
    finding_id = finding.get("finding_id") or ""
    existing = db.tasks().find_one({
        "metadata.specialist_handoff_finding_id": finding_id,
        "metadata.specialist_handoff_agent_role": role,
        "status": {"$in": ["queued", "assigned", "running", "completed",
                            "needs_review", "failed"]},
    })
    if existing:
        return existing.get("task_id")
    evidence = [str(path) for path in (finding.get("evidence") or [])]
    brief = (
        f"Independent specialist review of candidate {finding_id}: "
        f"{config.redact(finding.get('title') or '')} "
        f"(category {finding.get('category') or 'unknown'}). "
        "This is a review, not a fresh discovery. Inspect the retained candidate "
        f"evidence: {', '.join(evidence) or 'none attached'}. Do not assume the "
        "existing verdict is correct. Review ordinary application behavior and "
        "choose whether HTTP Observer, Browser, Dalfox, Nuclei, or ZAP passive is "
        "appropriate; if another request is useful, use only this Task's guarded "
        "path. Do not create a duplicate finding or publish anything. Record the "
        "evidence inspected, tool choice, independent assessment, follow-up "
        "decision, and limitation."
    )
    task, created = tasks.create(
        program=program, asset=asset, endpoint=endpoint,
        category="WATCH_ENRICHMENT", agent_role=role,
        title=f"{role} specialist review of {finding_id}",
        brief=brief, priority=80, behavior=f"specialist_handoff:{finding_id}:{role}",
        max_requests=10, timeout_minutes=25, created_by="specialist-handoff",
        parent_task_id=source_task.get("task_id"), finding_id=finding_id,
        evidence_references=evidence, quality_gate_passed=True,
        metadata={"specialist_handoff": True,
                  "post_blind_specialist_handoff": bool(lab),
                  "specialist_handoff_finding_id": finding_id,
                  "specialist_handoff_agent_role": role,
                  "specialist_handoff_source_task_id": source_task.get("task_id"),
                  "specialist_handoff_source_role": source_task.get("agent_role")})
    if not created:
        return task.get("task_id") if task else None
    db.finding_event(finding_id, "specialist_handoff_queued",
                     {"task_id": task["task_id"], "agent_role": role,
                      "source_task_id": source_task.get("task_id")},
                     actor="specialist-handoff")
    return task["task_id"]


def get(finding_id: str) -> dict[str, Any] | None:
    return db.findings().find_one({"finding_id": finding_id})


def list_findings(state: str | None = None, program: str | None = None,
                  limit: int = 100) -> list[dict[str, Any]]:
    query: dict[str, Any] = {}
    if state:
        query["state"] = state
    if program:
        query["program_name"] = program
    return list(db.findings().find(query, {"_id": 0}).sort(
        [("created_at", -1)]).limit(limit))


def set_state(finding_id: str, state: str, *, actor: str,
              detail: dict[str, Any] | None = None) -> dict[str, Any] | None:
    if state not in STATES:
        raise SystemExit(f"unknown state {state}")
    now = db.utcnow()
    doc = db.findings().find_one_and_update(
        {"finding_id": finding_id},
        {"$set": {"state": state, "updated_at": now}},
        return_document=ReturnDocument.AFTER,
    )
    if doc:
        db.finding_event(finding_id, f"state:{state}", detail or {}, actor=actor)
    return doc


def validate(finding_id: str, *, verdict: str, rationale: str,
             reproduces: bool | None = None, impact: str | None = None,
             severity: str | None = None, evidence: list[str] | None = None,
             validator: str = "WATCH_VALIDATOR") -> dict[str, Any] | None:
    verdict = verdict.upper()
    if verdict not in {"CONFIRMED", "REJECTED", "NEEDS_REVIEW"}:
        raise SystemExit("verdict must be CONFIRMED, REJECTED or NEEDS_REVIEW")
    existing = get(finding_id)
    if not existing:
        return None
    if verdict == "CONFIRMED":
        candidate_audit = coverage.audit_evidence(existing.get("evidence") or [])
        validator_audit = coverage.audit_evidence(evidence or [])
        fixture = testmode.is_test_target(existing.get("asset") or "",
                                          program=existing.get("program_name") or "")
        if not fixture and not candidate_audit["tested_with_evidence"]:
            raise ValueError("cannot confirm a candidate without request/response evidence")
        if not fixture and reproduces is not True:
            raise ValueError("CONFIRMED requires an independent reproduces=yes result")
        if not fixture and not validator_audit["tested_with_evidence"]:
            raise ValueError("CONFIRMED requires validator request/response evidence")
    now = db.utcnow()
    entry = {
        "verdict": verdict,
        "rationale": config.redact(rationale)[:6000],
        "reproduces": reproduces,
        "impact": config.redact(impact or "")[:2000],
        "severity": severity if severity in SEVERITIES else None,
        "evidence": [config.redact(e) for e in (evidence or [])][:20],
        "validator": validator,
        "at": now,
    }
    update: dict[str, Any] = {
        "$set": {"state": verdict, "updated_at": now},
        "$push": {"validation": entry},
    }
    if severity in SEVERITIES:
        update["$set"]["severity"] = severity
    if impact:
        update["$set"]["impact"] = config.redact(impact)[:2000]
    doc = db.findings().find_one_and_update({"finding_id": finding_id}, update,
                                            return_document=ReturnDocument.AFTER)
    if doc:
        db.finding_event(finding_id, f"validation:{verdict}",
                         {"rationale": entry["rationale"][:400]}, actor=validator)
        # A finding under validation closes its validation task.
        from . import lab_scope
        lab_tasks = list(db.tasks().find(
            {"finding_id": finding_id, "lab_context": lab_scope.CONTEXT,
             "agent_role": "WATCH_VALIDATOR",
             "status": {"$in": ["queued", "assigned", "running"]}},
            {"_id": 0}))
        if lab_scope.enabled():
            # Keep the Task lifecycle auditable when `finding validate` is the
            # terminal Validator action. The historical implementation only
            # flipped status, leaving a completed Task with no result/evidence
            # audit despite the actual request counter and validation record.
            from . import tasks as task_service
            for task in lab_tasks:
                task_id = task.get("task_id") or ""
                meter = lab_scope.usage(task_id)
                evidence_dir = config.REPORTS / "evidence" / task_id
                exchange_files = sorted(str(path) for path in evidence_dir.glob("20*.txt"))
                supplied = [str(path) for path in (evidence or [])
                            if Path(str(path)).name.lower() not in {
                                "validator-summary.txt", "validation-summary.txt"}]
                evidence_paths = list(dict.fromkeys(exchange_files + supplied))
                conclusion = ("CONFIRMED_VULNERABILITY" if verdict == "CONFIRMED" else
                              "TESTED_NEGATIVE" if verdict == "REJECTED" else
                              "INCONCLUSIVE")
                summary = (f"{verdict} {finding_id}; task-bound lab validation used "
                           f"{int(meter.get('used') or 0)}/{int(meter.get('budget') or 0)} "
                           "guarded HTTP requests.")
                details = {
                    "conclusion": conclusion,
                    "validation_outcome": verdict,
                    "requests": int(meter.get("used") or 0),
                    "request_budget": int(meter.get("budget") or 0),
                    "observed_behavior": entry["rationale"],
                    "test_coverage": summary,
                }
                task_service.complete(
                    task_id, status="needs_review" if verdict == "NEEDS_REVIEW" else "completed",
                    summary=summary, evidence=evidence_paths, details=details,
                    agent_id=task.get("agent_id") or validator)
                lab_scope.clear_session(task_id)
        else:
            # Production validation must close the Task through the same
            # lifecycle as a specialist result.  A bare status flip leaves a
            # completed Task with no finished_at/result/evidence audit, which
            # hides the validation from metrics and from later review.
            from . import tasks as task_service
            conclusion = ("CONFIRMED_VULNERABILITY" if verdict == "CONFIRMED" else
                          "TESTED_NEGATIVE" if verdict == "REJECTED" else
                          "INCONCLUSIVE")
            for task in db.tasks().find(
                    {"finding_id": finding_id, "agent_role": "WATCH_VALIDATOR",
                     "status": {"$in": ["queued", "assigned", "running"]}},
                    {"_id": 0}):
                task_id = task.get("task_id") or ""
                supplied = [str(path) for path in (evidence or [])]
                candidate_path = (config.REPORTS / "evidence" / task_id /
                                  "validator-review.json")
                if candidate_path.exists():
                    supplied.append(str(candidate_path))
                summary = (f"{verdict} {finding_id}; independent validator review "
                           f"({task.get('delivery_id') or 'no delivery'}).")
                task_service.complete(
                    task_id,
                    status=("needs_review" if verdict == "NEEDS_REVIEW"
                            else "completed"),
                    summary=summary, evidence=list(dict.fromkeys(supplied)),
                    details={
                        "conclusion": conclusion,
                        "validation_outcome": verdict,
                        "observed_behavior": entry["rationale"],
                        "test_coverage": summary,
                        "reproduces": entry.get("reproduces"),
                    },
                    agent_id=task.get("agent_id") or validator)
        # An isolated lab result stays inside its lab namespace. Production
        # publication is available only for production-context validations.
        try:
            from . import lab_scope, watch_publish

            if lab_scope.enabled():
                watch_publish.cancel(finding_id, reason="isolated lab result; publishing disabled")
            elif verdict == "CONFIRMED":
                watch_publish.enqueue(finding_id, actor=validator)
            else:
                watch_publish.cancel(finding_id, reason=f"verdict {verdict}")
        except Exception as exc:
            LOG.error("watch publication enqueue failed for %s: %s",
                      finding_id, type(exc).__name__)
            db.finding_event(finding_id, "watch_publication_enqueue_error",
                             {"error": type(exc).__name__}, actor=validator)
    return doc


def _normalize_validation_target(finding: dict[str, Any]) -> tuple[str, str]:
    """Return a task-creatable (asset, endpoint) for a finding.

    Agents sometimes store a full URL in the asset field and a path in the
    endpoint field.  That must not make the whole validation queue abort.
    """
    asset = str(finding.get("asset") or "").strip()
    endpoint = str(finding.get("endpoint") or "").strip()
    # Agents sometimes store "METHOD URL" in the endpoint field.
    endpoint = re.sub(r"^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+", "",
                      endpoint, flags=re.I).strip()
    if "://" in asset:
        parsed = urlsplit(asset)
        base = f"{parsed.scheme or 'http'}://{parsed.netloc or parsed.hostname or ''}".rstrip("/")
        asset = (parsed.hostname or "").lower()
        if endpoint.startswith("/"):
            endpoint = base + endpoint
    elif endpoint.startswith("/"):
        from . import lab_scope
        if lab_scope.enabled() and asset == lab_scope.HOST:
            endpoint = lab_scope.BASE_URL + endpoint
        else:
            endpoint = f"http://{asset}{endpoint}" if asset else endpoint
    elif endpoint and "://" not in endpoint:
        endpoint = f"http://{asset}/{endpoint.lstrip('/')}" if asset else endpoint
    if "://" in endpoint:
        parsed = urlsplit(endpoint)
        if parsed.hostname:
            asset = parsed.hostname.lower()
        endpoint = endpoint.split("#", 1)[0]
    return asset, endpoint


def ensure_validation_tasks() -> int:
    """One open validation task per finding, never more."""
    created = 0
    for finding in db.findings().find({"state": {"$in": ["CANDIDATE", "NEEDS_REVIEW"]}}):
        fid = finding["finding_id"]
        open_task = db.tasks().find_one({
            "finding_id": fid,
            "agent_role": "WATCH_VALIDATOR",
            "status": {"$in": ["queued", "assigned", "running"]},
        })
        if open_task:
            continue
        already = db.tasks().find_one({
            "finding_id": fid, "agent_role": "WATCH_VALIDATOR",
            "status": "completed",
        })
        if already:
            continue
        from . import lab_scope
        cli = (os.environ.get("BUGHUNT_LAB_CLI", "bb-lab")
               if lab_scope.enabled() else "bb")
        brief = (
            "Independently validate this candidate finding. Do not trust the reporter.\n"
            f"Finding: {fid}\nProgram: {finding['program_name']}\nAsset: {finding['asset']}\n"
            f"Endpoint: {finding.get('endpoint')}\nCategory: {finding['category']}\n"
            f"Reproduction:\n{finding.get('reproduction')}\n"
            f"Expected: {finding.get('expected')}\nObserved: {finding.get('observed')}\n"
            f"Evidence: {', '.join(finding.get('evidence') or []) or 'none'}\n\n"
            f"Hypothesis: {(finding.get('hypothesis') or {}).get('vulnerability_hypothesis', '')}\n"
            f"Original request count: {finding.get('request_count', 0)}\n"
            f"Source test validity: {finding.get('source_test_validity') or 'unknown'}\n"
            "Check reproducibility with the least intrusive method, at most 10 requests. "
            "Use an independent request/response evidence file and a positive/negative control. "
            "Do not use destructive payloads. Decide CONFIRMED / REJECTED / NEEDS_REVIEW, "
            "then run:\n"
            f"  {cli} finding validate {fid} --verdict <VERDICT> --rationale \"...\" "
            "--severity <info|low|medium|high|critical> --reproduces yes|no\n"
            f"  {cli} task result <this-task> --status completed --summary \"<verdict> ...\""
        )
        if lab_scope.enabled():
            source_task = tasks.get(finding.get("task_id") or "") or {}
            source_brief = str(source_task.get("brief") or "")
            if source_brief:
                # Validation is post-blind, so the Validator may receive the
                # reporter's disposable-account/scope context.  Without this
                # it could not independently repeat an authenticated stored
                # XSS write when the source object is owner-only.
                brief += ("\n\nREPORTER TASK CONTEXT (post-blind; includes the lab "
                          "disposable identity/scope used by the reporter):\n" +
                          source_brief[:2500])
        asset, endpoint = _normalize_validation_target(finding)
        try:
            task, made = tasks.create(
                program=finding["program_name"], asset=asset,
                endpoint=f"{endpoint}#validate",
                category="VALIDATION", agent_role="WATCH_VALIDATOR",
                title=f"Validate {finding['category']} {fid}",
                brief=brief, priority=90, created_by="finding-lifecycle",
                finding_id=fid, max_requests=10, timeout_minutes=30,
                # Two findings can share the same endpoint. The validation
                # identity must include the finding id, otherwise the task
                # dedupe key silently collapses the second validation into the
                # first finding's task.
                behavior=f"validate:{fid}",
            )
        except (ValueError, SystemExit) as exc:
            # One malformed finding must never abort the scheduler tick or
            # starve every other finding's validation.
            db.finding_event(fid, "validation_task_creation_failed",
                             {"error": str(exc)[:500], "asset": asset,
                              "endpoint": endpoint}, actor="finding-lifecycle")
            continue
        if made:
            created += 1
    return created


def report_markdown(finding: dict[str, Any]) -> str:
    val = finding.get("validation") or []
    val_lines = []
    for v in val:
        val_lines.append(
            f"- **{v.get('verdict')}** by {v.get('validator')} at {v.get('at')}\n"
            f"  - rationale: {v.get('rationale')}\n"
            f"  - reproduces: {v.get('reproduces')}\n"
            f"  - severity: {v.get('severity')}\n"
            f"  - evidence: {', '.join(v.get('evidence') or []) or 'n/a'}"
        )

    remediation_by_category = {
        "WATCH_IDOR_BAC": "Enforce server-side object-level authorization on every request: verify the authenticated principal owns or is explicitly granted the requested resource before returning it. Do not rely on client-supplied IDs or role claims. Add regression tests with a second account and a second role.",
        "WATCH_XSS": "Contextually encode all untrusted output (HTML, attribute, JS, URL contexts) and prefer framework auto-escaping. Set a restrictive Content-Security-Policy, mark cookies HttpOnly, and validate/sanitize input server-side. Avoid sinks like innerHTML/document.write with untrusted data.",
        "WATCH_SSRF": "Validate and allowlist outbound request destinations server-side; reject private/link-local/metadata ranges (169.254.0.0/16, 127.0.0.0/8, RFC1918). Resolve and pin hostnames, disable unused URL schemes and redirects, and isolate the fetcher from internal networks and cloud metadata.",
        "WATCH_INJECTION": "Use parameterized queries / prepared statements and safe APIs; never concatenate untrusted input into interpreters (SQL, OS, LDAP, template). Apply strict input validation and least-privilege data-access accounts.",
        "WATCH_OPEN_REDIRECT": "Do not build redirect targets from untrusted input. Use an allowlist of permitted destinations or relative paths only, and reject absolute/external URLs.",
        "WATCH_FILE_UPLOAD": "Validate file type/size server-side, store uploads outside the web root with non-executable permissions, randomize stored names, and serve via a content-disposition download handler. Scan for malicious content.",
        "WATCH_BUSINESS_LOGIC": "Enforce the intended workflow and state transitions server-side; validate quantities, prices, ownership and step order on the server. Do not trust client-side sequencing or hidden fields.",
        "WATCH_MASS_ASSIGNMENT": "Bind request data to an explicit allowlist of writable fields; never auto-bind request bodies to internal models. Reject or ignore unexpected/privileged attributes server-side.",
    }
    generic_remediation = (
        "Apply server-side authorization and input validation at the trust boundary; "
        "do not rely on client-side checks. Verify with a second account and a second role."
    )
    remediation = remediation_by_category.get(finding.get("category"), generic_remediation)

    severity = finding.get("severity", "unknown")
    last_rationale = val[-1].get("rationale") if val else None
    severity_text = f"Severity **{severity}**."
    if last_rationale:
        severity_text += f" {last_rationale}"

    evidence_lines = []
    for e in (finding.get("evidence") or []):
        evidence_lines.append(f"- `{e}`")
        path = Path(str(e))
        try:
            if path.suffix.lower() not in (".txt", ".json", ".log"):
                continue
            if not path.is_file() or path.stat().st_size > 200000:
                continue
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                head = fh.read(800)
        except OSError:
            continue
        evidence_lines.extend(["", "```", config.redact(head), "```"])
    evidence = "\n".join(evidence_lines) or "- none recorded"

    lines = [
        f"# {finding['title']}",
        "",
        f"| Field | Value |",
        f"|---|---|",
        f"| Finding ID | `{finding['finding_id']}` |",
        f"| Program | {finding['program_name']} |",
        f"| Asset | {finding['asset']} |",
        f"| Endpoint | `{finding.get('endpoint') or '-'}` |",
        f"| Category | {finding['category']} |",
        f"| Severity | {finding.get('severity', 'unknown')} |",
        f"| Confidence | {finding.get('confidence', 0):.2f} |",
        f"| State | {finding['state']} |",
        f"| Responsible agent | {finding.get('agent_role')} |",
        f"| Task | `{finding.get('task_id')}` |",
        f"| Authentication context | {finding.get('auth_context') or 'unauthenticated'} |",
        "",
        "## Summary of impact",
        finding.get("impact") or "Not stated.",
        "",
        "## Severity rationale",
        severity_text,
        "",
        "## Reproduction steps",
        finding.get("reproduction") or "Not recorded.",
        "",
        "## Expected behavior",
        finding.get("expected") or "Not recorded.",
        "",
        "## Observed behavior",
        finding.get("observed") or "Not recorded.",
        "",
        "## Evidence",
        evidence,
        "",
        "## Validation history",
        "\n".join(val_lines) or "No validation recorded yet.",
        "",
        "## Remediation guidance",
        remediation,
        "",
        "---",
        "Generated by the Watch bug-hunter agent team. Secrets and session tokens are "
        "never included in this report.",
        "",
    ]
    return "\n".join(lines)


def write_report(finding: dict[str, Any]) -> str:
    config.ensure_dirs()
    path = config.REPORTS / "findings" / f"{finding['finding_id']}.md"
    path.write_text(report_markdown(finding), encoding="utf-8")
    path.chmod(0o640)
    db.findings().update_one({"finding_id": finding["finding_id"]},
                             {"$set": {"report_path": str(path), "updated_at": db.utcnow()}})
    return str(path)


def publish(finding_id: str, actor: str = "WATCH_COORDINATOR") -> dict[str, Any] | None:
    from . import lab_scope
    if lab_scope.enabled():
        raise SystemExit("production Watch publication is disabled in this lab")
    doc = get(finding_id)
    if not doc:
        return None
    if doc["state"] != "CONFIRMED":
        raise SystemExit("only CONFIRMED findings can be published")
    path = write_report(doc)
    db.findings().update_one(
        {"finding_id": finding_id},
        {"$set": {"published": True, "published_at": db.utcnow(),
                  "published_by": actor, "report_path": path}},
    )
    db.finding_event(finding_id, "published", {"report": path}, actor=actor)
    try:
        from . import watch_publish

        watch_publish.enqueue(finding_id, actor=actor)
    except Exception as exc:
        LOG.error("watch publication enqueue failed for %s: %s",
                  finding_id, type(exc).__name__)
    return get(finding_id)


def export_to_watch(finding_id: str, write: bool = False) -> dict[str, Any]:
    """Map to Watch's Finding schema. Dry-run unless BB_ALLOW_WATCH_FINDING_WRITE=1."""
    from . import lab_scope
    if lab_scope.enabled():
        return {"ok": False, "written": False,
                "reason": "production Watch export is disabled in this lab"}
    doc = get(finding_id)
    if not doc:
        raise SystemExit("unknown finding")
    from . import watch_schema

    mapped = watch_schema.map_finding(doc)
    errors = watch_schema.validate(mapped)
    allowed = config.get("BB_ALLOW_WATCH_FINDING_WRITE", "0") == "1"
    if errors:
        return {"ok": False, "errors": errors, "mapped": mapped, "written": False}
    if not write or not allowed:
        return {"ok": True, "dry_run": True, "mapped": mapped, "written": False,
                "reason": "write disabled; set BB_ALLOW_WATCH_FINDING_WRITE=1 to enable"}
    result = db.watch()["finding"].update_one(
        {"target": mapped["target"], "name": mapped["name"]},
        {"$set": {"last_seen": db.utcnow(), "severity": mapped["severity"],
                  "matched": mapped["matched"], "extra": mapped["extra"]},
         "$setOnInsert": {"program_name": mapped["program_name"],
                          "scope": mapped["scope"], "source": mapped["source"],
                          "first_seen": db.utcnow(), "status": "open"}},
        upsert=True,
    )
    db.finding_event(finding_id, "exported_to_watch",
                     {"upserted": bool(result.upserted_id)}, actor="coordinator")
    return {"ok": True, "dry_run": False, "written": bool(result.upserted_id or result.matched_count),
            "mapped": mapped}
