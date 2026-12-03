"""Focused pilot planning and evidence-backed quality metrics."""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Iterable

from . import config, coverage, db, intel, scoring, tasks

PILOT_PROGRAMS = ("digicert", "wien", "dell", "indeed")
PILOT_LIMIT = 10
NON_HUNT_CATEGORIES = ("WATCH_ENRICHMENT", "WATCH_PRIORITIZER",
                       "WATCH_SECURITY_RESEARCH", "AUTH_LOGIN", "VALIDATION")


def select(programs: Iterable[str] = PILOT_PROGRAMS, per_program: int = PILOT_LIMIT,
           create: bool = False, session_only: bool = False) -> dict[str, Any]:
    """Select the highest-quality endpoints and explain every choice.

    Selection is read-only by default.  Creation still goes through the normal
    capacity, session, intelligence and quality gates.
    """
    programs = tuple(programs)
    selected: dict[str, list[dict[str, Any]]] = {}
    shortfall: dict[str, int] = {}
    created: list[str] = []
    blocked: list[str] = []
    pilot_id = f"P-{db.utcnow():%Y%m%dT%H%M%S}"
    for program in programs:
        rows: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        # Rotate through the whole endpoint corpus until the requested number
        # of evidence-backed targets is found; never pad with guesses.
        for offset in (0, 20000, 40000, 60000, 80000, 100000):
            result = scoring.prioritise(
                # Ask for a wider candidate pool than the pilot size: the
                # gate then removes WAF/dead/low-value rows instead of the
                # selector stopping at the first ten ranked rows.
                program=program, limit=max(per_program * 10, 40),
                create_tasks=False, min_priority=15, exclude_covered=True,
                scan_offset=offset)
            for row in result.get("ranked") or []:
                key = (row.get("subdomain"), row.get("normalized_path"),
                       row.get("category"))
                if key in seen or not _eligible(row):
                    continue
                seen.add(key)
                if session_only and not row.get("session_ready"):
                    continue
                rows.append(row)
            if len(rows) >= per_program:
                break
        rows = rows[:per_program]
        selected[program] = rows
        shortfall[program] = max(0, per_program - len(rows))
        if create:
            from . import capacity
            for row in rows:
                row["pilot_id"] = pilot_id
            outcome = capacity.create_from_items(rows, actor="WATCH_PILOT")
            created.extend(outcome.get("created") or [])
            blocked.extend(outcome.get("reasons") or [])
    return {
        "pilot_id": pilot_id, "programs": list(programs),
        "per_program": per_program, "create": create,
        "selected": {name: [_explain(row) for row in rows]
                     for name, rows in selected.items()},
        "selected_counts": {name: len(rows) for name, rows in selected.items()},
        "shortfall": shortfall,
        "created": created, "blocked": blocked,
        "note": ("Only gate-passing, HTTP-observed targets are selected. A "
                 "shortfall is reported rather than filled with guessed URLs."),
    }


def _eligible(row: dict[str, Any]) -> bool:
    """Pilot admission: evidence-backed and meaningful, not merely ranked."""
    gate = row.get("quality_gate") or {}
    record = row.get("intel") or {}
    if not gate.get("ok") or gate.get("action") != "hunt":
        return False
    if record.get("url_kind") != "observed":
        return False
    if record.get("observation_level") != "http_verified":
        return False
    if record.get("endpoint_valid") is False:
        return False
    if record.get("waf_blocked"):
        return False
    if record.get("observed_status") in (401, 403, 404, 406, 410, 429):
        return False
    if float(row.get("intel_confidence") or
             record.get("confidence_score") or 0) < 0.55:
        return False
    # Public docs/marketing pages are not pilot material even if a weak
    # reflection parameter exists.
    if int((row.get("priority_components") or {}).get("business_impact") or 0) < 40:
        return False
    return True


def _explain(row: dict[str, Any]) -> dict[str, Any]:
    gate = row.get("quality_gate") or {}
    record = row.get("intel") or {}
    return {
        "program": row.get("program_name"), "host": row.get("subdomain"),
        "endpoint": row.get("endpoint"), "path": row.get("path"),
        "category": row.get("category"), "priority": row.get("priority"),
        "legacy_priority": row.get("legacy_priority"),
        "confidence": row.get("intel_confidence"),
        "source": record.get("discovery_source"),
        "url_kind": record.get("url_kind"),
        "observed_status": record.get("observed_status"),
        "content_type": record.get("content_type"),
        "functionality": record.get("known_functionality"),
        "observed_parameters": record.get("observed_parameters") or [],
        "why": row.get("priority_components") or {},
        "quality_gate": gate,
        "hypothesis": row.get("vulnerability_hypothesis"),
        "baseline_plan": row.get("baseline_plan"),
        "validation_criteria": row.get("validation_criteria"),
    }


def _task_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows) or 1
    valid = 0
    testable = 0
    tested = 0
    auth_tasks = 0
    auth_tested = 0
    inconclusive = 0
    duplicates = 0
    invalid = 0
    requests = 0
    for row in rows:
        record = row.get("target_intel") or {}
        confidence = row.get("intel_confidence")
        if confidence is None:
            confidence = record.get("confidence_score")
        if float(confidence or 0) >= 0.55:
            valid += 1
        if row.get("quality_gate_passed") or (row.get("quality_gate") or {}).get("ok"):
            testable += 1
        audit = (row.get("result") or {}).get("evidence_audit") or \
            coverage.audit_evidence((row.get("result") or {}).get("evidence") or [],
                                    (row.get("result") or {}).get("details") or {})
        is_tested = bool(audit.get("tested_with_evidence"))
        tested += int(is_tested)
        requests += int(audit.get("request_count") or 0)
        conclusion = str((row.get("result") or {}).get("conclusion") or "").upper()
        if conclusion == "INCONCLUSIVE":
            inconclusive += 1
        if (not is_tested) or conclusion in {
                "ENDPOINT_NOT_FOUND", "OUT_OF_SCOPE", "TOOL_ERROR", "BLOCKED_AUTH"}:
            invalid += 1
        if row.get("auth_account") or row.get("authenticated_account"):
            auth_tasks += 1
            auth_tested += int(is_tested)
        if "duplicate" in str((row.get("result") or {}).get("summary") or "").lower():
            duplicates += 1
    return {
        "tasks": len(rows),
        "valid_endpoint_ratio": round(valid / total, 3) if rows else 0.0,
        "hypothesis_testability_ratio": round(testable / total, 3) if rows else 0.0,
        "actual_tests_with_evidence": tested,
        "actual_test_ratio": round(tested / total, 3) if rows else 0.0,
        "authenticated_comparison_coverage": round(auth_tested / auth_tasks, 3)
        if auth_tasks else 0.0,
        "inconclusive_rate": round(inconclusive / total, 3) if rows else 0.0,
        "invalid_test_rate": round(invalid / total, 3) if rows else 0.0,
        "duplicate_test_rate": round(duplicates / total, 3) if rows else 0.0,
        "total_requests": requests,
    }


def _finding_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    task_ids = [row.get("task_id") for row in rows]
    findings = list(db.findings().find({"task_id": {"$in": task_ids}}))
    candidates = sum(1 for item in findings if item.get("state") == "CANDIDATE")
    confirmed = sum(1 for item in findings if item.get("state") == "CONFIRMED")
    rejected = sum(1 for item in findings if item.get("state") == "REJECTED")
    decided = confirmed + rejected
    return {
        "candidate_findings": candidates,
        "confirmed_findings": confirmed,
        "rejected_findings": rejected,
        "candidate_rate": round(candidates / max(1, len(rows)), 3),
        "confirmed_rate": round(confirmed / max(1, len(rows)), 3),
        "false_positive_rate": round(rejected / decided, 3) if decided else 0.0,
    }


def _pilot_start(pilot_id: str) -> datetime | None:
    match = re.match(r"P-(\d{8})T(\d{6})", pilot_id or "")
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1) + match.group(2), "%Y%m%d%H%M%S")
    except ValueError:
        return None


def report(start: datetime | None = None, end: datetime | None = None,
           pilot_id: str | None = None, baseline_limit: int = 79) -> dict[str, Any]:
    """Compare pilot quality with the previous task baseline using real data."""
    end = end or db.utcnow()
    start = start or (_pilot_start(pilot_id) if pilot_id else None) or (end - timedelta(hours=24))
    query: dict[str, Any] = {"created_at": {"$gte": start, "$lte": end},
                             "test_mode": {"$ne": True},
                             "category": {"$nin": list(NON_HUNT_CATEGORIES)},
                             "program_name": {"$in": list(PILOT_PROGRAMS)}}
    if pilot_id:
        query["pilot_id"] = pilot_id
    rows = list(db.tasks().find(query, {"_id": 0}))
    baseline_query = {"created_at": {"$lt": start}, "test_mode": {"$ne": True},
                      "category": {"$nin": list(NON_HUNT_CATEGORIES)},
                      "program_name": {"$in": list(PILOT_PROGRAMS)}}
    baseline_rows = list(db.tasks().find(baseline_query, {"_id": 0})
                         .sort("created_at", -1).limit(baseline_limit))
    # Only finished work can be judged; queued/running tasks are not "invalid".
    finished = [row for row in rows if row.get("status") in
                {"completed", "failed", "blocked_auth", "needs_review"}]
    current = _task_metrics(finished)
    current["in_progress"] = len(rows) - len(finished)
    baseline_finished = [row for row in baseline_rows if row.get("status") in
                         {"completed", "failed", "blocked_auth", "needs_review"}]
    baseline = _task_metrics(baseline_finished)
    current.update(_finding_metrics(finished))
    baseline.update(_finding_metrics(baseline_finished))
    selected = {program: sum(1 for row in rows if row.get("program_name") == program)
                for program in PILOT_PROGRAMS}
    result = {
        "window": {"start": db.iso(start), "end": db.iso(end)},
        "pilot_id": pilot_id,
        "selected_endpoints": selected,
        "current": current,
        "baseline": {**baseline, "baseline_limit": baseline_limit},
        "delta": {key: round(current.get(key, 0) - baseline.get(key, 0), 3)
                  for key in ("valid_endpoint_ratio", "hypothesis_testability_ratio",
                              "actual_test_ratio", "authenticated_comparison_coverage",
                              "inconclusive_rate", "invalid_test_rate",
                              "duplicate_test_rate", "candidate_rate",
                              "confirmed_rate", "false_positive_rate")},
        "tasks": [],
        "note": "Quality is measured by validated evidence, not request or completion count.",
    }
    for row in rows:
        audit = (row.get("result") or {}).get("evidence_audit") or \
            coverage.audit_evidence((row.get("result") or {}).get("evidence") or [],
                                    (row.get("result") or {}).get("details") or {})
        result["tasks"].append({
            "task_id": row.get("task_id"), "program": row.get("program_name"),
            "endpoint": row.get("endpoint"), "agent": row.get("agent_role"),
            "category": row.get("category"), "status": row.get("status"),
            "conclusion": (row.get("result") or {}).get("conclusion"),
            "quality_gate": row.get("quality_gate"),
            "intel_confidence": row.get("intel_confidence"),
            "requests": audit.get("request_count", 0),
            "state": ("TESTED_WITH_EVIDENCE" if audit.get("tested_with_evidence")
                      else "NOT_TESTED"),
            "evidence": (row.get("result") or {}).get("evidence") or [],
        })
    return result
