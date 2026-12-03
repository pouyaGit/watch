"""Reconstruct the historical 119-candidate cohort against current evidence.

This audit is read-only. It keeps execution dedup and evidence coverage as
separate decisions and never requeues or changes a task.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import coverage, db, hypotheses, intel, scoring


DEFAULT_COHORT = Path("/opt/watch/reports/bug-hunters/target-funnel-20261103.json")
REPORT_ROOT = Path("/opt/watch/reports/bug-hunters")


def _task_history(task: dict) -> dict:
    result = task.get("result") or {}
    audit = result.get("evidence_audit") or task.get("evidence_audit") or {}
    target = task.get("target_intel") or {}
    task_item = {
        "program_name": task.get("program_name"), "subdomain": task.get("asset"),
        "endpoint": task.get("endpoint"),
        "normalized_path": coverage.normalize_path(task.get("endpoint") or "/"),
        "category": task.get("category"), "intel": target,
    }
    return {
        "task_id": task.get("task_id"), "status": task.get("status"),
        "category": task.get("category"),
        "tested": (task.get("evidence_criterion") == coverage.TESTED_WITH_EVIDENCE or
                   bool(audit.get("tested_with_evidence"))),
        "criterion": task.get("evidence_criterion"),
        "conclusion": result.get("conclusion") or task.get("validation_outcome"),
        "evidence": list(result.get("evidence") or task.get("evidence_references") or []),
        "evidence_fingerprint": hypotheses.evidence_fingerprint(task_item),
        "parameters": coverage.tested_parameters(task),
        "behavior": coverage.behavior_key(task),
        "created_at": task.get("created_at"), "updated_at": task.get("updated_at"),
        "finished_at": task.get("finished_at"),
        "dispatched": bool(task.get("assigned_at") or task.get("started_at") or
                           task.get("delivery_id")),
    }


def _primary_blocker(*, direct: list[dict], discovery: list[dict], gate: dict,
                     coverage_row: dict | None, findings: list[dict]) -> tuple[str, list[str]]:
    secondary: list[str] = []
    if findings:
        states = {str(row.get("state") or "") for row in findings}
        if "CONFIRMED" in states:
            return "validated_vulnerability", secondary
        return "candidate_awaiting_or_rejected_validation", sorted(states)
    if any(row.get("tested") for row in direct):
        return "tested_with_evidence_no_candidate", [
            str(row.get("conclusion") or "unknown") for row in direct if row.get("tested")]
    statuses = {str(row.get("status") or "unknown") for row in direct}
    if "needs_review" in statuses:
        return "execution_needs_review_manual", sorted(statuses)
    if statuses & {"failed", "timeout"}:
        return "execution_failed_manual", sorted(statuses)
    if direct:
        return "execution_incomplete_or_terminal", sorted(statuses)
    missing = list(gate.get("missing") or [])
    if discovery:
        return "discovery_only_gate_not_released", missing
    if coverage_row:
        return "coverage_without_matching_execution", [
            str(coverage_row.get("outcome") or "unknown")]
    if not gate.get("ok"):
        return "gate:" + (missing[0] if missing else "unknown"), missing[1:]
    return "gate_released_no_task", secondary


def run(cohort_path: Path = DEFAULT_COHORT, output: str | None = None) -> dict:
    raw = cohort_path.read_bytes()
    source = json.loads(raw)
    candidates = list(source.get("candidates") or [])
    snapshot_at = db.utcnow()
    all_tasks = list(db.tasks().find({}, {"_id": 0}))
    all_findings = list(db.findings().find({}, {"_id": 0}))
    coverage_by_program = {}
    coverage_rows_by_scope = {}
    members = []
    for original in candidates:
        item = dict(original)
        program = str(item.get("program_name") or "")
        host = str(item.get("subdomain") or "").lower()
        norm = str(item.get("normalized_path") or
                   coverage.normalize_path(item.get("endpoint") or item.get("path") or "/"))
        category = str(item.get("category") or "")
        item["normalized_path"] = norm
        candidate_id = hypotheses.candidate_id(item)
        matching = [task for task in all_tasks
                    if task.get("program_name") == program and
                    str(task.get("asset") or "").lower() == host and
                    coverage.normalize_path(task.get("endpoint") or "/") == norm]
        direct_tasks = [task for task in matching if task.get("category") == category]
        discovery_tasks = [task for task in matching
                           if task.get("category") == "WATCH_ENRICHMENT"]
        direct = [_task_history(task) for task in direct_tasks]
        discovery = [_task_history(task) for task in discovery_tasks]
        current_intel = db.target_intel().find_one(
            {"program": program, "host": host, "normalized_endpoint": norm},
            {"_id": 0}, sort=[("updated_at", -1)]) or item.get("intel") or {}
        gate_item = dict(item)
        gate_item["intel"] = current_intel
        gate_item["candidate_id"] = candidate_id
        gate = intel.quality_gate(current_intel, gate_item,
                                  session_ready=False, two_accounts=False)
        if program not in coverage_by_program:
            coverage_by_program[program] = coverage.snapshot(program, at=snapshot_at)
        covered = coverage_by_program[program]
        test_parameter = scoring._choose_test_parameter(
            gate_item, category, covered, direct)
        test_behavior = (scoring._test_behavior(gate_item, category, test_parameter)
                         if test_parameter else "")
        if test_parameter:
            gate_item["test_parameter"] = test_parameter
        if test_behavior:
            gate_item["test_behavior"] = test_behavior
        prior_scope = ([row for row in direct
                        if scoring._prior_matches_parameter(row, test_parameter)
                        and scoring._prior_matches_behavior(row, test_behavior)]
                       if test_parameter else direct)
        execution = scoring.execution_dedup_decision(prior_scope, gate_item)
        scope_key = (program, host, norm, category)
        path_scope_key = (host, norm, category)
        if scope_key not in coverage_rows_by_scope:
            coverage_rows_by_scope[scope_key] = list(db.coverage().find(
                {"program": program, "host": host, "path": norm,
                 "category": category, "until": {"$gt": snapshot_at}},
                {"_id": 0, "task_id": 1, "parameter": 1, "parameters": 1,
                 "behavior_key": 1, "tested": 1, "outcome": 1,
                 "at": 1, "until": 1}))
        active_scope_rows = coverage_rows_by_scope[scope_key]
        if test_parameter and test_behavior:
            coverage_row = (covered.get("behaviors") or {}).get(
                (host, norm, category, test_parameter.lower(), test_behavior))
        elif test_parameter:
            coverage_row = (covered.get("parameters") or {}).get(
                (host, norm, category, test_parameter.lower()))
        else:
            coverage_row = (covered.get("path_rows") or {}).get(path_scope_key)
        coverage_blocked = (bool(coverage_row) if test_parameter else
                            path_scope_key in covered["paths"])
        coverage_tested = bool(coverage_row and coverage_row.get("tested"))
        task_ids = [row["task_id"] for row in direct + discovery if row.get("task_id")]
        linked_findings = [row for row in all_findings
                           if row.get("task_id") in task_ids]
        primary, secondary = _primary_blocker(
            direct=direct, discovery=discovery, gate=gate,
            coverage_row=coverage_row if coverage_blocked else None,
            findings=linked_findings)
        observed_params = list(current_intel.get("observed_parameters") or
                               item.get("params") or [])
        body_params = list(item.get("body_params") or [])
        lifecycle = {
            "observed_surface": bool(observed_params or body_params),
            "hypothesis": bool(item.get("vulnerability_hypothesis")),
            "verified": current_intel.get("observation_level") == "http_verified",
            "gate_passed": bool(gate.get("ok")),
            "queued": bool(direct),
            "dispatched": any(row.get("dispatched") for row in direct),
            "tested_with_evidence": any(row.get("tested") for row in direct),
            "candidate_finding": bool(linked_findings),
            "validator_verdict": any(row.get("state") in {"CONFIRMED", "REJECTED"}
                                     for row in linked_findings),
        }
        members.append({
            "candidate_id": candidate_id,
            "cohort_source_index": len(members),
            "program": program, "specialty": category,
            "host": host, "endpoint": item.get("endpoint"), "normalized_path": norm,
            "method": current_intel.get("method") or "GET",
            "observed_inputs": {"query": observed_params, "body": body_params},
            "evidence_origin": {
                "discovery_source": current_intel.get("discovery_source"),
                "observation_level": current_intel.get("observation_level"),
                "supporting_evidence": current_intel.get("supporting_evidence") or [],
                "evidence_path": current_intel.get("evidence_path"),
                "last_observed": current_intel.get("last_observed"),
            },
            "exact_path_http": {
                "observed_status": current_intel.get("observed_status"),
                "final_status": current_intel.get("final_status"),
                "endpoint_valid": current_intel.get("endpoint_valid"),
                "waf_blocked": current_intel.get("waf_blocked"),
            },
            "authentication_required": bool(item.get("requires_auth")),
            "hypothesis_text": item.get("vulnerability_hypothesis"),
            "quality_gate": gate,
            "lifecycle": lifecycle,
            "task_ids": [row.get("task_id") for row in direct],
            "discovery_task_ids": [row.get("task_id") for row in discovery],
            "task_history": direct,
            "discovery_history": discovery,
            "execution_dedup": execution,
            "execution_scope": {
                "parameter": test_parameter or None,
                "behavior": test_behavior or None,
                "prior_task_ids": [row.get("task_id") for row in prior_scope
                                   if row.get("task_id")],
            },
            "evidence_coverage": {
                "scope_rows_active": bool(active_scope_rows),
                "active_scope_row_count": len(active_scope_rows),
                "active_scope_rows": active_scope_rows,
                "scheduler_blocked": coverage_blocked,
                "tested": coverage_tested,
                "task_id": (coverage_row or {}).get("task_id"),
                "outcome": (coverage_row or {}).get("outcome"),
                "at": (coverage_row or {}).get("at"),
                "until": (coverage_row or {}).get("until"),
            },
            "findings": [{"finding_id": row.get("finding_id"),
                          "state": row.get("state"),
                          "validation": row.get("validation")}
                         for row in linked_findings],
            "primary_stop_reason": primary,
            "secondary_stop_reasons": secondary,
        })
    lifecycle_counts = {stage: sum(bool(row["lifecycle"].get(stage)) for row in members)
                        for stage in ("observed_surface", "hypothesis", "verified",
                                      "gate_passed", "queued", "dispatched",
                                      "tested_with_evidence", "candidate_finding",
                                      "validator_verdict")}
    result = {
        "schema_version": 1,
        "snapshot_at": snapshot_at,
        "read_only": True,
        "cohort": {
            "source": str(cohort_path),
            "source_at": source.get("at"),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "members": len(members),
            "unique_candidate_ids": len({row["candidate_id"] for row in members}),
            "categories": dict(Counter(row["specialty"] for row in members)),
            "programs": dict(Counter(row["program"] for row in members)),
        },
        "funnel": lifecycle_counts,
        "primary_stop_reasons": dict(Counter(row["primary_stop_reason"] for row in members)),
        "execution_dedup": {
            "blocked": sum(row["execution_dedup"]["blocked_automatic"] for row in members),
            "reasons": dict(Counter(row["execution_dedup"]["reason"] for row in members)),
        },
        "evidence_coverage": {
            "active_scopes": sum(row["evidence_coverage"]["scope_rows_active"]
                                  for row in members),
            "scheduler_blocked": sum(row["evidence_coverage"]["scheduler_blocked"]
                                      for row in members),
            "tested_scheduler_blocks": sum(
                bool(row["evidence_coverage"]["scheduler_blocked"] and
                     row["evidence_coverage"]["tested"]) for row in members),
            "tested_matching_rows": sum(
                bool(row["evidence_coverage"]["tested"]) for row in members),
        },
        "execution_coverage_comparison": {},
        "members": members,
    }
    execution_ids = {row["candidate_id"] for row in members
                     if row["execution_dedup"]["blocked_automatic"]}
    coverage_ids = {row["candidate_id"] for row in members
                    if row["evidence_coverage"]["scheduler_blocked"]}
    result["execution_coverage_comparison"] = {
        "same_snapshot_at": snapshot_at,
        "execution_dedup_blocked_candidate_ids": sorted(execution_ids),
        "evidence_coverage_blocked_candidate_ids": sorted(coverage_ids),
        "overlap_candidate_ids": sorted(execution_ids & coverage_ids),
        "execution_only_candidate_ids": sorted(execution_ids - coverage_ids),
        "coverage_only_candidate_ids": sorted(coverage_ids - execution_ids),
        "equivalent_on_cohort": execution_ids == coverage_ids,
    }
    target = (Path(output) if output else REPORT_ROOT /
              f"candidate-lifecycle-119-{db.utcnow():%Y%m%dT%H%M%SZ}.json")
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n")
    target.chmod(0o640)
    result["output"] = str(target)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cohort", type=Path, default=DEFAULT_COHORT)
    parser.add_argument("--output")
    args = parser.parse_args()
    report = run(args.cohort, args.output)
    print(json.dumps({
        "cohort": report["cohort"], "funnel": report["funnel"],
        "execution_dedup": report["execution_dedup"],
        "evidence_coverage": report["evidence_coverage"],
        "execution_coverage_comparison": report["execution_coverage_comparison"],
        "primary_stop_reasons": report["primary_stop_reasons"],
        "output": report["output"],
    }, ensure_ascii=False, default=str))
