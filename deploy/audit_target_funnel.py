"""Read-only parity audit for the real capacity scheduler.

The scheduler dry-run is the audit snapshot: it uses the production scoring,
coverage, execution-dedup and selection code without creating tasks or moving
endpoint/URL cursors. Supplemental counts never replace that decision.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import capacity, coverage, db, hypotheses, scoring


REPORT_ROOT = Path("/opt/watch/reports/bug-hunters")


def _legacy_host_prefilter_differences(snapshot: dict) -> list[dict]:
    """Find rows the former audit dropped before the real scorer saw them."""
    differences: dict[str, dict] = {}
    for program, offset in (snapshot.get("scan_offsets") or {}).items():
        covered = coverage.snapshot(program)
        behavior = scoring.intel.snapshot(program)
        http = scoring._http_index(program)
        cursor = db.watch()["endpoints"].find(
            scoring.endpoint_pool_query(program), {"_id": 0}
        ).sort("hit_count", -1).skip(max(0, int(offset or 0))).limit(20000)
        for ep in cursor:
            host = (ep.get("subdomain") or "").strip().lower()
            path = ep.get("path") or "/"
            norm = coverage.normalize_path(path)
            if host not in covered.get("hosts", {}):
                continue
            exact = behavior.get((host, norm))
            if not scoring._fresh_verified_path(exact):
                continue
            params, body_params = scoring._usable_params(ep)
            scored = scoring.score_endpoint(
                ep, list((http.get(host) or {}).get("tech") or []), {},
                params=params, body_params=body_params)
            if not scored:
                continue
            for category in scoring._selected_categories(
                    scored, set(scoring.intel.SECURITY_CATEGORIES)):
                item = {
                    "program_name": program, "subdomain": host,
                    "path": path, "normalized_path": norm,
                    "endpoint": ep.get("example_url") or path,
                    "category": category, "params": params,
                    "body_params": body_params, "intel": exact or {},
                }
                candidate_id = hypotheses.candidate_id(item)
                differences[candidate_id] = {
                    "candidate_id": candidate_id,
                    "program": program, "host": host, "path": norm,
                    "category": category,
                    "legacy_audit_decision": "host_cooldown_prefiltered",
                    "scheduler_path_decision": "exact_path_exception_evaluated",
                    "exact_status": (exact or {}).get("final_status") or
                                    (exact or {}).get("observed_status"),
                    "last_observed": (exact or {}).get("last_observed"),
                    "coverage_task_id": (covered.get("hosts", {}).get(host) or {}).get(
                        "task_id"),
                }
    return sorted(differences.values(), key=lambda row: row["candidate_id"])


def run(output: str | None = None) -> dict:
    # This is the sole candidate-decision pass. dry_run guarantees that scan
    # offsets and URL cursors are not advanced and no task/session probe occurs.
    scheduler = capacity.replenish(dry_run=True)
    candidate_rows = list(scheduler.get("candidate_audit") or [])
    gate_counts = Counter(
        "gate_released" if row.get("gate_ok") else
        str(row.get("gate_action") or "blocked") for row in candidate_rows)
    legacy_differences = _legacy_host_prefilter_differences(scheduler)
    parity = scheduler.get("parity") or {}
    discrepancies = list(parity.get("discrepancies") or [])
    discrepancies.extend(legacy_differences)
    result = {
        "schema_version": 2,
        "snapshot_id": scheduler.get("snapshot_id"),
        "snapshot_at": scheduler.get("snapshot_at"),
        "read_only": True,
        "cursor_advance": False,
        "scheduler": {
            "scan_offsets": scheduler.get("scan_offsets") or {},
            "filter_counts": scheduler.get("filter_counts") or {},
            "candidate_decisions": candidate_rows,
            "candidate_decision_counts": dict(gate_counts),
            "selected_items": scheduler.get("selected_items") or [],
            "candidate_skips": scheduler.get("candidate_skips") or {},
            "parity": parity,
        },
        "audit": {
            "gate_released_ids": list(parity.get("gate_released_ids") or []),
            "scheduler_selected_ids": list(parity.get("scheduler_selected_ids") or []),
            "consistent": bool(parity.get("consistent", False)),
        },
        "discrepancies": discrepancies,
        "legacy_host_prefilter_discrepancy_count": len(legacy_differences),
        "supplemental_counts": {
            program["program_name"]: {
                "endpoints": db.watch()["endpoints"].count_documents(
                    {"program_name": program["program_name"]}),
                "urls": db.watch()["urls"].count_documents(
                    {"program_name": program["program_name"]}),
                "input_pool": db.watch()["endpoints"].count_documents(
                    scoring.endpoint_pool_query(program["program_name"])),
            }
            for program in db.programs()
        },
        "note": ("Candidate audit and scheduler selection are one dry-run snapshot. "
                 "Supplemental collection counts are descriptive only."),
    }
    target = (Path(output) if output else REPORT_ROOT /
              f"target-funnel-parity-{db.utcnow():%Y%m%dT%H%M%SZ}.json")
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n")
    target.chmod(0o640)
    result["output"] = str(target)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output")
    args = parser.parse_args()
    report = run(args.output)
    print(json.dumps({
        "snapshot_id": report["snapshot_id"],
        "consistent": report["audit"]["consistent"],
        "candidate_count": len(report["scheduler"]["candidate_decisions"]),
        "discrepancies": len(report["discrepancies"]),
        "legacy_host_prefilter_discrepancies":
            report["legacy_host_prefilter_discrepancy_count"],
        "output": report["output"],
    }, ensure_ascii=False))
