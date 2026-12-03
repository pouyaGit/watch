"""Target-agnostic needs_review recycler.

Security tasks whose quality gate found the surface structurally non-testable
(no observed input, endpoint not verified, noise surface, ...) land in
needs_review and accumulate — and scoring keeps re-proposing the same surfaces,
so they churn. This sweep feeds each such rejection into the yield-based
template suppressor (template_yield, as a non-yield signal) so a template
repeatedly proven non-testable is pushed below the dispatch floor by scoring,
and retires the task so it stops cluttering. Purely behavioral: no host or
program is named. Dry-run by default; --apply to act.
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlparse

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import coverage, db  # noqa: E402
from bughunt import template_yield as ty  # noqa: E402

_NONTESTABLE_MISSING = {
    "input_not_observed", "observed_request_input_missing", "endpoint_not_verified",
    "low_existence_confidence", "functionality_unknown",
    "recent_application_evidence_missing", "read_only_template_not_established",
    "non_testable_noise_surface",
}
_NONTESTABLE_REASON = {
    "non_testable_noise_surface", "no_specialist_for_role",
    "discovery_finished_but_hypothesis_not_testable",
}
# Never retire auth/session tasks (the monitor owns those) or a confirmed finding.
_SKIP_CATEGORIES = {"AUTH_LOGIN", "WATCH_AUTH_SESSION", "AUTH_SESSION_REFRESH"}


def _recyclable(task: dict) -> bool:
    if (task.get("category") or "") in _SKIP_CATEGORIES:
        return False
    if str((task.get("result") or {}).get("conclusion") or "") == "CONFIRMED_VULNERABILITY":
        return False
    # A DOM/client-side source->sink lead (jsflow) is NOT non-testable noise: it
    # is a real static trace awaiting BROWSER reproduction (a confirmation-channel
    # gap), not a dead surface. Never recycle it, and never feed it to the
    # template suppressor (that would wrongly suppress real JS assets).
    if str(task.get("created_by") or "") == "dom_feed":
        return False
    if any("jsflow" in str(e) for e in (task.get("evidence_references") or [])):
        return False
    # An owned-object IDOR/BOLA lead (idor_lane / owned_idor_chain) is a real
    # authenticated authorization test awaiting the two-account comparison, not
    # dead surface. Never recycle it.
    if str(task.get("created_by") or "") in {"idor_lane", "owned_idor_chain"}:
        return False
    if (task.get("metadata") or {}).get("idor_intent"):
        return False
    missing = set((task.get("quality_gate") or {}).get("missing") or [])
    reason = str(task.get("needs_review_reason") or "")
    return bool((missing & _NONTESTABLE_MISSING) or (reason in _NONTESTABLE_REASON))


def run(*, apply: bool = False, limit: int = 300) -> dict:
    tk = db.tasks()
    cur = tk.find({"status": "needs_review", "test_mode": {"$ne": True}},
                  {"task_id": 1, "category": 1, "program_name": 1, "endpoint": 1,
                   "asset": 1, "quality_gate": 1, "needs_review_reason": 1, "result": 1,
                   "created_by": 1, "evidence_references": 1, "metadata": 1})
    recycled = 0
    seeded = 0
    examined = 0
    for task in cur:
        examined += 1
        if not _recyclable(task):
            continue
        program = task.get("program_name") or ""
        path = urlparse(str(task.get("endpoint") or "")).path or "/"
        if apply:
            ty.record(program, path, yielded=False)
            seeded += 1
            db.tasks().update_one(
                {"task_id": task.get("task_id")},
                {"$set": {"status": "cancelled",
                          "cancel_reason": "recycled_non_testable_surface",
                          "recycled_at": db.utcnow()}})
            recycled += 1
        else:
            seeded += 1
        if apply and recycled >= limit:
            break
    return {"apply": apply, "examined": examined, "recyclable": seeded,
            "recycled": recycled}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Recycle non-testable needs_review tasks")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--limit", type=int, default=300)
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply, limit=args.limit), default=str, indent=1))
