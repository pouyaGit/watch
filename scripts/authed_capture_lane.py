"""Root-side authenticated browser capture lane (target-agnostic).

Runs as ROOT because the session Vault is root-only: the unprivileged openbot
agent gets SESSION_MATERIAL_UNAVAILABLE when it tries to seed the browser, so
the authenticated browser capture must run where the Vault is readable (same
reason the root Broker mediates every authenticated /v1/request).

What it does each run: for a delivered owner-authorized populate/capture task
(metadata.populate_intent, bound to its own auth_account), it runs ONE bounded
authenticated browser capture of the account's own app through the Guard proxy
(the guard admits the populate_intent task; route-level host/scope/budget still
apply). The capture seeds the account's own session from the Vault and records
the application's OWN authenticated XHR/API exchanges as Target Intel evidence.
Those authenticated object URLs are exactly the owned-object fuel the
`owned_idor_chain` read-side lane needs.

READ-ONLY by default: it navigates and records; it does NOT click/submit, so no
mutation occurs. `--interaction` (owner-authorized object creation) is a
separate, opt-in step. Target-agnostic: program/account/host come from the
task; nothing is hardcoded. Dry-run by default.
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlsplit

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import browser_capture, db, guard  # noqa: E402

MAX_PER_RUN = 2


def _candidate_tasks() -> list[dict]:
    """Delivered owner-authorized populate tasks awaiting the root-side capture
    the unprivileged agent could not perform."""
    tk = db.tasks()
    # Include needs_review: the unprivileged agent could not seed the Vault and
    # parked these; the root lane re-processes them. (idor_intent, so the
    # recycler never cancels them.)
    q = {"metadata.populate_intent": True,
         "status": {"$in": ["running", "assigned", "queued", "needs_review"]},
         "test_mode": {"$ne": True}}
    return list(tk.find(q, {"_id": 0}).sort("priority", -1).limit(MAX_PER_RUN * 3))


def run(*, apply: bool = False, allow_interaction: bool = False) -> dict:
    if not guard.enabled():
        return {"error": "guard_not_enabled"}
    out: list[dict] = []
    done = 0
    for task in _candidate_tasks():
        if done >= MAX_PER_RUN:
            break
        task_id = str(task.get("task_id") or "")
        program = str(task.get("program_name") or "")
        host = str(task.get("asset") or "").lower()
        account = str(task.get("auth_account") or "")
        url = str(task.get("endpoint") or f"https://{host}/")
        md = task.get("metadata") or {}
        # Opt-in owner-authorized create click (only when explicitly allowed AND
        # the task recorded a create-control selector); default is read-only.
        interaction = str(md.get("create_selector") or "") if allow_interaction else ""
        rec = {"task_id": task_id, "program": program, "host": host,
               "account": account, "url": url[:80],
               "mode": "interact" if interaction else "read_only"}
        if not (task_id and program and host and account):
            out.append({**rec, "skipped": "incomplete_task"})
            continue
        if not apply:
            out.append({**rec, "action": "would_capture"})
            done += 1
            continue
        tk = db.tasks()
        tk.update_one({"task_id": task_id}, {"$set": {"status": "running"}})
        try:
            res = browser_capture.capture(
                program, host, url, account=account, task_id=task_id,
                max_requests=60, wait_ms=9000, interaction=interaction)
        except Exception as exc:
            tk.update_one({"task_id": task_id},
                          {"$set": {"status": "needs_review",
                                    "result": {"conclusion": "TOOL_ERROR",
                                               "detail": str(exc)[:200]}}})
            out.append({**rec, "error": str(exc)[:160]})
            continue
        result = str(res.get("result") or ("OK" if res.get("ok") else "UNKNOWN"))
        admitted = int(res.get("network_requests_admitted") or res.get("request_count") or 0)
        api_paths = res.get("api_paths") or []
        # Keep the task visible for the chain: completed when it captured authed
        # evidence, needs_review (not recycled — it is idor_intent) otherwise.
        status = "completed" if admitted > 0 else "needs_review"
        tk.update_one({"task_id": task_id},
                      {"$set": {"status": status,
                                "result": {"conclusion": "DISCOVERY_COMPLETE" if admitted else result,
                                           "network_requests_admitted": admitted,
                                           "api_paths": api_paths[:40],
                                           "evidence_path": res.get("evidence_path"),
                                           "reason": res.get("reason")}}})
        out.append({**rec, "result": result, "admitted": admitted,
                    "api_sample": [p for p in api_paths][:8]})
        done += 1
    return {"apply": apply, "allow_interaction": allow_interaction,
            "captured": sum(1 for o in out if o.get("admitted")), "detail": out}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Root-side authenticated browser capture")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--allow-interaction", action="store_true",
                    help="Owner-authorized: perform the recorded create-control click (mutation)")
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply, allow_interaction=args.allow_interaction),
                     ensure_ascii=False, default=str, indent=1))
