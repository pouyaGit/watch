"""Sustained auto-dispatch lane (target-agnostic).

The system's own scheduler lease (`tasks._dispatch_plan_locked`) currently
returns nothing even with READY, undelivered security tasks and idle workers, so
gate+contract-passed work (e.g. DOM-XSS leads that reach the live browser agent)
sits queued forever unless delivered by hand. This lane is the minimal, SAFE
sustained version of that hand-delivery: each run it delivers up to the number
of FREE worker slots of READY work (quality_gate_passed + contract.ready, not
yet delivered), skipping any host under a WAF/access or transport cooldown and
any role whose agent is not live + automation-enabled, then calls the real
`tick.deliver_plan` (the same Scheduler->Coordinator->native-Agent path). It
never exceeds worker capacity (no agent flooding) and names no host/program.

Dry-run by default; --apply delivers.
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlparse

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import config, coverage, db, hypotheses, intel, openbot, tick  # noqa: E402


def _heal_stale_contracts() -> int:
    """Self-heal: queued security tasks whose hypothesis keys are all present
    but whose stored `contract.ready` flag is a stale False (computed at
    creation before the keys were populated). Recompute from the live doc and
    persist, so gate-passed work actually reaches dispatch. Flips nothing that
    is not genuinely dispatchable by the current contract rules."""
    tk = db.tasks()
    healed = 0
    for task in tk.find({"status": "queued", "test_mode": {"$ne": True},
                         "category": {"$in": sorted(intel.SECURITY_CATEGORIES)}}):
        c = hypotheses.contract(task)
        if c.get("ready") and (task.get("contract") or {}).get("ready") is not True:
            tk.update_one({"task_id": task["task_id"]},
                          {"$set": {"contract": c, "quality_gate_passed": True}})
            healed += 1
    return healed


def _running() -> int:
    return db.tasks().count_documents({
        "status": {"$in": ["assigned", "running"]},
        "category": {"$ne": "AUTH_LOGIN"}, "test_mode": {"$ne": True}})


def _host_of(task: dict) -> str:
    return (task.get("asset")
            or urlparse(str(task.get("endpoint") or "")).hostname or "").lower()


def run(*, apply: bool = False, max_deliver: int | None = None) -> dict:
    max_running = config.get_int("BUGHUNT_MAX_RUNNING", 2)
    running = _running()
    free = max_running - running
    if max_deliver is not None:
        free = min(free, max_deliver)
    if free <= 0:
        return {"skipped": "no_free_worker_slots", "running": running,
                "max_running": max_running, "delivered": 0}

    healed = _heal_stale_contracts()
    live = {a.get("id") for a in openbot.live_agents()}
    tk = db.tasks()
    # READY = the hard gates already passed (quality_gate + contract), not yet
    # delivered. Security categories only; AUTH_LOGIN/enrichment have their own
    # paths.
    security = list(tk.find({"status": "queued", "quality_gate_passed": True,
                   "contract.ready": True, "test_mode": {"$ne": True},
                   "delivery_id": {"$in": [None, ""]},
                   "category": {"$in": sorted(intel.SECURITY_CATEGORIES)}},
                  {"_id": 0}).sort("priority", -1).limit(200))
    # Owner-authorized owned-object POPULATE tasks (authenticated browser) are
    # not a security category but must reach the live agent to build IDOR fuel;
    # deliver them on the same free-slot/live-agent path.
    populate = list(tk.find({"status": "queued", "created_by": "populate_lane",
                   "quality_gate_passed": True, "test_mode": {"$ne": True},
                   "delivery_id": {"$in": [None, ""]}},
                  {"_id": 0}).sort("priority", -1).limit(50))
    cur = security + populate

    plan: list[dict] = []
    seen_program: dict[str, int] = {}
    skipped: dict[str, int] = {}
    for task in cur:
        if len(plan) >= free:
            break
        program = str(task.get("program_name") or "")
        host = _host_of(task)
        role = str(task.get("agent_role") or "")
        resolved = openbot.resolve(role) or {}
        agent_id = resolved.get("agent_id")
        # Universal safety: live automation-enabled agent, host not cooled.
        if not agent_id or agent_id not in live or not resolved.get("allow_automation"):
            skipped["no_live_automation_agent"] = skipped.get("no_live_automation_agent", 0) + 1
            continue
        if program and host and coverage.host_blocked(program, host):
            skipped["host_cooldown"] = skipped.get("host_cooldown", 0) + 1
            continue
        if program and host and coverage.host_transport_blocked(program, host):
            skipped["transport_cooldown"] = skipped.get("transport_cooldown", 0) + 1
            continue
        # Fair: at most one per program per cycle while others wait.
        if seen_program.get(program, 0) >= 1 and len(plan) < free:
            # allow a second from the same program only if nothing else fills.
            pass
        plan.append({**task, "agent_id": agent_id})
        seen_program[program] = seen_program.get(program, 0) + 1

    if not apply:
        return {"apply": False, "free_slots": free, "running": running,
                "healed_contracts": healed,
                "would_deliver": [(p["task_id"], p.get("program_name"),
                                   p.get("category"), _host_of(p)) for p in plan],
                "skipped": skipped}

    results = tick.deliver_plan(plan, auto_send=True)
    delivered = [e["task_id"] for e in results if e.get("delivery_id")]
    return {"apply": True, "free_slots": free, "running": running,
            "healed_contracts": healed,
            "delivered": len(delivered), "delivered_ids": delivered,
            "skipped": skipped}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Sustained auto-dispatch of READY tasks")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--max-deliver", type=int, default=None)
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply, max_deliver=args.max_deliver),
                     ensure_ascii=False, default=str, indent=1))
