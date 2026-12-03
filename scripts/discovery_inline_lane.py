#!/usr/bin/env python3
"""discovery_inline_lane.py — mechanical WATCH_DISCOVERY executor.

Leases queued WATCH_DISCOVERY tasks and runs intel.observe_http on the task's
endpoint through the task-bound metered transport (Guard/SOCKS5). Writes the
HTTP outcome via tasks.complete() -- no LLM. Target Prioritizer was giving
false TOOL_ERROR conclusions on tasks whose underlying transport works; this
lane gets the mechanical answer so the dispatcher doesn't need to route
DISCOVERY to an LLM agent at all.

Bounded: --max N tasks per run (default 10), --timeout per task seconds
(default 30), --max-minutes overall (default 10). Dry-run by default; --apply
to actually lease + complete.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timezone, timedelta

sys.path.insert(0, "/opt/watch/bug-hunters")

from pymongo import ReturnDocument  # noqa: E402

from bughunt import db, intel, tasks  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


def _classify_outcome(result: dict) -> tuple[str, str, str]:
    """Return (task_status, conclusion, summary) from observe_http result."""
    # Observer-level refusals are not transport errors: report them as what
    # they are so they are never mistaken for a TOOL_ERROR.
    rc = str(result.get("result") or "").upper()
    if rc in ("NOT_SENT", "OUT_OF_SCOPE", "BLOCKED_AUTH"):
        why = result.get("reason") or result.get("detail") or ""
        return ("failed", rc, f"observer {rc}: {str(why)[:200]}")
    exchanges = result.get("exchanges") or []
    if not exchanges:
        return ("failed", "TOOL_ERROR",
                f"no HTTP exchange: {result.get('reason') or result.get('stop_reason') or 'unknown'}")
    last = exchanges[-1]
    status = last.get("status")
    err = last.get("error")
    stop = result.get("stop_reason") or ""
    if err:
        return ("failed", "TOOL_ERROR",
                f"{err} on {last.get('url','')[:120]}")
    if status is None:
        return ("failed", "TOOL_ERROR", f"no status, stop={stop}")
    if status in (404, 410):
        return ("completed", "ENDPOINT_NOT_FOUND",
                f"HTTP {status} on {last.get('url','')[:120]}")
    if status == 405:
        return ("completed", "DISCOVERY_COMPLETE",
                f"HTTP 405 method not allowed (surface exists); {last.get('url','')[:120]}")
    if 200 <= status < 400:
        return ("completed", "DISCOVERY_COMPLETE",
                f"HTTP {status} reached; {len(exchanges)} exchanges; stop={stop or 'ok'}")
    if status in (401, 403):
        return ("completed", "ACCESS_DENIED_UNCLASSIFIED",
                f"HTTP {status} (authz/edge); {last.get('url','')[:120]}")
    return ("completed", "INCONCLUSIVE",
            f"HTTP {status}; {last.get('url','')[:120]}")


def _lease(now, timeout_s: int) -> dict | None:
    """Atomically grab the next queued WATCH_DISCOVERY task by priority."""
    return db.tasks().find_one_and_update(
        {"status": "queued", "category": "WATCH_DISCOVERY"},
        {"$set": {
            "status": "assigned",
            "assigned_at": now,
            "updated_at": now,
            "deadline": now + timedelta(seconds=timeout_s + 30),
            "lease_until": now + timedelta(seconds=timeout_s + 60),
            "assignee": "discovery-inline-lane",
        }},
        sort=[("priority", -1), ("created_at", 1)],
        return_document=ReturnDocument.AFTER,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--max", type=int, default=int(os.environ.get("DISCOVERY_LANE_MAX", "10")))
    ap.add_argument("--timeout", type=int, default=int(os.environ.get("DISCOVERY_LANE_TIMEOUT", "30")))
    ap.add_argument("--max-minutes", type=int, default=int(os.environ.get("DISCOVERY_LANE_MAX_MINUTES", "10")))
    args = ap.parse_args()

    # The observer records evidence files on disk; that path only exists in
    # the agent execution context. Set a conservative role env.
    os.environ.setdefault("WATCH_AGENT_ROLE", "WATCH_DISCOVERY")

    deadline = time.monotonic() + args.max_minutes * 60
    processed = completed = failed = 0
    outcomes: dict[str, int] = {}

    while processed < args.max and time.monotonic() < deadline:
        now = _now()
        if not args.apply:
            # Dry: preview the next task without leasing.
            t = db.tasks().find_one({"status": "queued", "category": "WATCH_DISCOVERY"},
                                    sort=[("priority", -1), ("created_at", 1)])
            if not t:
                break
            print(f"  DRY  prio={t.get('priority')} {t.get('asset','')[:36]:36} "
                  f"{t.get('endpoint','')[:80]}")
            processed += 1
            # Avoid dry infinite loop: break after one preview.
            if processed >= 1:
                break
            continue

        t = _lease(now, args.timeout)
        if not t:
            break
        processed += 1
        host = t.get("asset") or ""
        program = t.get("program_name") or ""
        endpoint = t.get("endpoint") or (f"https://{host}/" if host else "")
        if not program or not host or not endpoint:
            tasks.complete(t["task_id"], status="failed",
                           summary="missing program/asset/endpoint on task",
                           details={"conclusion": "TOOL_ERROR"})
            failed += 1
            outcomes["bad_task"] = outcomes.get("bad_task", 0) + 1
            continue
        try:
            res = intel.observe_http(program, host, endpoint,
                                     role="discovery", task_id=t["task_id"],
                                     max_requests=2)
        except Exception as exc:
            tasks.complete(t["task_id"], status="failed",
                           summary=f"observer raised {type(exc).__name__}: {str(exc)[:200]}",
                           details={"conclusion": "TOOL_ERROR",
                                    "stop_reason": f"exception:{type(exc).__name__}"})
            failed += 1
            outcomes["exception"] = outcomes.get("exception", 0) + 1
            continue
        status, conclusion, summary = _classify_outcome(res)
        details = {
            "conclusion": conclusion,
            "observer_result": res.get("result") or "",
            "stop_reason": res.get("stop_reason") or "",
            "request_count": res.get("request_count"),
            "exchange_count": len(res.get("exchanges") or []),
            "observed_url": (res.get("exchanges") or [{}])[-1].get("url"),
            "observed_status": (res.get("exchanges") or [{}])[-1].get("status"),
        }
        tasks.complete(t["task_id"], status=status, summary=summary,
                       details=details,
                       confidence=0.8 if conclusion == "DISCOVERY_COMPLETE" else 0.4)
        if status == "completed":
            completed += 1
        else:
            failed += 1
        outcomes[conclusion] = outcomes.get(conclusion, 0) + 1
        print(f"  {conclusion:28} {host[:32]:32} {endpoint[:60]}")

    mode = "APPLY" if args.apply else "DRY"
    print(f"[{mode}] processed={processed} completed={completed} failed={failed} "
          f"outcomes={outcomes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
