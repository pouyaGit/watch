"""Read-only audit of natural fallback-scheduler ticks.

Parses the journal for completed ``bughunt-tick.service`` runs and joins each
tick to the tasks it created.  It never invokes the scheduler, never moves a
cursor and never changes a task.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import db

REPORT_ROOT = Path("/opt/watch/reports/bug-hunters")
_TICK = re.compile(r"# Bug-hunter tick (?P<at>\S+)")
_QUEUE = re.compile(r"Queue: (?P<queue>\{.*\})")
_CAPACITY = re.compile(r"Capacity scheduler: (?P<capacity>\{.*\})\s*$")
_MEMORY = re.compile(r"memory peak, (?P<swap>[^ ]+) memory swap peak")


def _journal(since: str) -> list[dict]:
    proc = subprocess.run(
        ["journalctl", "-u", "bughunt-tick.service", "--since", since,
         "--no-pager", "-o", "short-iso"],
        capture_output=True, text=True, check=False)
    return [{"line": line} for line in proc.stdout.splitlines()]


def collect(since: str, limit: int = 20) -> dict:
    rows = _journal(since)
    ticks: dict[str, dict] = {}
    current = None
    for row in rows:
        line = row["line"]
        match = _TICK.search(line)
        if match:
            current = {"at": match.group("at"), "queue": None,
                       "capacity": None, "memory_peak": None}
            ticks[current["at"]] = current
            continue
        if current is None:
            continue
        match = _QUEUE.search(line)
        if match:
            try:
                current["queue"] = json.loads(match.group("queue"))
            except ValueError:
                current["queue"] = match.group("queue")
        match = _CAPACITY.search(line)
        if match:
            try:
                current["capacity"] = json.loads(match.group("capacity"))
            except ValueError:
                current["capacity"] = match.group("capacity")
        match = _MEMORY.search(line)
        if match:
            current["memory_peak"] = match.group("swap")
    ordered = sorted(ticks.values(), key=lambda item: item["at"])[-limit:]
    for tick in ordered:
        at = datetime.fromisoformat(tick["at"].replace("Z", "+00:00"))
        tick["created"] = [
            {"task_id": row.get("task_id"), "category": row.get("category"),
             "asset": row.get("asset"), "status": row.get("status"),
             "criterion": row.get("evidence_criterion")}
            for row in db.tasks().find(
                {"created_at": {"$gte": at - timedelta(seconds=5),
                                "$lt": at + timedelta(minutes=3)}},
                {"_id": 0, "task_id": 1, "category": 1, "asset": 1,
                 "status": 1, "evidence_criterion": 1})
        ]
    return {
        "read_only": True,
        "cursor_advance": False,
        "since": since,
        "ticks": ordered,
        "tick_count": len(ordered),
        "tasks_created": sum(len(tick["created"]) for tick in ordered),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--since", default="2026-11-04 11:45:00")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--output")
    args = parser.parse_args()
    result = collect(args.since, args.limit)
    target = Path(args.output) if args.output else REPORT_ROOT / (
        f"natural-ticks-stage2-{db.utcnow():%Y%m%dT%H%M%SZ}.json")
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2,
                                 default=str) + "\n")
    target.chmod(0o640)
    print(json.dumps({"output": str(target), "tick_count": result["tick_count"],
                      "tasks_created": result["tasks_created"]},
                     ensure_ascii=False))
