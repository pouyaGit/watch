"""Correlate natural systemd ticks with Mongo scheduler/resource evidence."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import db


REPORT_ROOT = Path("/opt/watch/reports/bug-hunters")


def _journal(since: str) -> dict[str, list[dict]]:
    raw = subprocess.check_output([
        "journalctl", "-u", "bughunt-tick.service", "--since", since,
        "--no-pager", "-o", "json"], text=True)
    grouped: dict[str, list[dict]] = defaultdict(list)
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        invocation = row.get("_SYSTEMD_INVOCATION_ID") or row.get("INVOCATION_ID")
        if invocation:
            grouped[str(invocation)].append(row)
    return grouped


def _utc_from_journal(row: dict) -> datetime | None:
    value = row.get("__REALTIME_TIMESTAMP")
    try:
        return datetime.fromtimestamp(int(value) / 1_000_000, tz=timezone.utc).replace(
            tzinfo=None)
    except (TypeError, ValueError, OSError):
        return None


def run(limit: int = 10, output: str | None = None) -> dict:
    mongo_events = list(db.get_state("systemd_tick_audit", []) or [])
    by_invocation = {row.get("systemd_invocation_id"): row for row in mongo_events
                     if row.get("systemd_invocation_id")}
    grouped = _journal("2026-11-04 09:00:00")
    journal_ticks = []
    for invocation, lines in grouped.items():
        messages = [str(row.get("MESSAGE") or "") for row in lines]
        started_rows = [row for row in lines if str(row.get("MESSAGE") or "").startswith(
            "Starting bughunt-tick.service")]
        finished = any(message.startswith("Finished bughunt-tick.service") for message in messages)
        failed = any("Failed with result" in message or "timed out" in message.lower()
                     for message in messages)
        tick_line = next((message for message in messages
                          if message.startswith("# Bug-hunter tick ")), "")
        busy = any("A tick is already running" in message for message in messages)
        at = _utc_from_journal(started_rows[0]) if started_rows else None
        if not at:
            continue
        journal_ticks.append({
            "invocation_id": invocation, "systemd_started_at": at,
            "systemd_started": bool(started_rows), "systemd_finished": finished,
            "systemd_failed": failed, "tick_output": bool(tick_line), "busy": busy,
            "mongo_tick_event": by_invocation.get(invocation),
        })
    journal_ticks.sort(key=lambda row: row["systemd_started_at"], reverse=True)
    selected = journal_ticks[:max(1, limit)]
    if selected:
        start = selected[-1]["systemd_started_at"] - timedelta(seconds=45)
        end = selected[0]["systemd_started_at"] + timedelta(seconds=90)
        samples = list(db.db()["resource_samples"].find(
            {"at": {"$gte": start, "$lte": end}}, {"_id": 0}))
    else:
        samples = []
    for row in selected:
        nearby = [sample for sample in samples
                  if abs((sample.get("at") - row["systemd_started_at"]).total_seconds()) <= 45]
        sample = min(nearby, key=lambda value: abs(
            (value.get("at") - row["systemd_started_at"]).total_seconds())) if nearby else None
        row["mongo_resource_sample"] = ({
            "at": sample.get("at"),
            "openbot_memory_current": sample.get("openbot_memory_current"),
            "openbot_oom_kill": sample.get("openbot_oom_kill"),
            "memory_psi_full_avg10": sample.get("memory_psi_full_avg10"),
            "dispatch_ceiling": sample.get("dispatch_ceiling"),
            "queue_running": (sample.get("queue") or {}).get("running"),
            "queue_assigned": (sample.get("queue") or {}).get("assigned"),
            "queue_counts": (sample.get("queue") or {}).get("counts") or {},
        } if sample else None)
    instrumented = [row for row in selected if row.get("mongo_tick_event")]
    memory = [row["mongo_resource_sample"]["openbot_memory_current"] for row in selected
              if row.get("mongo_resource_sample") and
              row["mongo_resource_sample"].get("openbot_memory_current") is not None]
    oom = [row["mongo_resource_sample"]["openbot_oom_kill"] for row in selected
           if row.get("mongo_resource_sample") and
           row["mongo_resource_sample"].get("openbot_oom_kill") is not None]
    concurrency = [int(row["mongo_resource_sample"].get("queue_running") or 0) +
                   int(row["mongo_resource_sample"].get("queue_assigned") or 0)
                   for row in selected if row.get("mongo_resource_sample")]
    criteria = {
        "ten_natural_ticks": len(selected) >= limit,
        "all_systemd_success": bool(selected) and all(
            row["systemd_started"] and row["systemd_finished"] and not row["systemd_failed"]
            for row in selected),
        "all_have_mongo_resource_sample": bool(selected) and all(
            row.get("mongo_resource_sample") for row in selected),
        "max_hunt_concurrency_le_2": max(concurrency or [0]) <= 2,
        "no_openbot_oom_increment": len(set(oom)) <= 1,
        "instrumented_parity_consistent": all(
            not (row.get("mongo_tick_event") or {}).get("parity_discrepancies")
            for row in instrumented),
    }
    result = {
        "schema_version": 1,
        "audited_at": db.utcnow(),
        "requested_ticks": limit,
        "natural_ticks_audited": len(selected),
        "post_instrumentation_ticks": len(instrumented),
        "historical_ticks_supplemented": len(selected) - len(instrumented),
        "complete": all(criteria.values()),
        "criteria": criteria,
        "memory": {
            "min_openbot_bytes": min(memory) if memory else None,
            "max_openbot_bytes": max(memory) if memory else None,
            "delta_oldest_to_newest_bytes": (memory[0] - memory[-1]
                                             if len(memory) >= 2 else None),
            "oom_values": sorted(set(oom)),
        },
        "max_observed_concurrency": max(concurrency or [0]),
        "limitation": (
            f"Only {len(instrumented)} of {len(selected)} ticks contain the new compact "
            "scheduler Snapshot/Parity event; the remaining ticks are valid earlier systemd "
            "invocations correlated to Mongo resource_samples. No future tick is counted."
            if len(instrumented) < len(selected) else None),
        "ticks": selected,
    }
    target = (Path(output) if output else REPORT_ROOT /
              f"natural-ticks-audit-{db.utcnow():%Y%m%dT%H%M%SZ}.json")
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n")
    target.chmod(0o640)
    result["output"] = str(target)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--output")
    args = parser.parse_args()
    report = run(max(1, args.limit), args.output)
    print(json.dumps({
        "natural_ticks_audited": report["natural_ticks_audited"],
        "post_instrumentation_ticks": report["post_instrumentation_ticks"],
        "historical_ticks_supplemented": report["historical_ticks_supplemented"],
        "complete": report["complete"], "criteria": report["criteria"],
        "memory": report["memory"],
        "max_observed_concurrency": report["max_observed_concurrency"],
        "limitation": report["limitation"], "output": report["output"],
    }, ensure_ascii=False, default=str))
