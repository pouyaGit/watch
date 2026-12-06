#!/usr/bin/env python3
"""Fresh-triage lane — be first on brand-new live hosts.

Instead of waiting for the 12 h heavy rotation, this runs often (e.g. every
15 min) and touches ONLY hosts that appeared recently and were never triaged:
  * flags login/admin panels immediately (human jumps on business-logic);
  * runs the private nuclei templates (exposures) on just those hosts;
  * alerts on any fresh finding; marks each host fresh_triaged_at so it's done once.
Bounded + in-scope only. Fast because it works on the fresh delta, not the whole DB.

  python3 scripts/fresh_triage_run.py --max-minutes 10
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta

sys.path.insert(0, "/opt/watch")

from database.db import Http, upsert_finding  # noqa: E402
from database.change_events import record_change  # noqa: E402
from utils.recon import (  # noqa: E402
    Deadline, env_int, host_of, in_scope, log, meets_floor, scope_index,
)
from backend import surface_alerts  # noqa: E402

PRIVATE_TEMPLATES = "/opt/watch/nuclei/private_templates"
_LIVE = {"200", "204", "301", "302", "307", "308", "401", "403", "405"}


def _fresh_hosts(index, window_hours, limit, deadline):
    cutoff = datetime.now() - timedelta(hours=window_hours)
    out = []
    rows = (Http.objects(created_date__gte=cutoff, fresh_triaged_at=None)
            .only("program_name", "subdomain", "url", "final_url", "status_code", "title", "tech")
            .order_by("-created_date").no_cache().batch_size(128))
    for d in rows:
        if deadline.expired() or len(out) >= limit:
            break
        if str(d.status_code) not in _LIVE:
            continue
        host = d.subdomain or host_of(d.url or "")
        scopes, oos = index.get(d.program_name, ([], []))
        if not host or not in_scope(host, scopes, oos):
            continue
        out.append(d)
    return out


def _run_nuclei(hosts, tmp, deadline):
    targets = os.path.join(tmp, "fresh.txt")
    out_file = os.path.join(tmp, "fresh.jsonl")
    with open(targets, "w") as fh:
        for d in hosts:
            fh.write((d.final_url or d.url or f"https://{d.subdomain}") + "\n")
    secs = deadline.remaining(env_int("FRESH_NUCLEI_TIMEOUT", 600))
    if secs < 20:
        return []
    argv = ["nuclei", "-l", targets, "-t", PRIVATE_TEMPLATES, "-jsonl", "-o", out_file,
            "-silent", "-disable-update-check", "-nc",
            "-rl", str(env_int("NUCLEI_RATE_LIMIT", 50)), "-timeout", "8",
            "-severity", os.getenv("FRESH_SEVERITY", "low,medium,high,critical")]
    try:
        subprocess.run(argv, cwd="/opt/watch", stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=secs, check=False)
    except Exception:
        pass
    results = []
    try:
        with open(out_file) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    results.append(json.loads(line))
    except Exception:
        pass
    return results


def run(max_minutes, max_hosts, window_hours):
    deadline = Deadline(max_minutes)
    index = scope_index()
    hosts = _fresh_hosts(index, window_hours, max_hosts, deadline)
    log(f"--- Fresh-triage: {len(hosts)} fresh untriaged live host(s)")
    totals = {"fresh_hosts": len(hosts), "panels": 0, "findings": 0}
    prog_of = {}
    for d in hosts:
        host = d.subdomain or host_of(d.url or "")
        prog_of[host] = d.program_name
        reason = surface_alerts.looks_like_panel(d.title, d.url, d.tech)
        if reason:
            totals["panels"] += 1
            surface_alerts.notify_new_panel(d.program_name, host, d.title, d.final_url or d.url, reason)
            try:
                record_change(d.program_name, host, "panel_surface", new_value=reason)
            except Exception:
                pass

    if hosts and not deadline.expired():
        tmp = tempfile.mkdtemp(prefix="fresh-triage-")
        try:
            for obj in _run_nuclei(hosts, tmp, deadline):
                matched = obj.get("matched-at") or obj.get("host") or ""
                host = host_of(matched) or matched
                info = obj.get("info") or {}
                sev = (info.get("severity") or "unknown").lower()
                name = obj.get("template-id") or info.get("name") or "nuclei"
                program = prog_of.get(host) or next(
                    (p for h, p in prog_of.items() if h and h in matched), "unknown")
                is_new = upsert_finding({
                    "program_name": program, "target": matched, "source": "nuclei",
                    "name": name, "severity": sev, "matched": matched,
                    "extra": {"template": name, "via": "fresh-triage"},
                })
                if is_new:
                    totals["findings"] += 1
                    if meets_floor(sev):
                        surface_alerts.notify_fresh_finding(program, host, name, sev, matched)
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)

    # mark every fresh host triaged so we act once
    now = datetime.now()
    for d in hosts:
        try:
            Http.objects(id=d.id).update(set__fresh_triaged_at=now)
        except Exception:
            pass
    log(f"=== Fresh-triage: {totals['fresh_hosts']} hosts, {totals['panels']} panels, "
        f"{totals['findings']} new findings ===")
    return totals


def main():
    ap = argparse.ArgumentParser(description="Fresh-triage lane (be first on new surface)")
    ap.add_argument("--max-minutes", type=float, default=None)
    ap.add_argument("--max-hosts", type=int, default=env_int("FRESH_MAX_HOSTS", 300))
    ap.add_argument("--window-hours", type=float, default=float(os.getenv("FRESH_WINDOW_HOURS", "48")))
    args = ap.parse_args()
    print(json.dumps(run(args.max_minutes, args.max_hosts, args.window_hours)))


if __name__ == "__main__":
    main()
