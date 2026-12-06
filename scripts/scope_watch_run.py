#!/usr/bin/env python3
"""Scope-change watcher — the highest-ROI "be first" signal.

Snapshots every program's in-scope list and, on each run, alerts on domains that
were ADDED since last time (a program expanding scope = a golden few hours to be
first). Snapshot lives in logs/ (git-ignored runtime state), so target scope is
never committed. Alert-only by default; pass --kick to also trigger enum on the
new scope immediately.

  python3 scripts/scope_watch_run.py            # detect + alert
  python3 scripts/scope_watch_run.py --kick     # + launch enum on new scope
"""
import argparse
import json
import os
import subprocess
import sys
from datetime import datetime

sys.path.insert(0, "/opt/watch")

from database.db import Programs  # noqa: E402
from database.change_events import record_change  # noqa: E402
from backend.surface_alerts import notify_scope_added  # noqa: E402

SNAPSHOT = "/opt/watch/logs/scope_snapshot.json"
VENV_PY = "/opt/watch/venv/bin/python3"


def _load():
    try:
        with open(SNAPSHOT) as fh:
            return json.load(fh)
    except Exception:
        return {}


def _current():
    out = {}
    for p in Programs.objects.only("program_name", "scopes"):
        out[p.program_name] = sorted({s for s in (p.scopes or []) if s})
    return out


def _kick_enum(program):
    """Fire-and-forget enum on a program whose scope just grew."""
    try:
        subprocess.Popen([VENV_PY, "/opt/watch/enum/watch_enum_all.py", "--program", program],
                         cwd="/opt/watch", stdout=subprocess.DEVNULL,
                         stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         start_new_session=True)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="Scope-change watcher")
    ap.add_argument("--kick", action="store_true", help="launch enum on newly added scope")
    args = ap.parse_args()

    prev, cur = _load(), _current()
    first_run = not prev
    totals = {"programs": len(cur), "added": 0}
    for program, scopes in cur.items():
        added = sorted(set(scopes) - set(prev.get(program, [])))
        # On first run (or a brand-new program) we only baseline — no alert storm.
        if added and not first_run and program in prev:
            totals["added"] += len(added)
            notify_scope_added(program, added)
            for d in added:
                try:
                    record_change(program, d, "scope_added", new_value=d)
                except Exception:
                    pass
            if args.kick:
                _kick_enum(program)

    os.makedirs(os.path.dirname(SNAPSHOT), exist_ok=True)
    tmp = SNAPSHOT + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(cur, fh, indent=0, sort_keys=True)
    os.replace(tmp, SNAPSHOT)
    totals["baselined"] = first_run
    print(json.dumps({**totals, "at": datetime.now().isoformat(timespec="seconds")}))


if __name__ == "__main__":
    main()
