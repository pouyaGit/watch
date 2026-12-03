#!/usr/bin/env python3
"""Run the JavaScript change monitor (see backend/js_monitor.py).

  python3 scripts/js_monitor_run.py                       # all programs, due files only
  python3 scripts/js_monitor_run.py --program NAME        # one program
  python3 scripts/js_monitor_run.py --program NAME --force  # re-check every enabled file now
  python3 scripts/js_monitor_run.py --max-fetch 500

Single-instance: a non-blocking flock on the lock file makes overlapping runs exit
immediately (the systemd timer and the UI 'scan now' button may collide).
"""
import argparse
import fcntl
import os
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from backend import js_monitor  # noqa: E402  (also opens the Mongo connection)
from utils.recon import env_int, log  # noqa: E402

LOCK_PATH = os.path.join(ROOT, "logs", "js_monitor.lock")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program", help="only this target")
    ap.add_argument("--force", action="store_true", help="re-check every enabled file of --program now")
    ap.add_argument("--max-fetch", type=int, default=env_int("JS_MONITOR_MAX_FETCH", 300))
    args = ap.parse_args()
    if args.force and not args.program:
        ap.error("--force requires --program")

    os.makedirs(os.path.dirname(LOCK_PATH), exist_ok=True)
    lock = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("js-monitor: another run is in progress, exiting")
        return 0

    started = time.time()
    try:
        if args.force:
            js_monitor.force_check(args.program)
        stats = js_monitor.run_due(program=args.program, max_fetch=args.max_fetch)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    log(
        "js-monitor: discovered={discovered} fetched={fetched} changed={changed} "
        "new_files={new_files} errors={errors} in {secs:.1f}s".format(
            secs=time.time() - started, **stats)
    )
    # Phase-1 deep extraction: pull secrets + high-signal endpoints out of the JS
    # we just fetched (offline; see backend/js_findings.py and /ui/js-findings).
    try:
        from backend import js_findings
        jf = js_findings.run(program=args.program, max_files=env_int("JS_EXTRACT_MAX_FILES", 600))
        log("js-findings: files={files} secrets={secrets} endpoints={endpoints} "
            "new={new}".format(**jf))
    except Exception as exc:  # never let extraction failure break the monitor
        log(f"js-findings: skipped ({type(exc).__name__}: {exc})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
