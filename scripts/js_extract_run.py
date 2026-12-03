#!/usr/bin/env python3
"""Runner for Phase-1 deep JS extraction (secrets + high-signal endpoints).

Offline: scans the JS blobs js_monitor already stored; no target contact.
Usage:
  python3 scripts/js_extract_run.py                 # all programs
  python3 scripts/js_extract_run.py --program dell  # one program
  python3 scripts/js_extract_run.py --max-files 300
"""
import argparse
import json
import os
import sys

sys.path.insert(0, "/opt/watch")

# single-flight so a manual run and the timer never overlap
import fcntl
_LOCK = open("/opt/watch/logs/js_extract.lock", "w")
try:
    fcntl.flock(_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print(json.dumps({"skipped": "another js_extract run is in progress"}))
    sys.exit(0)

from backend import js_findings  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Deep JS extraction (secrets + endpoints)")
    ap.add_argument("--program", default=None)
    ap.add_argument("--max-files", type=int, default=int(os.getenv("JS_EXTRACT_MAX_FILES", "600")))
    args = ap.parse_args()
    result = js_findings.run(program=args.program, max_files=args.max_files)
    print(json.dumps(result, default=str))


if __name__ == "__main__":
    main()
