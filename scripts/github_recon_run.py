#!/usr/bin/env python3
"""Runner for Phase-3 GitHub code-dorking recon (off-target).

Needs a GitHub token (env GITHUB_TOKEN / /etc/bughunt/github.env / ~/.watch_github_token).
  python3 scripts/github_recon_run.py                   # all programs
  python3 scripts/github_recon_run.py --program dell --max-queries 30
"""
import argparse
import fcntl
import json
import os
import sys

sys.path.insert(0, "/opt/watch")

_LOCK = open("/opt/watch/logs/github_recon.lock", "w")
try:
    fcntl.flock(_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print(json.dumps({"skipped": "another github_recon run is in progress"}))
    sys.exit(0)

from backend import github_recon  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="GitHub code-dorking recon")
    ap.add_argument("--program", default=None)
    ap.add_argument("--max-queries", type=int, default=int(os.getenv("GH_MAX_QUERIES", "40")))
    ap.add_argument("--no-fetch", action="store_true", help="only record mentions, do not fetch file bodies")
    args = ap.parse_args()
    print(json.dumps(github_recon.run(program=args.program, max_queries=args.max_queries,
                                      fetch_files=not args.no_fetch), default=str))


if __name__ == "__main__":
    main()
