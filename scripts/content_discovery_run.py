#!/usr/bin/env python3
"""Runner for Phase-5 content/directory discovery (ffuf).

ACTIVE lane — sends real requests to targets. Ban-averse defaults; on-demand.
  python3 scripts/content_discovery_run.py --program dell
  python3 scripts/content_discovery_run.py --program dell --max-hosts 10 --no-raft
"""
import argparse
import fcntl
import json
import sys

sys.path.insert(0, "/opt/watch")

_LOCK = open("/opt/watch/logs/content_discovery.lock", "w")
try:
    fcntl.flock(_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print(json.dumps({"skipped": "another content_discovery run is in progress"}))
    sys.exit(0)

from backend import content_discovery  # noqa: E402
from database.db import Programs  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Content/directory discovery (ffuf)")
    ap.add_argument("--program", default=None, help="program name (required: active lane is per-target)")
    ap.add_argument("--max-hosts", type=int, default=content_discovery.DEF_MAX_HOSTS)
    ap.add_argument("--rate", type=int, default=content_discovery.DEF_RATE)
    ap.add_argument("--threads", type=int, default=content_discovery.DEF_THREADS)
    ap.add_argument("--no-raft", action="store_true", help="seed+curated only (most conservative)")
    args = ap.parse_args()
    if args.program:
        progs = [args.program]
    else:
        progs = sorted({p.program_name for p in Programs.objects.only("program_name")})
    results = [content_discovery.run(p, max_hosts=args.max_hosts,
                                     use_raft=not args.no_raft,
                                     rate=args.rate, threads=args.threads)
               for p in progs]
    print(json.dumps(results, default=str))


if __name__ == "__main__":
    main()
