#!/usr/bin/env python3
"""Runner for Phase-4 ASN/CIDR passive asset expansion.

Passive: reads stored live-host IPs, maps to ASN/CIDR via Cymru DNS + RIPEstat.
  python3 scripts/asn_recon_run.py                 # all programs
  python3 scripts/asn_recon_run.py --program dell
"""
import argparse
import fcntl
import json
import os
import sys

sys.path.insert(0, "/opt/watch")

_LOCK = open("/opt/watch/logs/asn_recon.lock", "w")
try:
    fcntl.flock(_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print(json.dumps({"skipped": "another asn_recon run is in progress"}))
    sys.exit(0)

from backend import asn_recon  # noqa: E402
from database.db import Programs  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="ASN/CIDR passive asset expansion")
    ap.add_argument("--program", default=None)
    ap.add_argument("--max-ips", type=int, default=int(os.getenv("ASN_MAX_IPS", "400")))
    args = ap.parse_args()
    if args.program:
        progs = [args.program]
    else:
        progs = sorted({p.program_name for p in Programs.objects.only("program_name")})
    results = [asn_recon.run(p, max_ips=args.max_ips) for p in progs]
    print(json.dumps(results, default=str))


if __name__ == "__main__":
    main()
