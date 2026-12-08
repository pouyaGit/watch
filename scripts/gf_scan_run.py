#!/usr/bin/env python3
"""Run the gf scan: loop bounded batches until the program's URLs are exhausted
or the time budget runs out. Spawned on-demand by the /ui/gf page and by the
`gf` heavy lane."""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend import gf_scan  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--program")
    ap.add_argument("--max-minutes", type=float, default=None)
    ap.add_argument("--max-urls", type=int, default=50000)
    args = ap.parse_args()

    deadline = time.time() + args.max_minutes * 60 if args.max_minutes else None
    tot_u = tot_m = 0
    while True:
        u, m = gf_scan.scan(program=args.program, max_urls=args.max_urls)
        tot_u += u
        tot_m += m
        if u == 0:
            break
        if deadline and time.time() >= deadline:
            break
    print(f"[gf] done: {tot_u} urls scanned, {tot_m} matches")


if __name__ == "__main__":
    main()
