#!/usr/bin/env python3
"""
crawl_output_retention.py -- bound the on-disk crawl/output artifact tree.

The watch-maintenance timer prunes MongoDB (Urls/ChangeEvent) but never the
filesystem, so crawl/output grows without limit (tens of GB over weeks). The
bug-hunter agents consume watch recon exclusively through MongoDB, so these
per-run artifact directories are disposable once they age out.

Policy (safe by construction):
  * Keep every run directory whose age is within CRAWL_RETENTION_DAYS.
  * Always keep the most recent run directory per target, even if old, so a
    dormant program never loses its last recon snapshot.
  * A directory is deleted only when BOTH its mtime AND the timestamp in its
    name are older than the cutoff -- an actively written run (fresh mtime)
    can never be removed.

Dry-run by default: nothing is deleted without --apply.

Usage:
  python3 scripts/crawl_output_retention.py                 # report
  python3 scripts/crawl_output_retention.py --apply         # prune

Env knobs:
  CRAWL_OUTPUT_DIR         root of run directories (default /opt/watch/crawl/output)
  CRAWL_RETENTION_DAYS     keep runs newer than this many days (default 7)
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import time

DEFAULT_ROOT = os.environ.get("CRAWL_OUTPUT_DIR", "/opt/watch/crawl/output")
DEFAULT_DAYS = int(os.environ.get("CRAWL_RETENTION_DAYS", "7"))

# e.g. all_indeed.net_20261115_134900  ->  target="all_indeed.net"
NAME_RX = re.compile(r"^(?P<target>.+)_(?P<date>\d{8})_(?P<time>\d{6})$")


def _name_epoch(name: str) -> float | None:
    m = NAME_RX.match(name)
    if not m:
        return None
    try:
        return time.mktime(time.strptime(m.group("date") + m.group("time"),
                                         "%Y%m%d%H%M%S"))
    except ValueError:
        return None


def _target(name: str) -> str:
    m = NAME_RX.match(name)
    return m.group("target") if m else name


def _dir_size(path: str) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(path):
        for fn in filenames:
            try:
                total += os.lstat(os.path.join(dirpath, fn)).st_size
            except OSError:
                pass
    return total


def plan(root: str, days: int):
    now = time.time()
    cutoff = now - days * 86400
    entries = []
    for name in os.listdir(root):
        path = os.path.join(root, name)
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        entries.append((name, path, mtime, _target(name), _name_epoch(name)))

    # Newest run per target is always protected.
    newest_per_target: dict[str, tuple] = {}
    for e in entries:
        tgt = e[3]
        if tgt not in newest_per_target or e[2] > newest_per_target[tgt][2]:
            newest_per_target[tgt] = e
    protected = {e[1] for e in newest_per_target.values()}

    to_delete = []
    for name, path, mtime, tgt, name_epoch in entries:
        if path in protected:
            continue
        if mtime >= cutoff:
            continue
        # Double-guard: if the name carries a timestamp, it must also be old.
        if name_epoch is not None and name_epoch >= cutoff:
            continue
        to_delete.append((name, path, mtime))
    return entries, to_delete


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=DEFAULT_ROOT)
    ap.add_argument("--days", type=int, default=DEFAULT_DAYS)
    ap.add_argument("--apply", action="store_true", help="actually delete (default: report only)")
    args = ap.parse_args()

    if not os.path.isdir(args.root):
        print(f"crawl_output_retention: root not found: {args.root}", file=sys.stderr)
        return 1

    entries, to_delete = plan(args.root, args.days)
    freed = sum(_dir_size(p) for _n, p, _m in to_delete)
    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"[{mode}] root={args.root} keep_days={args.days}")
    print(f"  total run dirs : {len(entries)}")
    print(f"  to delete      : {len(to_delete)}")
    print(f"  to keep        : {len(entries) - len(to_delete)}")
    print(f"  space to free  : {freed / 1024 / 1024 / 1024:.2f} GB")

    if not args.apply:
        for name, _p, mtime in sorted(to_delete, key=lambda x: x[2])[:10]:
            print(f"    would delete: {name}  ({time.strftime('%Y-%m-%d', time.localtime(mtime))})")
        if len(to_delete) > 10:
            print(f"    ... and {len(to_delete) - 10} more")
        print("  (dry-run; re-run with --apply to delete)")
        return 0

    removed = 0
    errors = 0
    for name, path, _mtime in to_delete:
        try:
            shutil.rmtree(path)
            removed += 1
        except OSError as exc:
            errors += 1
            print(f"  error removing {name}: {exc}", file=sys.stderr)
    print(f"  removed {removed} dirs ({errors} errors)")
    return 0 if errors == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
