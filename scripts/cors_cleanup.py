#!/usr/bin/env python3
"""Re-validate the cors-credentialed-reflection-custom findings and delete the
invalid (non-exploitable) ones.

A credentialed CORS reflection is only exploitable when the reflected, credentialed
response is a 200 whose BODY carries per-victim data. Reflection on a 3xx redirect
stub or a 401/403 auth-gate body (the dominant GCP / Google-IAP pattern) exposes
nothing readable, so it is noise. This script re-probes each finding with a random
attacker Origin and:
  - DELETES findings that reflect+creds on a non-200 status (inert-<code>) or no
    longer reflect at all (not-reproduced);
  - KEEPS 200-reflecting findings (worth a manual body review) and unreachable ones
    (inconclusive this run).

Default is a DRY RUN (prints the plan, deletes nothing). Pass --delete to apply.

  cd /opt/watch && venv/bin/python scripts/cors_cleanup.py            # dry run
  cd /opt/watch && venv/bin/python scripts/cors_cleanup.py --delete   # apply
"""
import argparse
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, "/opt/watch")

import requests  # noqa: E402
import urllib3  # noqa: E402

urllib3.disable_warnings()

from database.db import Finding  # noqa: E402

FINDING_NAME = "cors-credentialed-reflection-custom"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
CANARY = "https://evil-canary-0x1337.attacker.tld"


def classify(f):
    url = f.matched or f.target
    try:
        r = requests.get(url, headers={"User-Agent": UA, "Origin": CANARY},
                         allow_redirects=False, timeout=12, verify=False)
    except Exception:  # noqa: BLE001
        return (f, url, "unreachable")
    h = {k.lower(): v for k, v in r.headers.items()}
    reflects = h.get("access-control-allow-origin", "").strip().lower() == CANARY.lower()
    creds = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    if not (reflects and creds):
        return (f, url, "not-reproduced")
    if r.status_code == 200:
        return (f, url, "keep-200-exploitable")
    return (f, url, f"inert-{r.status_code}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--delete", action="store_true", help="apply deletions (default: dry run)")
    ap.add_argument("--workers", type=int, default=15)
    args = ap.parse_args()

    rows = list(Finding.objects(name=FINDING_NAME))
    print(f"[*] re-validating {len(rows)} {FINDING_NAME} finding(s)...", flush=True)
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(ex.map(classify, rows))

    print("[*] verdicts:", dict(Counter(v for _, _, v in results)))
    to_delete = [f for f, _, v in results if v.startswith("inert-") or v == "not-reproduced"]
    keep = [(u, v) for _, u, v in results if not (v.startswith("inert-") or v == "not-reproduced")]
    print(f"[*] KEEP ({len(keep)}): 200-exploitable (manual review) + unreachable (inconclusive)")
    for u, v in keep:
        print(f"      {v:22} {u}")
    print(f"[*] DELETE (invalid, non-exploitable): {len(to_delete)}")

    if not args.delete:
        print("\n[dry run] nothing deleted. Re-run with --delete to apply.")
        return
    ids = [f.id for f in to_delete]
    res = Finding._get_collection().delete_many(
        {"_id": {"$in": ids}, "name": FINDING_NAME})
    print(f"[+] deleted {res.deleted_count} | remaining {FINDING_NAME}: "
          f"{Finding.objects(name=FINDING_NAME).count()}")


if __name__ == "__main__":
    main()
