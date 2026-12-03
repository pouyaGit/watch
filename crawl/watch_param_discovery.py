#!/usr/bin/env python3
"""
watch_param_discovery.py -- Hidden Parameter Discovery with x8, on unique endpoints

Why Endpoints and not Urls?
Urls is full-URL level (with query) and has 800k+ records -- running x8 on all of
them is both pointless (testing the same path repeatedly with different query
values) and would exhaust server resources. Endpoints is path-level unique
(after migration/crawl updates) -- far fewer targets.

Usage:
  python3 watch_param_discovery.py --max-minutes 180
  python3 watch_param_discovery.py --filter dell.com --max-minutes 20   # test
"""

import os
import re
import sys
import json
import time
import argparse
import shutil
import subprocess
import tempfile
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import requests

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from config import config
from database.db import Endpoints

WORDLIST = os.getenv(
    "X8_WORDLIST",
    "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
)
# If SecLists isn't installed, build a small wordlist yourself or override
# the path with: export X8_WORDLIST=/opt/watch/wordlists/params_base.txt

WORDLIST_DIR = Path("/opt/watch/wordlists")
WORDLIST_DIR.mkdir(parents=True, exist_ok=True)

X8_TIMEOUT = 60            # seconds, per endpoint
X8_RATE_LIMIT_DELAY = 2.0  # delay between x8 targets, gentle on the server
CHECKPOINT_EVERY = 200     # send one Telegram progress ping every N endpoints,
                           # not per-endpoint -- avoids the notification spam
                           # you already ran into with upsert_lives
PARAM_WORKERS = int(os.getenv("PARAM_WORKERS", "3"))
MAX_X8_FAILED_ATTEMPTS = 2
STATIC_URL_RE = re.compile(
    r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4)(\?|$)"
    r"|_Incapsula_Resource",
    re.IGNORECASE,
)

# Canonical param_records vocabulary:
#   method   -> {"GET", "POST", "PUT", "PATCH"}
#   location -> {"query", "body"}
#   source   -> {"crawl", "x8"}
SUPPORTED_METHODS = {"GET", "POST", "PUT", "PATCH"}
SUPPORTED_LOCATIONS = {"query", "body"}
SUPPORTED_SOURCES = {"crawl", "x8"}

START_TIME = time.time()

def build_x8_target_url(url):
    """
    Build a stable x8 target from an endpoint example URL.

    Discovery should run against the endpoint path itself, not against
    previously observed query values. Query parameters are discovered
    separately by x8.
    """
    try:
        parsed = urlsplit(url)
        if not parsed.scheme or not parsed.netloc:
            return url

        return urlunsplit(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path or "/",
                "",
                "",
            )
        )
    except Exception:
        return url

def log(msg):
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}")


def elapsed_minutes():
    return (time.time() - START_TIME) / 60


def send_telegram(text):
    token = config().get("TELEGRAM_BOT_TOKEN")
    chat_id = config().get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": text[:4000]},
            timeout=30
        )
    except Exception as e:
        log(f"Telegram error: {e}")


def get_wordlist_for_program(program_name):
    """Just the base (burp) wordlist for now -- there's no per-program extra
    source anymore (fallparams was tried and dropped). Kept as a function
    (not a bare constant) so a future per-program source can slot back in
    without touching call sites."""
    return WORDLIST


def run_x8(url, wordlist_path):
    """
    Run x8 on a URL, return raw discovery records.

    Returns a list of dicts preserving the per-discovery
    provenance emitted by x8:
        {"name": str, "method": str, "injection_place": str}

    Returns ``None`` when x8 could NOT run to completion (binary not
    found, timeout, execution error, or unparseable output) so the
    caller can distinguish "ran and found nothing" (``[]``) from "did
    not actually complete" (``None``) -- the latter must never mark an
    endpoint x8_checked.

    Injection-place → internal location mapping happens in
    :func:`map_x8_location`, NOT here, so the raw values stay
    inspectable. Parses x8's JSON output; verify exact flags
    with `x8 --help` since they can differ across versions.
    Compatible with x8 4.3.1-main (the installed version).
    """
    if subprocess.call(["which", "x8"], stdout=subprocess.DEVNULL) != 0:
        log("x8 not found in PATH")
        return None

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out_path = tmp.name

    cmd = [
        "x8",
        # Explicit curl UA: some targets (e.g. investors.delltechnologies.com)
        # time out when x8 sends its default browser-like User-Agent but answer
        # immediately to curl's UA (verified live: curl/8.5.0 -> HTTP 200,
        # x8 default UA -> timeout). --mimic-browser is deliberately NOT used.
        "-H", "User-Agent: curl/8.5.0",
        "-u", url,
        "-w", wordlist_path,
        "-O", "json",
        "-o", out_path,
        "-c", "8",           # concurrency per url (bumped from 5 -- most of the slowdown was
                             # wasted time on low-value duplicate endpoints, not raw x8 speed)
        "-W", "2",            # concurrent urls -- bumped from 1; watch memory (free -h) on the
                             # next scheduled run and drop back to 1 if the 4GB box struggles
        "--timeout", "10",
        "--verify",           # re-verifies found params, fewer false positives
        # Discover hidden parameters across GET
        # the query for GET (verified against x8 4.3.1-main's CLI).
        "-X", "GET",
    ]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=X8_TIMEOUT)
    except subprocess.TimeoutExpired:
        log(f"x8 timeout: {url}")
        return None
    except Exception as e:
        log(f"x8 error on {url}: {e}")
        return None

    records = []
    try:
        with open(out_path, "r", errors="ignore") as f:
            data = json.load(f)
        # x8 JSON format: [{"method":..,"url":..,"status":..,
        #   "found_params":[{"name":..,..}],"injection_place":
        #   "Query|Body|Path|Headers|HeaderValue"}]
        # found_params items are dicts with a "name" key in x8
        # 4.3.1; older formats may emit bare name strings.
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not isinstance(item, dict):
                continue
            # Never invent a default HTTP method: a missing method or
            # a missing injection_place means we cannot attribute the
            # finding, so the whole item is discarded rather than
            # silently downgraded to GET/query.
            method = (item.get("method") or "").strip().upper()
            place = (item.get("injection_place") or "").strip()
            if not method or not place:
                continue
            for p in item.get("found_params", []):
                name = p.get("name") if isinstance(p, dict) else p
                if not name:
                    continue
                records.append(
                    {
                        "name": str(name),
                        "method": method,
                        "injection_place": place,
                    }
                )
    except Exception:
        log(f"Could not parse x8 JSON output for {url} -- check manually: {out_path}")
        return None
    finally:
        try:
            os.remove(out_path)
        except Exception:
            pass

    return records


def map_x8_location(injection_place, method):
    """
    Map x8's injection_place label to the internal location
    vocabulary ("query" | "body"); return None for anything
    unsupported so it never becomes an XSS case.

    Compatible mapping for the installed x8 4.3.1-main:

    - ``Query`` -> query
    - ``Body`` -> body
    - ``Path`` with method GET -> query
      In x8 4.3.1 the default ``-u <url>`` template injects
      GET parameters into the URL query string but LABELS the
      injection point "Path" (empirically verified against the
      installed binary). With our invocation the GET injection
      point is always the query string, so GET/"Path" means
      query. Non-GET "Path", "Headers", "HeaderValue" and any
      unknown value are deliberately NOT converted.
    """
    place = (injection_place or "").strip().lower()
    method = (method or "").strip().upper()

    if place == "query":
        return "query"
    if place == "body":
        return "body"
    if place == "path" and method == "GET":
        return "query"
    return None


def normalize_param_record(name, method, location, source):
    """
    Normalize one parameter-discovery record into the canonical
    ``Endpoints.param_records`` schema:

        {"name": str, "method": str, "location": str, "source": str}

    with the bounded vocabulary:

        method   -> GET | POST | PUT | PATCH
        location -> query | body
        source   -> crawl | x8

    Returns the normalized dict, or ``None`` when the record must be
    discarded. The helper is deliberately strict: it strips the name,
    upper-cases the method and lower-cases the location, and rejects
    empty names, missing/unsupported methods, and missing/unsupported
    locations. It NEVER invents a method and NEVER silently converts an
    unsupported location into query/body -- both crawl and x8 records
    flow through here so the persisted provenance is always uniform.
    """
    name = (name or "").strip()
    method = (method or "").strip().upper()
    location = (location or "").strip().lower()
    source = (source or "").strip().lower()

    if not name or not method or not location or not source:
        return None
    if method not in SUPPORTED_METHODS:
        return None
    if location not in SUPPORTED_LOCATIONS:
        return None
    if source not in SUPPORTED_SOURCES:
        return None

    return {
        "name": name,
        "method": method,
        "location": location,
        "source": source,
    }


def get_pending_endpoints(filter_arg=None, limit=None):
    # Skips static assets and endpoints that already failed MAX_X8_FAILED_ATTEMPTS times.
    query = Endpoints.objects(__raw__={
        "x8_checked": False,
        "example_url": {
            "$exists": True,
            "$nin": ["", None],
            "$not": STATIC_URL_RE,
        },
        "$or": [
            {"x8_failed_attempts": {"$exists": False}},
            {"x8_failed_attempts": {"$lt": MAX_X8_FAILED_ATTEMPTS}},
        ],
    })
    if filter_arg:
        f = filter_arg.lower()
        query = query.filter(subdomain__icontains=f)
    query = query.order_by('-hit_count')  # highest-traffic endpoints first
    if limit:
        query = query[:limit]
    return list(query)


def export_wordlists():
    """Write one wordlist file per program from discovered aggregate
    params (unique names). Malformed entries (non-strings, empty
    names) are filtered so they cannot pollute the wordlist; the
    aggregate never depends on param_records, so malformed provenance
    cannot leak in either."""
    programs = Endpoints.objects.distinct("program_name")
    saved = []
    for prog in programs:
        params = set()
        for ep in (Endpoints.objects(program_name=prog).only("params")
                   .no_cache().batch_size(128)):
            params.update(
                p for p in (ep.params or [])
                if isinstance(p, str) and p
            )
        if not params:
            continue
        out_file = WORDLIST_DIR / f"{prog}_params.txt"
        out_file.write_text("\n".join(sorted(params)) + "\n")
        log(f"Wordlist saved: {out_file} ({len(params)} params)")
        saved.append(f"  - {prog}: {len(params)} params")
    return saved


def is_legacy_x8_endpoint(endpoint):
    """
    True when an endpoint was marked ``x8_checked=True`` BEFORE the
    provenance schema existed: it has no ``param_records`` and no
    ``params_from_x8``. The new discovery pass selects only
    ``x8_checked=False`` rows, so such endpoints would otherwise be
    skipped forever even though x8 may never have actually completed
    (the old code marked checked even on failure).

    An endpoint that already carries provenance (any ``param_records``
    or any ``params_from_x8`` name) is NOT legacy and is left alone.
    A not-yet-checked endpoint is already pending and is NOT legacy.
    """
    if not getattr(endpoint, "x8_checked", False):
        return False
    records = getattr(endpoint, "param_records", None) or []
    x8_names = getattr(endpoint, "params_from_x8", None) or []
    return not records and not x8_names


def requeue_legacy_x8(dry_run=False, filter_arg=None):
    """
    Requeue legacy x8 endpoints (see :func:`is_legacy_x8_endpoint`) so
    the new provenance-aware discovery pass runs on them again.

    The ONLY field mutated is ``x8_checked`` (flipped to ``False``);
    ``params``, ``params_from_crawl``, ``params_from_x8``,
    ``param_records``, ``example_url`` and every other field are left
    untouched. In dry-run mode nothing is written and the function just
    reports how many endpoints WOULD be requeued.

    Returns the number of matching endpoints (requeued, or -- in
    dry-run -- that would be requeued). ``filter_arg`` optionally
    narrows the scan by subdomain, mirroring the discovery run.

    Idempotent for the historical backlog: once an endpoint is
    requeued it is ``x8_checked=False`` and no longer matches. Note
    that an endpoint the NEW pipeline later checks with genuinely zero
    findings will match again (empty provenance); re-running x8 on it
    is harmless, just redundant.
    """
    query = Endpoints.objects(x8_checked=True)
    if filter_arg:
        f = filter_arg.lower()
        query = query.filter(subdomain__icontains=f)

    count = 0
    for ep in query:
        if not is_legacy_x8_endpoint(ep):
            continue
        count += 1
        if not dry_run:
            ep.x8_checked = False
            ep.save()
    return count


def run_x8_job(ep):
    x8_target = build_x8_target_url(ep.example_url)
    log(
        f"[x8] program={ep.program_name} "
        f"endpoint={ep.example_url} "
        f"target={x8_target}"
    )
    raw_records = run_x8(x8_target, get_wordlist_for_program(ep.program_name))
    time.sleep(X8_RATE_LIMIT_DELAY)
    return ep, raw_records


def apply_x8_result(ep, raw_records):
    if raw_records is None:
        ep.x8_failed_attempts = (ep.x8_failed_attempts or 0) + 1
        ep.save()
        log(f"x8 did not complete for {ep.example_url} (failed attempts: {ep.x8_failed_attempts})")
        return 0

    new_x8_names = []
    if raw_records:
        new_records = []
        seen = {
            (
                rec.get("name"),
                rec.get("method"),
                rec.get("location"),
                rec.get("source"),
            )
            for rec in (ep.param_records or [])
            if isinstance(rec, dict)
        }
        for rec in raw_records:
            location = map_x8_location(rec.get("injection_place"), rec.get("method"))
            if location is None:
                continue
            normalized = normalize_param_record(rec.get("name"), rec.get("method"), location, "x8")
            if normalized is None:
                continue
            key = (
                normalized["name"],
                normalized["method"],
                normalized["location"],
                normalized["source"],
            )
            if key in seen:
                continue
            seen.add(key)
            new_records.append(normalized)

        if new_records:
            ep.param_records = list((ep.param_records or [])) + new_records
            new_x8_names = sorted({r["name"] for r in new_records})
            ep.params_from_x8 = sorted(set(ep.params_from_x8 or []) | set(new_x8_names))
            ep.params = sorted(set(ep.params or []) | set(new_x8_names))
            log(
                f"[+] {ep.example_url} -> "
                f"new={new_x8_names} "
                f"total_x8={len(ep.params_from_x8)}"
            )

    ep.x8_checked = True
    ep.x8_last_checked = datetime.now()
    ep.last_update = datetime.now()
    ep.save()
    return len(new_x8_names)


def schedule_x8(endpoints, max_minutes, total):
    """Run x8 on up to PARAM_WORKERS endpoints at once, never two on the same host."""
    queues = {}
    hosts = []
    for ep in endpoints:
        host = urlsplit(ep.example_url).netloc
        if host not in queues:
            queues[host] = deque()
            hosts.append(host)
        queues[host].append(ep)

    checked = 0
    found_total = 0
    busy = {}
    active_hosts = set()
    with ThreadPoolExecutor(max_workers=PARAM_WORKERS) as pool:
        while True:
            if not max_minutes or elapsed_minutes() < max_minutes:
                for host in hosts:
                    if len(busy) >= PARAM_WORKERS:
                        break
                    if host in active_hosts or not queues[host]:
                        continue
                    active_hosts.add(host)
                    busy[pool.submit(run_x8_job, queues[host].popleft())] = host
            if not busy:
                break
            done, _ = wait(busy, return_when=FIRST_COMPLETED)
            for fut in done:
                active_hosts.discard(busy.pop(fut))
                ep, raw_records = fut.result()
                found_total += apply_x8_result(ep, raw_records)
                checked += 1
                if checked % CHECKPOINT_EVERY == 0:
                    send_telegram(
                        f"paramDiscovery progress: {checked}/{total} checked, "
                        f"{found_total} new params found so far"
                    )
    return checked, found_total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--filter", default=None, help="only this subdomain/keyword")
    parser.add_argument("--max-minutes", type=float, default=None)
    parser.add_argument("--limit", type=int, default=None, help="max endpoints this run")
    parser.add_argument(
        "--recheck-legacy-x8",
        action="store_true",
        help="requeue legacy endpoints (x8_checked=True but no "
             "param_records/params_from_x8) for the new x8 pass; "
             "only x8_checked is changed",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="with --recheck-legacy-x8: report the count without "
             "modifying MongoDB",
    )
    args = parser.parse_args()

    if args.recheck_legacy_x8:
        count = requeue_legacy_x8(dry_run=args.dry_run, filter_arg=args.filter)
        mode = "DRY-RUN (no changes)" if args.dry_run else "APPLIED"
        log(
            f"=== Legacy x8 requeue | {mode} | "
            f"filter={args.filter or 'NONE'} | "
            f"endpoints={'would be' if args.dry_run else 'were'} "
            f"requeued: {count} ==="
        )
        send_telegram(
            f"paramDiscovery legacy-x8 requeue [{mode}]\n"
            f"Filter: {args.filter or 'NONE'}\n"
            f"Endpoints {'to requeue' if args.dry_run else 'requeued'}: {count}"
        )
        return

    if not os.path.exists(WORDLIST):
        log(f"Wordlist not found: {WORDLIST} -- set a valid one before continuing (env: X8_WORDLIST)")
        return

    log(f"=== Param Discovery Started | filter={args.filter or 'NONE'} | "
        f"max_minutes={args.max_minutes or 'unlimited'} ===")

    if shutil.which("x8") is None:
        log("x8 not found in PATH")
        return

    endpoints = get_pending_endpoints(args.filter, args.limit)
    if not endpoints:
        log("No pending endpoints")
        return
    log(f"Pending endpoints: {len(endpoints)}")

    send_telegram(
        f"Starting paramDiscovery run\n"
        f"Time budget: {args.max_minutes or 'unlimited'} min\n"
        f"Pending endpoints: {len(endpoints)}"
    )

    checked, found_total = schedule_x8(endpoints, args.max_minutes, len(endpoints))

    log(f"=== Done | Endpoints checked: {checked} | New params found: {found_total} ===")

    wordlist_summary = export_wordlists()

    remaining = len(endpoints) - checked
    summary = (
        f"paramDiscovery run finished\n"
        f"Endpoints checked: {checked}/{len(endpoints)}\n"
        f"New params found: {found_total}\n"
        f"Elapsed: {elapsed_minutes():.1f} min"
    )
    if remaining:
        summary += f"\n{remaining} endpoints left for next scheduled run"
    if wordlist_summary:
        summary += "\n\nWordlists updated:\n" + "\n".join(wordlist_summary)

    log(summary)
    send_telegram(summary)


if __name__ == "__main__":
    try:
        from backend.task_report import mark_finished
    except Exception:
        def mark_finished(*a, **k):  # backend/ absent (ai lane removed)
            pass
    try:
        main()
        mark_finished("success", 0)
    except Exception:
        mark_finished("failed", 1)
        raise
