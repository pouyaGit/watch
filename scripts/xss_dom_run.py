#!/usr/bin/env python3
"""DOM-XSS lane (slow but real) — headless browser, EXECUTION-confirmed.

For each in-scope live host / parameterised URL it opens a headless Chromium page
and injects an executing payload (`<img src=x onerror=window.__xss='<canary>'>`)
into the fragment (location.hash) and common query parameters. It reports ONLY
when the payload's JavaScript actually runs — i.e. `window.__xss` becomes the
unique canary. Markup that reaches a DOM sink but never executes (inert/detached
context, sanitised handlers, or CSP-blocked) is NOT reported: execution is the
oracle, so there are no "reached a sink but does not fire" false positives.

  python3 scripts/xss_dom_run.py --max-minutes 20
"""
import argparse
import os
import random
import string
import sys

sys.path.insert(0, "/opt/watch")

from database.db import Http, Urls, upsert_finding  # noqa: E402
from utils.recon import (  # noqa: E402
    Deadline, alert, env_int, host_of, in_scope, log, meets_floor, scope_index,
)

# Each payload sets window.__xss to the canary when its handler fires. Two shapes:
# a bare element (for element-context innerHTML sinks) and an attribute breakout.
EXEC_PAYLOADS = (
    "<img src=x onerror=window.__xss='{c}'>",
    "\"><img src=x onerror=window.__xss='{c}'>",
)


def _canary():
    return "x" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(7))


def _targets(index, limit, deadline):
    """In-scope live HTML hosts (+ parameterised URLs), deduped per host+path."""
    seen, out = set(), []
    for row in (Urls.objects(params__ne=[]).only("program_name", "url", "subdomain", "params", "path")
                .no_cache().batch_size(128)):
        if deadline.expired() or len(out) >= limit:
            break
        url = row.url or ""
        host = host_of(url) or (row.subdomain or "")
        scopes, oos = index.get(row.program_name, ([], []))
        if not host or not in_scope(host, scopes, oos):
            continue
        key = (host, (row.path or "").lower())
        if key in seen:
            continue
        seen.add(key)
        out.append((row.program_name, url, [p for p in (row.params or []) if p]))
    for d in (Http.objects.only("program_name", "subdomain", "url", "final_url", "status_code")
              .no_cache().batch_size(128)):
        if deadline.expired() or len(out) >= limit:
            break
        if str(d.status_code) not in ("200", "302", "301", "403"):
            continue
        host = d.subdomain or host_of(d.url or "")
        scopes, oos = index.get(d.program_name, ([], []))
        if not host or not in_scope(host, scopes, oos):
            continue
        key = (host, "")
        if key in seen:
            continue
        seen.add(key)
        base = (d.final_url or d.url or f"https://{host}")
        out.append((d.program_name, base.split("?")[0].split("#")[0], []))
    return out


def _probe_urls(base, params):
    """Yield (url, canary) execution probes for one target."""
    out = []
    points = [("hash", None)]
    for pname in (params or ["q", "search", "id", "s", "redirect"])[:5]:
        points.append(("param", pname))
    for kind, pname in points:
        c = _canary()
        for tmpl in EXEC_PAYLOADS:
            payload = tmpl.format(c=c)
            if kind == "hash":
                url = f"{base}#{payload}"
            else:
                sep = "&" if "?" in base else "?"
                url = f"{base}{sep}{pname}={payload}"
            out.append((url, c))
    return out


def run(max_minutes, max_urls, nav_timeout):
    from playwright.sync_api import sync_playwright
    deadline = Deadline(max_minutes)
    index = scope_index()
    targets = _targets(index, max_urls, deadline)
    log(f"--- DOM-XSS: {len(targets)} in-scope target(s)")
    totals = {"targets": len(targets), "navigations": 0, "findings": 0}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        for program, base, params in targets:
            if deadline.expired():
                break
            fired = False
            for url, canary in _probe_urls(base, params):
                if deadline.expired() or fired:
                    break
                page = browser.new_page()
                try:
                    page.add_init_script("window.__xss = null;")
                    page.goto(url, wait_until="load", timeout=nav_timeout * 1000)
                    page.wait_for_timeout(800)
                    got = page.evaluate("() => window.__xss")
                except Exception:
                    got = None
                finally:
                    try:
                        page.close()
                    except Exception:
                        pass
                totals["navigations"] += 1
                if got == canary:
                    is_new = upsert_finding({
                        "program_name": program,
                        "target": url,
                        "source": "xss-dom",
                        "name": "dom-xss",
                        "severity": "high",
                        "matched": url,
                        "extra": {"vector": url, "oracle": "execution",
                                  "note": "injected payload executed in the page (window.__xss set)"},
                    })
                    if is_new:
                        totals["findings"] += 1
                        if meets_floor("high"):
                            alert(f"[xss-dom] HIGH DOM-XSS (executed) · {url}")
                    fired = True  # one confirmed vector per target is enough
            # fired flag ends the probe loop for this target
        browser.close()
    log(f"=== DOM-XSS: {totals['navigations']} navigations, {totals['findings']} new findings "
        f"across {totals['targets']} targets ===")
    return totals


def main():
    ap = argparse.ArgumentParser(description="DOM-XSS lane (headless, execution-confirmed)")
    ap.add_argument("--max-minutes", type=float, default=None)
    ap.add_argument("--max-urls", type=int, default=env_int("XSS_DOM_MAX_URLS", 150))
    ap.add_argument("--nav-timeout", type=int, default=env_int("XSS_DOM_NAV_TIMEOUT", 15))
    args = ap.parse_args()
    import json
    print(json.dumps(run(args.max_minutes, args.max_urls, args.nav_timeout)))


if __name__ == "__main__":
    main()
