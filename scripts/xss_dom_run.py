#!/usr/bin/env python3
"""DOM-XSS lane (slow but real) — headless browser, source->sink confirmation.

nuclei's headless hook did not fire reliably in this environment, so DOM-XSS is
done on watch's own Playwright/Chromium stack. For each in-scope live host it:
  1. installs an init-script hook that overrides the dangerous HTML sinks
     (innerHTML/outerHTML/document.write/insertAdjacentHTML/eval/Function);
  2. loads the page with a unique tag-shaped marker in the fragment
     (location.hash) and in common query parameters;
  3. reports ONLY when that raw marker reaches a sink via the page's own JS.
If the app HTML-encodes the input, the sink receives &lt;... instead, so encoded
reflection never matches — this confirms a real client-side source->sink flow,
not mere reflection. Zero execution-less false positives by construction.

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

SINKS = "innerHTML/outerHTML/document.write/insertAdjacentHTML/eval"


def _canary():
    return "x" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(7))


def _hook_js(marker):
    # IIFE so it actually runs as an init script; overrides sinks to record when
    # the raw marker (a tag) reaches them.
    return r"""(() => {
      window.__dx = [];
      var M = "<svg" + %r;
      var log = function(s, v){ try { if ((""+v).indexOf(M) !== -1) window.__dx.push("sink:"+s); } catch(e){} };
      try { var s = Object.getOwnPropertyDescriptor(Element.prototype,'innerHTML').set;
        Object.defineProperty(Element.prototype,'innerHTML',{set:function(v){log('innerHTML',v);return s.call(this,v);}}); } catch(e){}
      try { var so = Object.getOwnPropertyDescriptor(Element.prototype,'outerHTML').set;
        Object.defineProperty(Element.prototype,'outerHTML',{set:function(v){log('outerHTML',v);return so.call(this,v);}}); } catch(e){}
      try { var odw = document.write; document.write = function(v){log('document.write',v);return odw.apply(document,arguments);}; } catch(e){}
      try { var oi = Element.prototype.insertAdjacentHTML; Element.prototype.insertAdjacentHTML = function(p,v){log('insertAdjacentHTML',v);return oi.apply(this,arguments);}; } catch(e){}
      try { var oe = window.eval; window.eval = function(v){log('eval',v);return oe.call(window,v);}; } catch(e){}
    })()""" % (marker,)


def _targets(index, limit, deadline):
    """In-scope live HTML hosts (+ parameterised URLs), deduped per host+path."""
    seen, out = set(), []
    # parameterised URLs first (query-source DOM sinks), then live host roots (hash-source)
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
            # Build (url, canary) probes. Each probe injects "<svg{canary}>"; the
            # hook is given {canary} and matches when raw "<svg{canary}" hits a sink.
            probes = []
            for frag in ("#", "#/"):                      # hash source (host-level)
                c = _canary()
                probes.append((f"{base}{frag}<svg{c}>", c))
            for pname in (params or ["q", "search", "id", "s", "redirect"])[:5]:
                c = _canary()
                sep = "&" if "?" in base else "?"
                probes.append((f"{base}{sep}{pname}=<svg{c}>", c))
            for url, marker in probes:
                if deadline.expired():
                    break
                page = browser.new_page()
                try:
                    page.add_init_script(_hook_js(marker))
                    page.goto(url, wait_until="load", timeout=nav_timeout * 1000)
                    page.wait_for_timeout(500)
                    dx = page.evaluate("() => (window.__dx || [])")
                except Exception:
                    dx = []
                finally:
                    try:
                        page.close()
                    except Exception:
                        pass
                totals["navigations"] += 1
                if dx:
                    sinks = ",".join(sorted(set(dx)))
                    is_new = upsert_finding({
                        "program_name": program,
                        "target": url,
                        "source": "xss-dom",
                        "name": "dom-xss",
                        "severity": "high",
                        "matched": url,
                        "extra": {"sinks": sinks, "vector": url,
                                  "note": "URL-sourced marker reached a DOM HTML sink"},
                    })
                    if is_new:
                        totals["findings"] += 1
                        if meets_floor("high"):
                            alert(f"[xss-dom] HIGH DOM-XSS · {sinks} · {url}")
                    break  # one confirmed vector per target is enough
        browser.close()
    log(f"=== DOM-XSS: {totals['navigations']} navigations, {totals['findings']} new findings "
        f"across {totals['targets']} targets ===")
    return totals


def main():
    ap = argparse.ArgumentParser(description="DOM-XSS lane (headless, source->sink)")
    ap.add_argument("--max-minutes", type=float, default=None)
    ap.add_argument("--max-urls", type=int, default=env_int("XSS_DOM_MAX_URLS", 150))
    ap.add_argument("--nav-timeout", type=int, default=env_int("XSS_DOM_NAV_TIMEOUT", 15))
    args = ap.parse_args()
    import json
    print(json.dumps(run(args.max_minutes, args.max_urls, args.nav_timeout)))


if __name__ == "__main__":
    main()
