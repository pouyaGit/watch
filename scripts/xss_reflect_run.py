#!/usr/bin/env python3
"""Reflected-XSS lane (deterministic, no nuclei DAST).

nuclei's -dast/fuzzing engine hangs in this environment, so this lane does the
same job in-process and low-FP: for each in-scope parameterised URL it injects a
unique HTML-breaking canary into each query parameter and only reports when the
canary comes back UNENCODED in a text/html response. Because detection requires
the raw ' " < > of the payload back in the body, an app that HTML-encodes the
input, reflects into JSON/text, or does not reflect at all is never flagged.

  python3 scripts/xss_reflect_run.py --max-minutes 15

Env knobs:
  XSS_MAX_URLS     distinct endpoints per run (default 400)
  XSS_RATE         seconds between requests (default 0.15)
  XSS_TIMEOUT      per-request timeout (default 10)
"""
import argparse
import os
import random
import string
import sys
import time
from urllib.parse import urlencode, urlsplit, urlunsplit

sys.path.insert(0, "/opt/watch")

import requests  # noqa: E402
import urllib3  # noqa: E402

urllib3.disable_warnings()

from database.db import Urls, upsert_finding  # noqa: E402
from utils.recon import (  # noqa: E402
    Deadline, alert, env_int, host_of, in_scope, log, meets_floor, scope_index,
)

PROXY_ENV_CANDIDATES = ("/opt/watch/config/proxy.env", "/etc/bughunt/proxy.env")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")


# ---- proxy (WAF-blocked hosts route through TorGuard SOCKS5) ----
def _load_proxy_env():
    for path in PROXY_ENV_CANDIDATES:
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("HUNT_PROXY_") and "=" in line:
                        k, v = line.split("=", 1)
                        os.environ.setdefault(k, v.strip().strip('"').strip("'"))
            return
        except Exception:
            continue


def _proxy_url():
    from urllib.parse import quote
    host, port = os.environ.get("HUNT_PROXY_HOST"), os.environ.get("HUNT_PROXY_PORT")
    if not (host and port):
        return ""
    user, pw = os.environ.get("HUNT_PROXY_USER", ""), os.environ.get("HUNT_PROXY_PASS", "")
    auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
    return f"socks5h://{auth}{host}:{port}"


def _proxy_domains():
    import re
    raw = os.environ.get("HUNT_PROXY_DOMAINS", "") or ""
    return [d.strip().lower() for d in re.split(r"[,\s]+", raw) if d.strip()]


def _should_proxy(host, domains):
    h = (host or "").lower()
    return any(h == d or h.endswith("." + d) for d in domains)


def _canary():
    return "wx" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))


def _candidates(index, limit, deadline):
    """In-scope parameterised URLs, deduped per (program, host+path, param-set)."""
    seen, hits = set(), []
    rows = (Urls.objects(params__ne=[]).only("program_name", "url", "path", "params", "subdomain")
            .no_cache().batch_size(128))
    try:
        for row in rows:
            if deadline.expired() or len(hits) >= limit:
                break
            params = sorted({p for p in (row.params or []) if p and " " not in p})
            if not params:
                continue
            url = row.url or ""
            host = host_of(url) or (row.subdomain or "")
            if not host:
                continue
            scopes, ooscopes = index.get(row.program_name, ([], []))
            if not in_scope(host, scopes, ooscopes):
                continue
            sp = urlsplit(url if "://" in url else f"https://{host}{row.path or '/'}")
            key = (row.program_name, (sp.netloc + sp.path).lower(), tuple(p.lower() for p in params))
            if key in seen:
                continue
            seen.add(key)
            base = urlunsplit((sp.scheme or "https", sp.netloc, sp.path or "/", "", ""))
            hits.append((row.program_name, base, params, host))
    finally:
        if rows._cursor_obj is not None:
            rows._cursor_obj.close()
    return hits


def run(max_minutes, max_urls, rate, timeout):
    _load_proxy_env()
    deadline = Deadline(max_minutes)
    index = scope_index()
    proxy_url, proxy_domains = _proxy_url(), _proxy_domains()
    cands = _candidates(index, max_urls, deadline)
    log(f"--- Reflected-XSS: {len(cands)} in-scope parameterised endpoint(s)")
    totals = {"endpoints": len(cands), "requests": 0, "findings": 0}
    sess = requests.Session()
    sess.headers.update({"User-Agent": UA})
    for program, base, params, host in cands:
        if deadline.expired():
            break
        proxies = ({"http": proxy_url, "https": proxy_url}
                   if proxy_url and _should_proxy(host, proxy_domains) else None)
        for p in params:
            if deadline.expired():
                break
            canary = _canary()
            marker = f"'\"><{canary}>"          # breakout + unique tag
            url = f"{base}?{urlencode({p: marker})}"
            try:
                r = sess.get(url, timeout=timeout, allow_redirects=True,
                             proxies=proxies, verify=False)
            except Exception:
                continue
            totals["requests"] += 1
            time.sleep(rate)
            ct = (r.headers.get("Content-Type") or "").lower()
            if "text/html" not in ct:
                continue
            if marker in r.text:               # raw, UNENCODED reflection -> real
                is_new = upsert_finding({
                    "program_name": program,
                    "target": url,
                    "source": "xss-reflected",
                    "name": "reflected-xss",
                    "severity": "medium",
                    "matched": url,
                    "extra": {"param": p, "evidence": marker,
                              "note": "payload reflected unencoded in text/html"},
                })
                if is_new:
                    totals["findings"] += 1
                    if meets_floor("medium"):
                        alert(f"[xss] MEDIUM reflected-XSS · param '{p}' · {base}")
    log(f"=== Reflected-XSS: {totals['requests']} requests, "
        f"{totals['findings']} new findings across {totals['endpoints']} endpoints ===")
    return totals


def main():
    ap = argparse.ArgumentParser(description="Reflected-XSS lane")
    ap.add_argument("--max-minutes", type=float, default=None)
    ap.add_argument("--max-urls", type=int, default=env_int("XSS_MAX_URLS", 400))
    ap.add_argument("--rate", type=float, default=float(os.getenv("XSS_RATE", "0.15")))
    ap.add_argument("--timeout", type=int, default=env_int("XSS_TIMEOUT", 10))
    args = ap.parse_args()
    import json
    print(json.dumps(run(args.max_minutes, args.max_urls, args.rate, args.timeout)))


if __name__ == "__main__":
    main()
