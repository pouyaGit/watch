#!/usr/bin/env python3
"""
dom_xss_lane.py -- automate the (already excellent) jsflow DOM-XSS / postMessage
analyzer across Watch's JavaScript corpus. WAF-irrelevant: the vulnerability is
client-side; we only fetch the static JS and analyse it offline.

Watch has ~500k .js URLs that are never analysed. jsflow does precise
source->sink tracing (location.hash/search -> innerHTML/eval/document.write,
and addEventListener('message') postMessage handlers), masking-aware so string
literals cannot fabricate a sink. Every validated candidate flow is written to
the bughunt ``dom_candidates`` collection; a feed step turns it into a WATCH_XSS
task for browser reproduction.

Fetching: static script GET with real browser script-fetch headers. Hosts whose
WAF 403s the datacenter IP (e.g. wien) are skipped here and need the browser
channel (phase 2); hosts that serve JS directly (e.g. digicert) work now.

Reads Watch read-only; writes only bughunt. Dry-run by default.

Usage:
  python3 scripts/dom_xss_lane.py                 # dry-run
  python3 scripts/dom_xss_lane.py --apply
  python3 scripts/dom_xss_lane.py --programs digicert --batch 150 --apply

Env: DOM_BATCH (default 120), DOM_MAX_MINUTES (default 12), DOM_RATE_SLEEP_MS
(default 150), BUGHUNT_MONGO_URI.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

sys.path.insert(0, "/opt/watch/bug-hunters")
try:
    import requests
    import urllib3
    from pymongo import MongoClient
    from bughunt import jsflow
    urllib3.disable_warnings()
except ImportError as exc:
    sys.exit(f"run with the bug-hunters venv: {exc}")

SKIP_PROGRAMS = {"fixture.local", "watch", "watch-internal", "team", "zz-cap",
                 "zz-always-on", "dup.test", "zz-deployment-test"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _proxies() -> dict | None:
    """SOCKS5 egress for WAF-blocked hosts, from /etc/bughunt/proxy.env."""
    from urllib.parse import quote
    host = os.environ.get("HUNT_PROXY_HOST")
    port = os.environ.get("HUNT_PROXY_PORT")
    if not (host and port):
        return None
    user = os.environ.get("HUNT_PROXY_USER", "")
    pw = os.environ.get("HUNT_PROXY_PASS", "")
    auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
    url = f"socks5h://{auth}{host}:{port}"
    return {"http": url, "https": url}


def _headers(url: str) -> dict:
    p = urlparse(url)
    return {
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"),
        "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Dest": "script", "Referer": f"{p.scheme}://{p.hostname}/",
    }


def _blocked_hosts(bh) -> set:
    hosts = set()
    try:
        for d in bh["coverage"].find(
                {"outcome": {"$in": ["waf_block", "access_denied"]}}, {"host": 1}):
            h = str(d.get("host") or "").lower().strip()
            if h:
                hosts.add(h)
    except Exception:
        pass
    return hosts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--programs", default="")
    ap.add_argument("--batch", type=int, default=int(os.environ.get("DOM_BATCH", "120")))
    args = ap.parse_args()

    uri = os.environ.get("BUGHUNT_MONGO_URI")
    if not uri:
        sys.exit("BUGHUNT_MONGO_URI not set")
    cli = MongoClient(uri)
    bh = cli.get_default_database()
    watch = cli["watch"]
    max_minutes = int(os.environ.get("DOM_MAX_MINUTES", "12"))
    sleep_ms = int(os.environ.get("DOM_RATE_SLEEP_MS", "150"))

    if args.programs:
        programs = [p.strip() for p in args.programs.split(",") if p.strip()]
    else:
        programs = [p for p in watch["endpoints"].distinct("program_name")
                    if p and p not in SKIP_PROGRAMS]
    blocked = _blocked_hosts(bh)
    PROXIES = _proxies()
    per_prog = max(1, args.batch // max(1, len(programs)))

    deadline = time.monotonic() + max_minutes * 60
    fetched = analysed = flows_total = waf_skipped = stale = persisted = 0
    seen_sha = set()
    hits = []

    for prog in programs:
        if time.monotonic() > deadline:
            break
        state = bh["dom_state"].find_one({"_id": f"cursor:{prog}"}) or {}
        offset = int(state.get("offset", 0) or 0)
        total = watch["urls"].count_documents(
            {"program_name": prog, "url": {"$regex": r"\.js(\?|$)"}})
        if total and offset >= total:
            offset = 0
        cur = watch["urls"].find(
            {"program_name": prog, "url": {"$regex": r"\.js(\?|$)"}},
            {"url": 1}).skip(offset).limit(per_prog * 4)
        picked = 0
        advanced = 0
        base_seen = set()
        for d in cur:
            if time.monotonic() > deadline or picked >= per_prog:
                break
            advanced += 1
            u = d.get("url")
            if not u:
                continue
            host = (urlparse(u).hostname or "").lower()
            base = u.split("?")[0]
            if base in base_seen:
                continue
            base_seen.add(base)
            # WAF-blocked hosts are fetched through the clean SOCKS5 egress
            # (e.g. wien 403->200) instead of being skipped; reachable hosts go
            # direct to conserve proxy bandwidth.
            use_proxy = host in blocked and PROXIES is not None
            if host in blocked and PROXIES is None:
                waf_skipped += 1
                continue
            if use_proxy:
                waf_skipped += 1  # counts proxied WAF-host fetches
            try:
                r = requests.get(u, timeout=18 if use_proxy else 7, verify=False,
                                 headers=_headers(u), allow_redirects=False,
                                 proxies=PROXIES if use_proxy else None)
            except Exception:
                continue
            if r.status_code != 200:
                if r.status_code in (404, 410):
                    stale += 1
                continue
            text = r.text
            sha = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
            if sha in seen_sha:
                continue
            seen_sha.add(sha)
            picked += 1
            fetched += 1
            if sleep_ms:
                time.sleep(sleep_ms / 1000.0)
            res = jsflow.analyze(text, asset_url=u,
                                 content_type=r.headers.get("content-type", ""))
            if not res.get("is_javascript"):
                continue
            analysed += 1
            cands = int(res.get("summary", {}).get("candidates", 0) or 0)
            flows = res.get("flows") or []
            srcs = res.get("source_locations") or []
            sinks = res.get("sink_locations") or []
            _CTRL = {"location.hash", "location.search", "location.href",
                     "document.referrer", "window.name", "name", "postmessage"}
            _DANGER = {"innerhtml", "outerhtml", "eval", "document.write",
                       "document.writeln", "insertadjacenthtml", "function",
                       "settimeout", "setinterval", "src", "href",
                       "location.href", "location.assign", "location.replace"}
            ctrl_src = [s for s in srcs
                        if str(s.get("source", "")).lower() in _CTRL
                        or s.get("strength") == "strong"
                        or str(s.get("controllability", "")).lower() == "postmessage"]
            danger_sink = [s for s in sinks
                           if str(s.get("sink", "")).lower() in _DANGER]
            is_pm = any(str(s.get("source", "")).lower() == "postmessage"
                        or str(s.get("controllability", "")).lower() == "postmessage"
                        for s in srcs)
            # Validated flow (high confidence), OR a controllable source
            # co-located with a dangerous sink / a postMessage listener reaching
            # a dangerous sink (worth a browser check -- jsflow's static pass can
            # miss dynamic chains that a real browser reveals).
            weak = bool((ctrl_src and danger_sink))
            if not (cands or flows or weak):
                continue
            flows_total += 1
            # Summarise the most dangerous source->sink for routing/evidence,
            # from a validated flow if present, else from the co-located signal.
            if flows:
                top = flows[0]
                src = (top.get("source") or {}).get("source") if isinstance(top.get("source"), dict) else top.get("source")
                sink = (top.get("sink") or {}).get("sink") if isinstance(top.get("sink"), dict) else top.get("sink")
            else:
                src = (ctrl_src[0].get("source") if ctrl_src else None) or "a DOM source"
                sink = (danger_sink[0].get("sink") if danger_sink else None) or "a dangerous sink"
            rec = {"program": prog, "asset_url": u, "host": host,
                   "asset_sha256": sha, "candidates": cands, "flows": len(flows),
                   "top_source": src, "top_sink": sink, "postmessage": is_pm,
                   "signal": "flow" if (cands or flows) else "co_located",
                   "sources_found": res.get("sources_found"),
                   "sinks_found": res.get("sinks_found")}
            hits.append(rec)
            print(f"  DOM-FLOW cand={cands} flows={len(flows)} {src}->{sink} "
                  f"pm={is_pm}  {u[:70]}")
            if args.apply:
                bh["dom_candidates"].update_one(
                    {"asset_sha256": sha},
                    {"$setOnInsert": {**rec, "status": "new", "created_at": _now()}},
                    upsert=True)
                persisted += 1
        if args.apply:
            bh["dom_state"].update_one(
                {"_id": f"cursor:{prog}"},
                {"$set": {"offset": offset + advanced, "at": _now()}}, upsert=True)

    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"[{mode}] fetched={fetched} analysed={analysed} assets_with_flows={flows_total} "
          f"waf_skipped={waf_skipped} stale404={stale} persisted={persisted}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
