"""Periodic jsflow DOM-XSS scan lane (target-agnostic).

Closes the DOM-XSS discovery loop: it scans in-scope JavaScript assets, fetches
each FULL asset (WAF-bypass egress for proxy-domain hosts, direct otherwise),
runs the offline jsflow source->sink tracer, and writes a `dom_candidates` row
(status='new') for any asset with a REAL traced flow (jsflow marks candidate
flows; co-located source+sink with no chain is ignored). `dom_feed` then turns
new candidates into WATCH_XSS tasks, which the auto-dispatch lane delivers to
the live browser agent for reproduction.

Behavioral/target-agnostic: assets are chosen by a per-program cursor over
Watch `urls` with a `.js` extension on in-scope hosts; nothing is hardcoded.
Bounded (assets/run, bytes, timeout); dedupes by asset content hash so an
unchanged bundle is not re-analysed. Dry-run by default; --apply writes rows.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from urllib.parse import urlparse

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import auth, config, db, http_policy, jsflow  # noqa: E402

_JS_RE = re.compile(r"^https://[^?#]+\.js(\?|$)", re.I)
_DANGER_SINK = {"html", "exec", "url", "attribute"}  # jsflow sink_kind of interest
_NOISE_HOST = ("qa", "stage", "staging", "test", "uat", "internal", "dev", "sandbox")


def _scanned() -> set[str]:
    try:
        return {str(r.get("asset_sha256")) for r in
                db.db()["jsflow_scan_state"].find({}, {"asset_sha256": 1})}
    except Exception:
        return set()


def _fetch_js(program: str, host: str, url: str, timeout: int = 20) -> tuple[str, str] | None:
    if not auth.host_in_program_scope(program, host):
        return None
    try:
        import requests
    except Exception:
        return None
    proxies = None
    try:
        proxies = http_policy._waf_egress_proxies(host) or None
    except Exception:
        proxies = None
    ua = config.get("BUGHUNT_BROWSER_USER_AGENT") or (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0 Safari/537.36")
    try:
        r = requests.get(url, headers={"User-Agent": ua}, proxies=proxies,
                         timeout=timeout, allow_redirects=True, verify=True)
    except Exception:
        return None
    if r.status_code != 200:
        return None
    body = r.text[: jsflow.MAX_BYTES]
    ctype = r.headers.get("Content-Type", "")
    return body, ctype


def _candidate_flows(flows: list) -> list:
    out = []
    for f in flows or []:
        if not isinstance(f, dict):
            continue
        if (f.get("candidate") and not f.get("sanitizer")
                and str(f.get("sink_kind") or "") in _DANGER_SINK):
            out.append(f)
    return out


def run(*, apply: bool = False, per_program: int = 15, max_assets: int = 40) -> dict:
    watch = db.watch()
    scanned = _scanned()
    programs = db.program_names()
    results = {"scanned": 0, "flows_found": 0, "candidates_written": 0, "by_program": {}}
    for program in programs:
        state = db.db()["jsflow_scan_state"].find_one({"_id": f"cursor:{program}"}) or {}
        offset = int(state.get("offset", 0) or 0)
        picked = 0
        cur = watch["urls"].find(
            {"program_name": program, "url": {"$regex": r"\.js(\?|$)", "$options": "i"}},
            {"url": 1}).skip(offset).limit(per_program * 8)
        advanced = 0
        for row in cur:
            if results["scanned"] >= max_assets or picked >= per_program:
                break
            advanced += 1
            url = str(row.get("url") or "")
            if not _JS_RE.match(url):
                continue
            host = (urlparse(url).hostname or "").lower()
            if not host or any(x in host for x in _NOISE_HOST):
                continue
            if not auth.host_in_program_scope(program, host):
                continue
            fetched = _fetch_js(program, host, url)
            results["scanned"] += 1
            picked += 1
            if not fetched:
                continue
            body, ctype = fetched
            sha = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
            if sha in scanned:
                continue
            scanned.add(sha)
            try:
                res = jsflow.analyze(body, asset_url=url, content_type=ctype)
            except Exception:
                continue
            if not res.get("is_javascript"):
                continue
            cand = _candidate_flows(res.get("flows") or [])
            # Record that we scanned this asset (dedupe), flow or not.
            if apply:
                db.db()["jsflow_scan_state"].update_one(
                    {"asset_sha256": sha},
                    {"$set": {"asset_sha256": sha, "url": url, "program": program,
                              "at": db.utcnow(), "had_flow": bool(cand)}}, upsert=True)
            if not cand:
                continue
            results["flows_found"] += 1
            top = cand[0]
            prog_stat = results["by_program"].setdefault(program, {"flows": 0, "assets": []})
            prog_stat["flows"] += 1
            prog_stat["assets"].append({"url": url[:80],
                                        "flow": f"{top.get('source')}->{top.get('sink')}",
                                        "count": len(cand)})
            if apply:
                db.db()["dom_candidates"].update_one(
                    {"asset_sha256": sha},
                    {"$set": {
                        "program": program, "host": host, "asset_url": url,
                        "asset_sha256": sha, "flows": res.get("flows"),
                        "candidates": len(cand),
                        "signal": "flow",
                        "top_source": top.get("source"), "top_sink": top.get("sink"),
                        "sources_found": res.get("sources_found"),
                        "sinks_found": res.get("sinks_found"),
                        "postmessage": any(str(f.get("source") or "").startswith("postMessage")
                                           or str(f.get("source") or "") == "message"
                                           for f in cand),
                        "status": "new", "task_created": False,
                        "created_at": db.utcnow()},
                     "$setOnInsert": {"first_seen": db.utcnow()}},
                    upsert=True)
                results["candidates_written"] += 1
        if apply and advanced:
            db.db()["jsflow_scan_state"].update_one(
                {"_id": f"cursor:{program}"},
                {"$set": {"offset": offset + advanced, "at": db.utcnow()}}, upsert=True)
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Periodic jsflow DOM-XSS scan")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--per-program", type=int, default=15)
    ap.add_argument("--max-assets", type=int, default=40)
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply, per_program=args.per_program,
                         max_assets=args.max_assets), ensure_ascii=False,
                     default=str, indent=1))
