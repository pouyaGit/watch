#!/usr/bin/env python3
"""
param_dast_lane.py -- cheap, broad automated param fuzzing that feeds the
bug-hunter LLM queue with real candidates instead of blind LLM-per-endpoint tests.

Watch has ~215k parameterised endpoints but the LLM agents only test ~15/day, so
>99.9% of the attack surface is never probed. This lane runs `nuclei -dast`
(fuzzing templates: sqli/xss/ssrf/ssti/cmdi/redirect/lfi/crlf/rfi) across a
resumable batch of in-scope, observed-parameter endpoints. Every hit is written
to the bughunt `dast_candidates` collection; a separate step (Phase B) turns
those into high-priority validation Tasks for the specialist agents.

Safety / isolation:
  * Reads Watch endpoints read-only; writes only to the bughunt DB. Never
    touches core-watch collections or services.
  * In-scope only (Watch scope/ooscope index), test/lab hosts excluded.
  * Bounded: batch size, per-run minute cap, nuclei rate limit, severity floor
    (medium+ by default), interactsh disabled (-ni), retries 1.
  * Resumable per-program cursor stored in the bughunt DB (not in Watch).

Dry-run by default: runs nuclei and reports hits but writes no candidates and
does not advance the cursor. Use --apply to persist.

Usage:
  python3 scripts/param_dast_lane.py                 # dry-run, all active programs
  python3 scripts/param_dast_lane.py --apply
  python3 scripts/param_dast_lane.py --programs dell,digicert --batch 100 --apply

Env knobs:
  PARAM_DAST_BATCH          endpoints per run across all programs (default 150)
  PARAM_DAST_RATE           nuclei rate limit, req/s (default 25)
  PARAM_DAST_MAX_MINUTES    hard wall-clock cap for the nuclei stage (default 15)
  PARAM_DAST_SEVERITY       comma list (default medium,high,critical)
  PARAM_DAST_MAX_PARAMS     max params fuzzed per endpoint URL (default 12)
  PARAM_DAST_TEMPLATES      comma list of template dirs (default: official dast +
                            our private_templates)
  BUGHUNT_MONGO_URI         Mongo URI (reads watch, writes bughunt)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlencode, urlparse

try:
    from pymongo import MongoClient
except ImportError:
    sys.exit("pymongo required (run with the bug-hunters venv)")

ROOT = "/opt/watch"
OFFICIAL_DAST = "/root/nuclei-templates/dast"
PRIVATE_TEMPLATES = os.path.join(ROOT, "nuclei", "private_templates")

# nuclei dast template dir -> specialist agent role (bug class routing)
CLASS_TO_ROLE = {
    "sqli": "WATCH_INJECTION", "injection": "WATCH_INJECTION",
    "cmdi": "WATCH_INJECTION", "ssti": "WATCH_INJECTION",
    "crlf": "WATCH_INJECTION", "lfi": "WATCH_INJECTION",
    "rfi": "WATCH_SSRF", "ssrf": "WATCH_SSRF",
    "redirect": "WATCH_SSRF", "xss": "WATCH_XSS", "csti": "WATCH_XSS",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _parse_list(val) -> list[str]:
    """Watch stores scopes as a stringified list, e.g. "['a.com', 'b.com']"."""
    if isinstance(val, (list, tuple)):
        return [str(x).strip() for x in val if str(x).strip()]
    s = str(val or "").strip()
    if not s:
        return []
    try:
        import ast
        parsed = ast.literal_eval(s)
        if isinstance(parsed, (list, tuple)):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except (ValueError, SyntaxError):
        pass
    return [t.strip() for t in s.strip("[]").replace("'", "").replace('"', "").split(",")
            if t.strip()]


def _scope_index(watch):
    """Build {program: (set(scopes), set(ooscopes))} from Watch programs."""
    index = {}
    for p in watch["programs"].find({}, {"program_name": 1, "scopes": 1, "ooscopes": 1}):
        name = p.get("program_name")
        if not name:
            continue
        index[name] = (set(_parse_list(p.get("scopes"))),
                       set(_parse_list(p.get("ooscopes"))))
    return index


def _host_in_scope(host: str, scopes: set, ooscopes: set) -> bool:
    """Match the authoritative utils.recon.in_scope semantics: fail-closed when
    there is no scope list, and require a scope match that is not an ooscope."""
    host = (host or "").lower().strip().rstrip(".")
    if not host or not scopes:
        return False

    def matches(domains):
        return any(host == d or host.endswith("." + d) for d in domains)

    if not matches([s.lower() for s in scopes]):
        return False
    return not matches([o.lower() for o in ooscopes])


# WAF/CDN-internal and non-application paths that are pointless (and noisy) to fuzz.
_JUNK_PATH = ("_incapsula_resource", "/cdn-cgi/", "/akam/", "/_sec/", "sw.js",
              "service-worker", "/__cypress", ".well-known/")


def _candidate_urls(ep: dict, max_params: int) -> list[tuple[str, list[str]]]:
    """Return [(url, params)] to fuzz for one endpoint doc. Observed params first."""
    subdomain = str(ep.get("subdomain") or "").strip()
    path = str(ep.get("path") or "/").strip()
    if not subdomain:
        return []
    if not path.startswith("/"):
        path = "/" + path
    if any(j in path.lower() for j in _JUNK_PATH):
        return []
    observed = [str(p) for p in (ep.get("params_from_crawl") or []) if p]
    allp = [str(p) for p in (ep.get("params") or []) if p]
    # Prefer observed (real) params; fall back to discovered ones.
    params = (observed or allp)[:max_params]
    if not params:
        return []
    query = urlencode({p: "1" for p in params})
    url = f"https://{subdomain}{path}?{query}"
    return [(url, params)]


def _nuclei_argv(targets_file: str, out_file: str, template_dirs: list[str],
                 rate: int, severity: str) -> list[str]:
    argv = ["nuclei", "-l", targets_file, "-dast", "-jsonl", "-o", out_file,
            "-rl", str(rate), "-c", "15", "-timeout", "8", "-retries", "1",
            "-ni", "-silent", "-dc"]
    if severity:
        argv += ["-severity", severity]
    for d in template_dirs:
        argv += ["-t", d]
    return argv


def _role_for(hit: dict) -> str:
    tid = str(hit.get("template-id") or hit.get("templateID") or "")
    path = str(hit.get("template-path") or hit.get("template") or "")
    blob = (tid + " " + path).lower()
    for key, role in CLASS_TO_ROLE.items():
        if key in blob:
            return role
    tags = hit.get("info", {}).get("tags")
    tags = tags if isinstance(tags, list) else str(tags or "").split(",")
    for t in tags:
        for key, role in CLASS_TO_ROLE.items():
            if key in str(t).lower():
                return role
    return "WATCH_SECURITY_RESEARCH"


def _blocked_hosts(bh) -> set:
    """Hosts that have ever been WAF/access/rate blocked, per the bughunt
    coverage ledger. Fuzzing these wastes the budget on a wall, so the lane
    skips them and focuses on reachable (non-WAF) surface -- which is also
    where untested bugs actually live on mature programs."""
    hosts = set()
    try:
        for d in bh["coverage"].find(
                {"outcome": {"$in": ["waf_block", "access_denied", "rate_limited",
                                     "blocked", "auth_required"]}},
                {"host": 1}):
            h = str(d.get("host") or "").lower().strip()
            if h:
                hosts.add(h)
    except Exception:
        pass
    return hosts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="persist candidates and advance cursor")
    ap.add_argument("--programs", default="", help="comma list; default = active Watch programs")
    ap.add_argument("--batch", type=int, default=_env_int("PARAM_DAST_BATCH", 150))
    ap.add_argument("--max-params", type=int, default=_env_int("PARAM_DAST_MAX_PARAMS", 12))
    args = ap.parse_args()

    uri = os.environ.get("BUGHUNT_MONGO_URI")
    if not uri:
        sys.exit("BUGHUNT_MONGO_URI is not set (source /etc/bughunt/*.env)")
    cli = MongoClient(uri)
    bh = cli.get_default_database()
    watch = cli["watch"]

    rate = _env_int("PARAM_DAST_RATE", 25)
    max_minutes = _env_int("PARAM_DAST_MAX_MINUTES", 15)
    severity = _env("PARAM_DAST_SEVERITY", "medium,high,critical")
    tmpl_env = _env("PARAM_DAST_TEMPLATES", "")
    template_dirs = ([d for d in tmpl_env.split(",") if d]
                     if tmpl_env else [OFFICIAL_DAST, PRIVATE_TEMPLATES])
    template_dirs = [d for d in template_dirs if os.path.isdir(d)]
    if not template_dirs:
        sys.exit("no nuclei template dirs found")

    scope = _scope_index(watch)
    skip_waf = os.environ.get("PARAM_DAST_SKIP_WAF_HOSTS", "1") != "0"
    blocked_hosts = _blocked_hosts(bh) if skip_waf else set()
    waf_skipped = 0
    if args.programs:
        programs = [p.strip() for p in args.programs.split(",") if p.strip()]
    else:
        programs = [p for p in watch["endpoints"].distinct("program_name") if p]
    # Keep only real external programs (skip test/lab/internal fixtures).
    skip = {"fixture.local", "watch", "watch-internal", "team", "zz-cap",
            "zz-always-on", "dup.test", "zz-deployment-test"}
    programs = [p for p in programs if p and p not in skip]

    # Build one batch of candidate URLs, round-robin across programs, resuming
    # from each program's stored cursor.
    targets: list[str] = []
    meta: dict[str, dict] = {}   # url -> {program, endpoint, params}
    per_prog = max(1, args.batch // max(1, len(programs)))
    cursors: dict[str, int] = {}
    for prog in programs:
        scopes, ooscopes = scope.get(prog, (set(), set()))
        state = bh["dast_state"].find_one({"_id": f"cursor:{prog}"}) or {}
        offset = int(state.get("offset", 0) or 0)
        total = watch["endpoints"].count_documents(
            {"program_name": prog, "params_from_crawl": {"$exists": True, "$ne": []}})
        if total and offset >= total:
            offset = 0
        q = {"program_name": prog, "params_from_crawl": {"$exists": True, "$ne": []}}
        picked = 0
        cur = watch["endpoints"].find(q, {"subdomain": 1, "path": 1, "params": 1,
                                          "params_from_crawl": 1}).sort("hit_count", -1
                                          ).skip(offset).limit(per_prog * 3)
        for ep in cur:
            host = str(ep.get("subdomain") or "").lower()
            if not _host_in_scope(host, scopes, ooscopes):
                continue
            if host in blocked_hosts:
                waf_skipped += 1
                continue
            for url, params in _candidate_urls(ep, args.max_params):
                if url in meta:
                    continue
                targets.append(url)
                meta[url] = {"program": prog, "subdomain": host,
                             "path": str(ep.get("path") or "/"), "params": params}
                picked += 1
            if picked >= per_prog:
                break
        cursors[prog] = offset + per_prog * 3

    print(f"[{'APPLY' if args.apply else 'DRY-RUN'}] programs={len(programs)} "
          f"candidate_urls={len(targets)} waf_hosts_skipped={waf_skipped} "
          f"(blocked_host_set={len(blocked_hosts)}) "
          f"rate={rate} sev={severity} max_min={max_minutes}")
    if not targets:
        print("  no in-scope parameterised endpoints in this batch")
        return 0

    with tempfile.TemporaryDirectory() as td:
        tf = os.path.join(td, "targets.txt")
        of = os.path.join(td, "out.jsonl")
        with open(tf, "w") as fh:
            fh.write("\n".join(targets) + "\n")
        argv = _nuclei_argv(tf, of, template_dirs, rate, severity)
        print("  nuclei:", " ".join(argv[:12]), "...")
        t0 = time.monotonic()
        try:
            subprocess.run(argv, timeout=max_minutes * 60, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            print(f"  nuclei hit the {max_minutes}m cap (partial results kept)")
        elapsed = int(time.monotonic() - t0)
        hits = []
        if os.path.exists(of):
            for line in open(of):
                line = line.strip()
                if not line:
                    continue
                try:
                    hits.append(json.loads(line))
                except ValueError:
                    pass
        print(f"  nuclei finished in {elapsed}s; hits={len(hits)}")

        persisted = 0
        for h in hits:
            matched = str(h.get("matched-at") or h.get("matched") or h.get("host") or "")
            host = (urlparse(matched).hostname or "").lower()
            m = meta.get(matched) or next((v for k, v in meta.items()
                                           if host and urlparse(k).hostname == host), {})
            role = _role_for(h)
            sev = str(h.get("info", {}).get("severity") or "unknown")
            tid = str(h.get("template-id") or h.get("templateID") or "?")
            print(f"    HIT [{sev}] {tid} -> {role}  {matched[:90]}")
            if args.apply:
                doc = {
                    "program": m.get("program"),
                    "subdomain": host or m.get("subdomain"),
                    "matched_at": matched,
                    "template_id": tid,
                    "severity": sev,
                    "role": role,
                    "name": str(h.get("info", {}).get("name") or tid),
                    "extracted": h.get("extracted-results") or [],
                    "curl": h.get("curl-command") or "",
                    "status": "new",
                    "created_at": _now(),
                }
                bh["dast_candidates"].update_one(
                    {"matched_at": matched, "template_id": tid},
                    {"$setOnInsert": doc}, upsert=True)
                persisted += 1

        if args.apply:
            for prog, off in cursors.items():
                bh["dast_state"].update_one(
                    {"_id": f"cursor:{prog}"},
                    {"$set": {"offset": off, "at": _now()}}, upsert=True)
            print(f"  persisted {persisted} candidate(s); cursors advanced")
        else:
            print("  (dry-run: no candidates written, cursor not advanced)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
