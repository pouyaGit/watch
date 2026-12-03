"""Content / directory discovery (Phase 5): ffuf-driven path brute-forcing on
in-scope LIVE hosts, engineered to be ban-averse.

Unlike the passive recon lanes (JS findings, GitHub, ASN) this one is ACTIVE —
it sends real requests to the target — so everything here is tuned to keep the
request rate low and the wordlist high-signal:

* **seed-first**: paths we ALREADY know for a host (from the Urls collection:
  crawl / gau / urlscan / js-extract) are fuzzed first — zero extra discovery
  risk, highest signal;
* a small curated list (watch_content_medium) + a raft-small list
  (watch_content_raft) are added for the "moderate" tier;
* hard request-rate cap + few threads + ffuf auto-calibration (-ac) to drop
  soft-404s;
* WAF-heavy hosts (HUNT_PROXY_DOMAINS) are routed through the SOCKS5 proxy;
* discovered paths are fed back into the Urls collection (source="ffuf") so the
  crawl / param / nuclei lanes TEST them — same feed-back as Phase 2.

On-demand only (no auto timer): this is the single noisiest lane, so the
operator triggers it per program / host.
"""
from __future__ import annotations

import json
import os
import random
import re
import string
import subprocess
import tempfile
from collections import Counter
from datetime import datetime
from urllib.parse import quote, urlparse

import requests
import urllib3
from mongoengine import Document
from mongoengine.fields import (BooleanField, DateTimeField, IntField,
                                StringField)

from database.db import Http, Programs, Urls, bulk_upsert_urls
from database.change_events import record_change

urllib3.disable_warnings()

PROJECT_ROOT = "/opt/watch"
FFUF = os.getenv("FFUF_BIN", "/root/go/bin/ffuf")
WORDLIST_CURATED = os.path.join(PROJECT_ROOT, "wordlists", "watch_content_medium.txt")
WORDLIST_RAFT = os.path.join(PROJECT_ROOT, "wordlists", "watch_content_raft.txt")
# proxy creds live with the project (/opt/watch/config, gitignored); fall back
# to the legacy /etc/bughunt path for older deployments.
PROXY_ENV_CANDIDATES = (os.path.join(PROJECT_ROOT, "config", "proxy.env"),
                        "/etc/bughunt/proxy.env")

# ban-averse defaults (overridable via env / args)
DEF_RATE = int(os.getenv("FFUF_RATE", "15"))          # requests/sec cap
DEF_THREADS = int(os.getenv("FFUF_THREADS", "5"))
DEF_TIMEOUT = int(os.getenv("FFUF_TIMEOUT", "10"))    # per-request
DEF_MAX_HOSTS = int(os.getenv("FFUF_MAX_HOSTS", "15"))
DEF_HOST_WALL = int(os.getenv("FFUF_HOST_WALL", "900"))  # per-host wall-clock
DEF_SEED_CAP = int(os.getenv("FFUF_SEED_CAP", "500"))
# catch-all guard: hosts that answer any path get dropped so they can't flood
# the results with the whole wordlist (e.g. an SPA / portal that 200s everything)
CATCHALL_MAX = int(os.getenv("FFUF_CATCHALL_MAX", "300"))   # post-run per-host cap
CATCHALL_PROBES = int(os.getenv("FFUF_CATCHALL_PROBES", "2"))
# identical (status,length) repeated more than this = a template/catch-all
# response, not distinct findings -> collapsed away post-run
CLUSTER_MAX = int(os.getenv("FFUF_CLUSTER_MAX", "25"))
# statuses worth keeping (ffuf default -mc is similar; we set it explicitly)
MATCH_CODES = os.getenv("FFUF_MC", "200,204,301,302,307,308,401,403,405,500")
# host statuses that make a host worth fuzzing at all
_LIVE_CODES = {"200", "204", "301", "302", "307", "308", "401", "403", "405"}
_SENSITIVE_RE = re.compile(
    r"(^|/)(\.git|\.env|\.svn|\.ht|admin|backup|backups|dump|config|settings|"
    r"swagger|openapi|graphql|actuator|phpinfo|server-status|\.sql|\.bak|\.old|"
    r"\.zip|\.tar|\.gz|secret|credential|private|internal|debug|console)",
    re.I,
)
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")


class ContentFinding(Document):
    program_name = StringField(required=True)
    subdomain = StringField(required=True)      # host
    url = StringField(required=True)
    path = StringField(default="")
    status = IntField(default=0)
    length = IntField(default=0)
    words = IntField(default=0)
    lines = IntField(default=0)
    redirect = StringField(default="")
    sensitive = BooleanField(default=False)
    source = StringField(default="ffuf")
    first_seen = DateTimeField(default=datetime.now)
    last_seen = DateTimeField(default=datetime.now)

    meta = {
        "collection": "content_findings",
        "indexes": [
            {"fields": ["program_name", "url"], "unique": True},
            {"fields": ["program_name", "-sensitive", "-last_seen"]},
        ],
    }


def _load_proxy_env():
    """Populate HUNT_PROXY_* into os.environ from the first proxy.env found."""
    for path in PROXY_ENV_CANDIDATES:
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("HUNT_PROXY_") and "=" in line:
                        k, v = line.split("=", 1)
                        os.environ.setdefault(k, v.strip().strip('"').strip("'"))
            return  # first existing file wins
        except Exception:
            continue


def _proxy_url() -> str:
    host = os.environ.get("HUNT_PROXY_HOST")
    port = os.environ.get("HUNT_PROXY_PORT")
    if not (host and port):
        return ""
    user = os.environ.get("HUNT_PROXY_USER", "")
    pw = os.environ.get("HUNT_PROXY_PASS", "")
    auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
    return f"socks5://{auth}{host}:{port}"


def _proxy_domains() -> list[str]:
    raw = os.environ.get("HUNT_PROXY_DOMAINS", "") or ""
    return [d.strip().lower() for d in re.split(r"[,\s]+", raw) if d.strip()]


def _should_proxy(host: str, domains: list[str]) -> bool:
    h = (host or "").lower()
    return any(h == d or h.endswith("." + d) for d in domains)


def _base_url(doc) -> str:
    u = (doc.final_url or doc.url or "").strip()
    host = doc.subdomain
    if "://" in u:
        p = urlparse(u)
        host = p.hostname or host
        scheme = p.scheme or "https"
    else:
        scheme = "https"
    if not host:
        return ""
    return f"{scheme}://{host}"


# fuzz 200 content hosts first, then 405/misc, then auth/redirect walls last —
# a 200 host has real content to discover; 3xx/401/403 hosts rarely do.
_STATUS_PRIORITY = {"200": 0, "204": 0, "405": 1, "500": 1,
                    "401": 2, "403": 2, "301": 3, "302": 3, "307": 3, "308": 3}


def _live_hosts(program: str, max_hosts: int) -> list[tuple[str, str]]:
    """(host, base_url) for in-scope live hosts worth fuzzing, best-first."""
    q = {"program_name": program} if program else {}
    cand, seen = [], set()
    for d in Http.objects(**q).only("subdomain", "url", "final_url", "status_code"):
        sc = str(d.status_code)
        if sc not in _LIVE_CODES:
            continue
        base = _base_url(d)
        host = urlparse(base).hostname if base else None
        if not base or not host or host in seen:
            continue
        seen.add(host)
        cand.append((_STATUS_PRIORITY.get(sc, 4), host, base))
    cand.sort(key=lambda t: t[0])
    return [(host, base) for _, host, base in cand[:max_hosts]]


def _seed_paths(program: str, host: str, cap: int) -> list[str]:
    """Already-known paths for this host (highest signal, zero extra risk)."""
    paths = set()
    try:
        for p in Urls.objects(program_name=program, subdomain=host).only("path")[:cap * 3]:
            pp = (p.path or "").strip().lstrip("/")
            if pp and len(pp) < 120 and " " not in pp:
                paths.add(pp)
            if len(paths) >= cap:
                break
    except Exception:
        pass
    return sorted(paths)


def _read_list(path: str) -> list[str]:
    try:
        return [ln.strip().lstrip("/") for ln in open(path, encoding="utf-8", errors="replace")
                if ln.strip() and not ln.startswith("#")]
    except Exception:
        return []


def _build_wordlist(program: str, host: str, use_raft: bool, seed_cap: int) -> list[str]:
    words = set(_seed_paths(program, host, seed_cap))
    words.update(_read_list(WORDLIST_CURATED))
    if use_raft:
        words.update(_read_list(WORDLIST_RAFT))
    words.discard("")
    return sorted(words)


def _match_set() -> set[int]:
    out = set()
    for part in MATCH_CODES.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


_MATCH_SET = _match_set()


def _is_catchall(base: str, proxy: str, timeout: int) -> bool:
    """Skip only catch-alls that DEFEAT ffuf's -ac calibration.

    A sane host 404s a random path (unmatched -> not catch-all). A big site
    often soft-404s with a *stable* 200/301 page — ffuf's -ac collapses that,
    so we do NOT skip it. The case that floods the wordlist is a matched
    response that *varies per path*: e.g. a 302 whose Location carries the path,
    or a 200 whose body changes each time. We detect that by probing two random
    paths and skipping only when the matched response differs between them."""
    proxies = {"http": proxy, "https": proxy} if proxy else None
    probed, sigs = 0, []
    for _ in range(max(2, CATCHALL_PROBES)):
        rnd = "".join(random.choice(string.ascii_lowercase) for _ in range(14))
        try:
            r = requests.get(f"{base}/{rnd}", headers={"User-Agent": _UA},
                             timeout=timeout, allow_redirects=False,
                             proxies=proxies, verify=False)
        except Exception:
            continue
        probed += 1
        if r.status_code in _MATCH_SET:
            sigs.append((r.status_code, len(r.content or b""),
                         r.headers.get("Location", "")))
    if probed < 2 or len(sigs) < probed:
        return False   # a random path was unmatched (404) -> sane host
    lengths = [s[1] for s in sigs]
    loc_varies = len({s[2] for s in sigs}) > 1
    length_varies = (max(lengths) - min(lengths)) > 64
    # a random path that redirects or hits an auth wall means the whole host is
    # walled/redirect-all -> nothing to discover anonymously -> skip
    auth_wall = all(s[0] in (301, 302, 307, 308, 401, 403) for s in sigs)
    return loc_varies or length_varies or auth_wall


def _run_ffuf(base: str, wordlist_file: str, rate: int, threads: int,
              timeout: int, proxy: str, wall: int) -> list[dict]:
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="ffuf_")
    os.close(out_fd)
    cmd = [
        FFUF, "-u", f"{base}/FUZZ", "-w", f"{wordlist_file}:FUZZ",
        "-ac", "-t", str(threads), "-rate", str(rate), "-timeout", str(timeout),
        "-mc", MATCH_CODES, "-H", f"User-Agent: {_UA}",
        "-of", "json", "-o", out_path, "-s", "-noninteractive",
    ]
    if proxy:
        cmd += ["-x", proxy]
    try:
        subprocess.run(cmd, cwd=PROJECT_ROOT, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                       timeout=wall, check=False)
    except subprocess.TimeoutExpired:
        pass  # keep whatever partial JSON was written
    except Exception:
        try:
            os.unlink(out_path)
        except Exception:
            pass
        return []
    results = []
    try:
        with open(out_path) as fh:
            data = json.load(fh)
        results = data.get("results") or []
    except Exception:
        results = []
    finally:
        try:
            os.unlink(out_path)
        except Exception:
            pass
    return results


def _persist(program: str, host: str, r: dict) -> bool:
    url = r.get("url") or ""
    if not url:
        return False
    path = urlparse(url).path or "/"
    sensitive = bool(_SENSITIVE_RE.search(path))
    now = datetime.now()
    existing = ContentFinding.objects(program_name=program, url=url).first()
    doc = dict(subdomain=host, path=path, status=int(r.get("status") or 0),
               length=int(r.get("length") or 0), words=int(r.get("words") or 0),
               lines=int(r.get("lines") or 0),
               redirect=(r.get("redirectlocation") or "")[:300],
               sensitive=sensitive, last_seen=now)
    if existing:
        existing.update(**{f"set__{k}": v for k, v in doc.items()})
        return False
    ContentFinding(program_name=program, url=url, source="ffuf",
                   first_seen=now, **doc).save()
    if sensitive:
        try:
            record_change(program, host, "content_hit",
                          new_value=f"{r.get('status')} {path} on {host}")
        except Exception:
            pass
    return True


def run(program: str, max_hosts: int = DEF_MAX_HOSTS, use_raft: bool = True,
        rate: int = DEF_RATE, threads: int = DEF_THREADS) -> dict:
    """Fuzz in-scope live hosts of one program. Returns a totals dict."""
    _load_proxy_env()
    if not os.path.exists(FFUF):
        return {"error": f"ffuf not found at {FFUF}"}
    totals = {"program": program, "hosts": 0, "requests_hosts": 0,
              "catchall_skipped": 0, "found": 0, "new": 0, "sensitive": 0, "fed": 0}
    proxy_url = _proxy_url()
    proxy_domains = _proxy_domains()
    hosts = _live_hosts(program, max_hosts)
    totals["hosts"] = len(hosts)
    for host, base in hosts:
        proxy = proxy_url if (proxy_url and _should_proxy(host, proxy_domains)) else ""
        # pre-flight catch-all skip is an optional time-saver (off by default):
        # reproducing ffuf's -ac heuristic out-of-band is unreliable, so the real
        # guard is the post-run clustering + cap below, which works on actual
        # ffuf output. Enable the pre-flight with FFUF_PREFLIGHT=1 if desired.
        if os.getenv("FFUF_PREFLIGHT") == "1" and _is_catchall(base, proxy, DEF_TIMEOUT):
            totals["catchall_skipped"] += 1
            continue
        words = _build_wordlist(program, host, use_raft, DEF_SEED_CAP)
        if not words:
            continue
        wl_fd, wl_path = tempfile.mkstemp(suffix=".txt", prefix="wl_")
        try:
            with os.fdopen(wl_fd, "w") as fh:
                fh.write("\n".join(words))
            results = _run_ffuf(base, wl_path, rate, threads, DEF_TIMEOUT,
                                proxy, DEF_HOST_WALL)
        finally:
            try:
                os.unlink(wl_path)
            except Exception:
                pass
        totals["requests_hosts"] += 1
        # post-run net: collapse template/catch-all clusters (many paths with an
        # identical status+length are one template, not findings), then drop the
        # host entirely if an implausible number still remains.
        clusters = Counter((r.get("status"), r.get("length")) for r in results)
        results = [r for r in results if clusters[(r.get("status"), r.get("length"))] <= CLUSTER_MAX]
        if len(results) > CATCHALL_MAX:
            totals["catchall_skipped"] += 1
            continue
        feed = []
        for r in results:
            totals["found"] += 1
            path = urlparse(r.get("url") or "").path or "/"
            if _SENSITIVE_RE.search(path):
                totals["sensitive"] += 1
            if _persist(program, host, r):
                totals["new"] += 1
            feed.append({"program_name": program, "subdomain": host,
                         "url": r.get("url"), "path": path, "params": [],
                         "source": "ffuf"})
        if feed:
            try:
                totals["fed"] += bulk_upsert_urls(feed)
            except Exception:
                pass
        try:
            Http.objects(program_name=program, subdomain=host).update(
                set__last_ffuf_run=datetime.now())
        except Exception:
            pass
    return totals
