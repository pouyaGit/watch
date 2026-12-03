#!/usr/bin/env python3
"""
proxied_recon_daily.py -- once-daily recon from a clean, random proxy exit.

Running recon from a different IP/geo surfaces assets the datacenter IP cannot
see: hosts whose WAF 403s this IP, and geo-DNS / geo-restricted surfaces. A
random EU TorGuard exit is chosen each run. Results are upserted into Watch
(additive: new subdomains + newly-reachable live hosts). This does NOT replace
the normal recon; it supplements it with a second vantage point.

Bounded: per-program subfinder + a proxied httpx re-probe of known subdomains,
with wall-clock caps. Writes to Watch via the existing models.

Env (from /etc/bughunt/proxy.env): HUNT_PROXY_POOL (comma IPs), HUNT_PROXY_PORT,
HUNT_PROXY_USER, HUNT_PROXY_PASS. RECON_MAX_MINUTES (default 30),
RECON_HTTPX_LIMIT (known subdomains re-probed per program, default 4000).
"""
from __future__ import annotations

import os
import random
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

sys.path.insert(0, "/opt/watch")

SKIP = {"fixture.local", "watch", "watch-internal", "team", "zz-cap",
        "zz-always-on", "dup.test", "zz-deployment-test"}


def _proxy_url() -> str | None:
    pool = [p.strip() for p in os.environ.get("HUNT_PROXY_POOL", "").split(",") if p.strip()]
    if not pool:
        host = os.environ.get("HUNT_PROXY_HOST")
        if host:
            pool = [host]
    if not pool:
        return None
    ip = random.choice(pool)
    port = os.environ.get("HUNT_PROXY_PORT", "1080")
    user = os.environ.get("HUNT_PROXY_USER", "")
    pw = os.environ.get("HUNT_PROXY_PASS", "")
    auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
    return f"socks5://{auth}{ip}:{port}"


def main() -> int:
    proxy = _proxy_url()
    if not proxy:
        print("proxied_recon: no proxy pool configured", file=sys.stderr)
        return 1
    masked = proxy.split("@")[-1]
    max_minutes = int(os.environ.get("RECON_MAX_MINUTES", "30"))
    httpx_limit = int(os.environ.get("RECON_HTTPX_LIMIT", "4000"))
    deadline = time.monotonic() + max_minutes * 60

    # Watch models (mongoengine is wired by importing the package db module).
    from database.db import (Subdomains, upsert_subdomain, upsert_lives,  # noqa
                             Programs)
    import ast

    programs = [p for p in Programs.objects() if p.program_name not in SKIP]
    print(f"[proxied-recon] exit={masked} programs={len(programs)} "
          f"max_min={max_minutes}")
    new_subs = 0
    new_lives = 0

    for prog in programs:
        if time.monotonic() > deadline:
            break
        name = prog.program_name
        try:
            scopes = ast.literal_eval(prog.scopes) if isinstance(prog.scopes, str) else (prog.scopes or [])
        except (ValueError, SyntaxError):
            scopes = []
        scopes = [s for s in scopes if s]

        # 1) passive subfinder per scope domain (subfinder honours HTTPS_PROXY).
        env = {**os.environ, "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "ALL_PROXY": proxy}
        for dom in scopes:
            if time.monotonic() > deadline:
                break
            try:
                out = subprocess.run(
                    ["subfinder", "-d", dom, "-silent", "-all", "-timeout", "20"],
                    capture_output=True, text=True, timeout=240, env=env)
                for sub in out.stdout.splitlines():
                    sub = sub.strip().lower()
                    if sub and sub.endswith(tuple("." + d for d in scopes) + tuple(scopes)):
                        try:
                            upsert_subdomain(name, sub, "proxied-subfinder")
                            new_subs += 1
                        except Exception:
                            pass
            except (subprocess.TimeoutExpired, OSError):
                pass

    # NOTE: proxied httpx/dnsx live-probe + crawl is a follow-up (needs the
    # Http/Urls model shapes); this v1 does proxied passive enum (subfinder),
    # which already surfaces subdomains the datacenter vantage misses.
    print(f"[proxied-recon] done: new_subdomain_upserts={new_subs} exit={masked}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
