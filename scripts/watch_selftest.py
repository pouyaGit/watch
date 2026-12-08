#!/usr/bin/env python3
"""
watch_selftest.py -- daily end-to-end self-test of every Watch feature.

Complements watch_health.py (the 10-minute liveness watchdog that alerts only on
transitions). This one runs ONCE A DAY, functionally exercises every feature, and
sends a FULL Telegram report each run (so "no news" still confirms the system is
alive). Exit code is non-zero if any check fails, so `systemctl status
watch-selftest` and the journal also show red.

Checks, grouped:
  services   every systemd unit/timer in WATCH_SELFTEST_UNITS is `active`
  mongo      ping + core collections are non-empty
  pipeline   Http / Urls / Subdomains were updated recently (recon is flowing)
  findings   a Finding was seen recently (scanners are producing)
  web        the dashboard answers on :5000 (login 200, an auth-gated page redirects)
  gf         gf binary runs, pattern files load, GfMatch is readable
  oob        interactsh DNS port is listening
  nuclei     private templates are present
  disk       free space on the Watch volume is above the floor

Usage:
  python3 scripts/watch_selftest.py            # run, send Telegram report
  python3 scripts/watch_selftest.py --dry-run  # print report, send nothing

Env knobs:
  WATCH_SELFTEST_UNITS     comma list of units/timers to require active
  WATCH_SELFTEST_URL       dashboard base (default http://127.0.0.1:5000)
  WATCH_SELFTEST_FRESH_H   pipeline freshness window, hours (default 48)
  WATCH_SELFTEST_FIND_H    findings freshness window, hours (default 96)
  WATCH_SELFTEST_MIN_GB    free-disk floor in GB (default 3)
  WATCH_SELFTEST_TIMEOUT   per-check timeout seconds (default 15)
  WATCH_SELFTEST_QUIET_OK  if "1", send Telegram only when something FAILS
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timedelta

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.append(ROOT)

import requests  # noqa: E402

from utils.recon import alert, env_int, log  # noqa: E402

DEFAULT_UNITS = (
    "watch-api.service,watch-heavy.service,watch-oob-poll.service,"
    "watch-ct-stream.service,watch-param.service,interactsh-server.service,"
    "watch-otp-caddy.service,watch-health.timer,watch.timer"
)


def _csv(name, default=""):
    return [v.strip() for v in os.environ.get(name, default).split(",") if v.strip()]


def _hours(name, default):
    return env_int(name, default)


# ----------------------------------------------------------------- checks -----

def check_services(timeout_s):
    out = []
    for unit in _csv("WATCH_SELFTEST_UNITS", DEFAULT_UNITS):
        try:
            p = subprocess.run(["systemctl", "is-active", unit],
                               capture_output=True, text=True, timeout=timeout_s)
            state = p.stdout.strip() or "unknown"
        except subprocess.TimeoutExpired:
            state = "timeout"
        out.append((f"service:{unit}", state == "active", state))
    return out


def check_mongo():
    out = []
    try:
        from database.db import (Endpoints, Finding, Http, Programs,  # noqa
                                 Subdomains, Urls)
        Programs._get_db().command("ping")
        out.append(("mongo:ping", True, "ok"))
    except Exception as exc:  # noqa: BLE001
        out.append(("mongo:ping", False, type(exc).__name__))
        return out, None
    counts = {}
    for coll in (Programs, Subdomains, Http, Urls, Endpoints, Finding):
        try:
            n = coll.objects.count()
            counts[coll.__name__] = n
            out.append((f"data:{coll.__name__}", n > 0, f"{n:,}"))
        except Exception as exc:  # noqa: BLE001
            out.append((f"data:{coll.__name__}", False, type(exc).__name__))
    return out, counts


def _fresh(coll, field, hours):
    doc = coll.objects.order_by("-" + field).first()
    ts = getattr(doc, field, None) if doc else None
    ok = bool(ts and ts > datetime.now() - timedelta(hours=hours))
    detail = ts.strftime("%m-%d %H:%M") if ts else "none"
    return ok, detail


def check_pipeline(fresh_h, find_h):
    out = []
    try:
        from database.db import Finding, Http, Subdomains, Urls
        for coll, field, hrs, label in (
            (Http, "last_update", fresh_h, "http"),
            (Urls, "last_update", fresh_h, "urls"),
            (Subdomains, "created_date", fresh_h, "subdomains"),
            (Finding, "first_seen", find_h, "findings"),
        ):
            ok, detail = _fresh(coll, field, hrs)
            out.append((f"fresh:{label}", ok, detail))
    except Exception as exc:  # noqa: BLE001
        out.append(("fresh:pipeline", False, type(exc).__name__))
    return out


def check_web(base, timeout_s):
    out = []
    try:
        r = requests.get(base + "/login", timeout=timeout_s, allow_redirects=False)
        out.append(("web:login", r.status_code == 200, f"HTTP {r.status_code}"))
    except requests.RequestException as exc:
        out.append(("web:login", False, type(exc).__name__))
    try:
        r = requests.get(base + "/ui/gf", timeout=timeout_s, allow_redirects=False)
        # authed browsers get 200; unauthenticated get a 303 to /login -> both mean the
        # route + auth gate are wired. A 404/500 means the feature is broken.
        out.append(("web:ui-auth-gate", r.status_code in (200, 303, 307),
                    f"HTTP {r.status_code}"))
    except requests.RequestException as exc:
        out.append(("web:ui-auth-gate", False, type(exc).__name__))
    return out


def check_gf(timeout_s):
    out = []
    try:
        from backend import gf_scan
        names = gf_scan.list_pattern_names()
        out.append(("gf:patterns", len(names) > 0, f"{len(names)} files"))
        n = gf_scan.GfMatch.objects.count()
        out.append(("gf:matches", True, f"{n:,}"))
    except Exception as exc:  # noqa: BLE001
        out.append(("gf:engine", False, type(exc).__name__))
    try:
        p = subprocess.run(["gf", "redirect"], input="x?url=1\n", capture_output=True,
                           text=True, timeout=timeout_s, env=dict(os.environ))
        out.append(("gf:binary", "url=" in p.stdout, "ok" if "url=" in p.stdout else "no match"))
    except Exception as exc:  # noqa: BLE001
        out.append(("gf:binary", False, type(exc).__name__))
    return out


def check_oob(timeout_s):
    """interactsh answers DNS on its public port (the OOB collaborator)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout_s)
        # DNS also listens on TCP/53; a successful connect proves the listener is up.
        rc = s.connect_ex(("127.0.0.1", 53))
        s.close()
        # 127.0.0.53 (systemd-resolved) also holds :53, so a connect alone is weak;
        # fall back to confirming the interactsh unit is active.
        p = subprocess.run(["systemctl", "is-active", "interactsh-server.service"],
                           capture_output=True, text=True, timeout=timeout_s)
        ok = p.stdout.strip() == "active"
        return [("oob:interactsh", ok, p.stdout.strip() or "unknown")]
    except Exception as exc:  # noqa: BLE001
        return [("oob:interactsh", False, type(exc).__name__)]


def check_nuclei():
    d = os.path.join(ROOT, "nuclei", "private_templates")
    try:
        n = len([f for f in os.listdir(d) if f.endswith((".yaml", ".yml"))])
        return [("nuclei:templates", n > 0, f"{n} templates")]
    except Exception as exc:  # noqa: BLE001
        return [("nuclei:templates", False, type(exc).__name__)]


def check_disk(min_gb):
    try:
        free_gb = shutil.disk_usage(ROOT).free / (1024 ** 3)
        return [("disk:free", free_gb >= min_gb, f"{free_gb:.1f} GB")]
    except Exception as exc:  # noqa: BLE001
        return [("disk:free", False, type(exc).__name__)]


# ------------------------------------------------------------------ main ------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    timeout_s = env_int("WATCH_SELFTEST_TIMEOUT", 15)
    base = os.environ.get("WATCH_SELFTEST_URL", "http://127.0.0.1:5000")
    fresh_h = _hours("WATCH_SELFTEST_FRESH_H", 48)
    find_h = _hours("WATCH_SELFTEST_FIND_H", 96)
    min_gb = _hours("WATCH_SELFTEST_MIN_GB", 3)

    results = []
    results += check_services(timeout_s)
    mongo_res, counts = check_mongo()
    results += mongo_res
    if counts is not None:
        results += check_pipeline(fresh_h, find_h)
    results += check_web(base, timeout_s)
    results += check_gf(timeout_s)
    results += check_oob(timeout_s)
    results += check_nuclei()
    results += check_disk(min_gb)

    fails = [(n, d) for n, ok, d in results if not ok]
    total = len(results)
    passed = total - len(fails)

    for name, ok, detail in results:
        log(f"{'ok  ' if ok else 'FAIL'} {name} ({detail})")

    head = ("🩺 Watch self-test — " +
            (f"✅ all {total} checks healthy" if not fails
             else f"❌ {len(fails)}/{total} FAILING"))
    lines = [head]
    if fails:
        lines.append("")
        lines += [f"❌ {n} — {d}" for n, d in fails]
    if counts:
        lines.append("")
        lines.append(
            f"📊 {counts.get('Programs',0)} programs · "
            f"{counts.get('Http',0):,} http · {counts.get('Urls',0):,} urls · "
            f"{counts.get('Finding',0):,} findings"
        )
    lines.append(f"✓ {passed}/{total} checks passed")
    report = "\n".join(lines)

    if args.dry_run:
        print(report)
    else:
        quiet_ok = os.environ.get("WATCH_SELFTEST_QUIET_OK") == "1"
        if fails or not quiet_ok:
            alert(report)
        log(f"=== selftest: {passed}/{total} ok, {len(fails)} failing, "
            f"{'sent' if (fails or not quiet_ok) else 'quiet'} ===")

    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
