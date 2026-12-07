#!/usr/bin/env python3
"""OOB poller + URL pool daemon.

Runs interactsh-client as a sidecar (long-lived) and:
  1. Parses the N URLs the client registers on startup from its stderr and
     writes them to a pool file (/opt/watch/logs/oob/pool.txt). Planters
     pop URLs from this pool and inject them into target apps.
  2. Tails the client's jsonl interaction log (every hit on any registered
     URL) and, for each `unique-id`, looks it up in the BlindXssPlant
     collection. On match, it emits a Finding + Telegram alert.
  3. When the pool drops below LOW_WATER, it refreshes by restarting the
     client with a fresh -n N (interactsh-client only supports one -n N
     at start, so we cycle sessions). Plants that used URLs from a prior
     session keep working because interactsh-SERVER already logged their
     subdomain under the old session's keys — the JSONL captured them
     while the session was alive.

Think of this process as the *only* integration point with interactsh:
planters never call interactsh directly; they just pop URLs.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime

sys.path.insert(0, "/opt/watch")

from database.db import upsert_finding  # noqa: E402
from utils.recon import alert, log  # noqa: E402

try:
    from scripts.blind_xss_plant_run import BlindXssPlant  # noqa: E402
    from scripts.ssrf_probe_run import SsrfProbe  # noqa: E402
except Exception:
    sys.path.insert(0, "/opt/watch/scripts")
    from blind_xss_plant_run import BlindXssPlant  # noqa: E402
    from ssrf_probe_run import SsrfProbe  # noqa: E402


DEFAULT_SESSION = "/opt/watch/logs/oob/poll.session"
DEFAULT_JSONL = "/opt/watch/logs/oob/interactions.jsonl"
DEFAULT_POOL = "/opt/watch/logs/oob/pool.txt"
DEFAULT_CKPT = "/opt/watch/logs/oob/poll.checkpoint"
INTERACTSH_CLIENT = "/root/go/bin/interactsh-client.real"


def _load_oob():
    try:
        with open("/opt/watch/config/oob.env") as fh:
            for line in fh:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except Exception:
        pass
    return os.environ.get("OOB_SERVER", ""), os.environ.get("OOB_TOKEN", "")


def _spawn_client(server, token, session_file, jsonl, n_urls, stderr_out):
    url = f"https://{server}:8443" if "://" not in server else server
    argv = [INTERACTSH_CLIENT, "-server", url, "-token", token,
            "-sf", session_file, "-o", jsonl, "-json", "-n", str(n_urls)]
    os.makedirs(os.path.dirname(jsonl), exist_ok=True)
    stderr = open(stderr_out, "ab")
    return subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stderr,
                            stdin=subprocess.DEVNULL, start_new_session=True), stderr


def _harvest_urls(stderr_path, pool_path):
    """Parse new interactsh URLs from the client's stderr (with ANSI codes)
    and append any newcomers to the pool."""
    import re
    try:
        with open(stderr_path) as fh:
            txt = fh.read()
    except OSError:
        return 0
    found = set(re.findall(r"[a-z0-9]{20,40}\.oob\.pouya\.xyz", txt))
    if not found:
        return 0
    try:
        with open(pool_path) as fh:
            have = set(line.strip() for line in fh if line.strip())
    except OSError:
        have = set()
    new = found - have
    if not new:
        return 0
    with open(pool_path, "a") as fh:
        for u in sorted(new):
            fh.write(u + "\n")
    return len(new)


def _pool_size(pool_path):
    try:
        with open(pool_path) as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def _process(line):
    try:
        obj = json.loads(line)
    except Exception:
        return False
    cid = obj.get("unique-id") or obj.get("full-id") or ""
    proto = obj.get("protocol") or ""
    remote = obj.get("remote-address") or ""
    if not cid:
        return False
    # Blind-XSS?
    plant = BlindXssPlant.objects(cid=cid).first()
    if plant:
        is_new = upsert_finding({
            "program_name": plant.program_name,
            "target": plant.target,
            "source": "xss-blind",
            "name": "blind-xss",
            "severity": "high",
            "matched": f"{plant.host}|{plant.where or ''}",
            "extra": {"cid": cid, "protocol": proto, "where": plant.where or "",
                      "method": plant.method or "", "callback_from": remote,
                      "planted_at": plant.planted_at.isoformat() if plant.planted_at else None,
                      "note": f"callback via {proto} from {remote}"},
        })
        if is_new:
            alert(f"[xss-blind] HIGH blind-XSS CALLBACK · {plant.where} · "
                  f"{plant.target} (from {remote} via {proto})")
        return True
    # SSRF?
    probe = SsrfProbe.objects(cid=cid).first()
    if probe:
        is_new = upsert_finding({
            "program_name": probe.program_name,
            "target": probe.target,
            "source": "ssrf",
            "name": "blind-ssrf",
            "severity": "high",
            "matched": f"{probe.host}|{probe.where or ''}|{probe.variant or ''}",
            "extra": {"cid": cid, "protocol": proto, "where": probe.where or "",
                      "variant": probe.variant or "", "method": probe.method or "",
                      "callback_from": remote,
                      "planted_at": probe.planted_at.isoformat() if probe.planted_at else None,
                      "note": f"server-side fetch via {proto} from {remote}; "
                              f"payload shape: {probe.variant}"},
        })
        if is_new:
            alert(f"[ssrf] HIGH blind-SSRF CALLBACK · {probe.where} ({probe.variant}) · "
                  f"{probe.target} (from {remote} via {proto})")
        return True
    return False


def _load_ckpt(p):
    try:
        with open(p) as fh:
            return int(fh.read().strip() or "0")
    except Exception:
        return 0


def _save_ckpt(p, pos):
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(str(pos))
    except Exception:
        pass


def run(server, token, session_file, jsonl, pool_path, ckpt_path, n_urls,
        low_water, idle_sleep):
    stderr_path = jsonl + ".clienterr"
    child, stderr_fh = _spawn_client(server, token, session_file, jsonl,
                                     n_urls, stderr_path)
    log(f"--- OOB poller: client pid={child.pid}, pool={pool_path}")

    pos = _load_ckpt(ckpt_path)
    totals = {"callbacks": 0, "findings": 0, "pool_refills": 0}
    stop = {"flag": False}

    def _sig(*_):
        stop["flag"] = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    last_harvest = 0
    try:
        while not stop["flag"]:
            # 1. Harvest any new URLs printed to stderr into the pool.
            now = time.time()
            if now - last_harvest > 5:
                _harvest_urls(stderr_path, pool_path)
                last_harvest = now
            # 2. Tail the jsonl and process any new interaction records.
            try:
                size = os.path.getsize(jsonl)
            except OSError:
                size = 0
            if size < pos:
                pos = 0  # rotation / truncation
            if size > pos:
                with open(jsonl) as fh:
                    fh.seek(pos)
                    while True:
                        line = fh.readline()
                        if not line:
                            pos = fh.tell()
                            break
                        totals["callbacks"] += 1
                        if _process(line):
                            totals["findings"] += 1
                _save_ckpt(ckpt_path, pos)
            # 3. Low-water pool refill: restart the client to get N fresh URLs.
            if _pool_size(pool_path) < low_water:
                try:
                    child.terminate(); child.wait(timeout=5)
                except Exception:
                    try: child.kill()
                    except Exception: pass
                try: stderr_fh.close()
                except Exception: pass
                # truncate stderr so we only harvest the NEW session's URLs
                try:
                    open(stderr_path, "w").close()
                except Exception:
                    pass
                child, stderr_fh = _spawn_client(server, token, session_file,
                                                 jsonl, n_urls, stderr_path)
                totals["pool_refills"] += 1
                log(f"pool refilled (child pid={child.pid})")
                time.sleep(3)  # let it register
            # 4. Respawn child if it died mid-cycle.
            if child.poll() is not None:
                log(f"interactsh-client exited rc={child.returncode}, respawning")
                time.sleep(5)
                try: stderr_fh.close()
                except Exception: pass
                try: open(stderr_path, "w").close()
                except Exception: pass
                child, stderr_fh = _spawn_client(server, token, session_file,
                                                 jsonl, n_urls, stderr_path)
            time.sleep(idle_sleep)
    finally:
        try:
            child.terminate(); child.wait(timeout=5)
        except Exception:
            try: child.kill()
            except Exception: pass
        try: stderr_fh.close()
        except Exception: pass
    log(f"=== OOB poller stopped: {totals}")
    return totals


def main():
    ap = argparse.ArgumentParser(description="OOB interaction poller + URL pool")
    ap.add_argument("--jsonl", default=DEFAULT_JSONL)
    ap.add_argument("--session-file", default=DEFAULT_SESSION)
    ap.add_argument("--pool", default=DEFAULT_POOL)
    ap.add_argument("--checkpoint", default=DEFAULT_CKPT)
    ap.add_argument("--n-urls", type=int, default=100)
    ap.add_argument("--low-water", type=int, default=20)
    ap.add_argument("--idle-sleep", type=float, default=2.0)
    args = ap.parse_args()
    server, token = _load_oob()
    if not (server and token):
        print(json.dumps({"error": "OOB_SERVER/OOB_TOKEN missing"}))
        sys.exit(1)
    run(server, token, args.session_file, args.jsonl, args.pool,
        args.checkpoint, args.n_urls, args.low_water, args.idle_sleep)


if __name__ == "__main__":
    main()
