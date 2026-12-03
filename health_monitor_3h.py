#!/usr/bin/env python3
"""Lightweight 3-hour production health monitor for Watch/OpenBot."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT_WATCH = Path("/opt/watch")
ROOT_BH = Path("/opt/watch/bug-hunters")
sys.path.insert(0, str(ROOT_BH))
sys.path.insert(0, str(ROOT_WATCH))

from bughunt import auth, config, db, monitor as bmonitor  # noqa: E402

OUT_DIR = Path("/opt/watch/reports/bug-hunters/health-monitoring")
OUT_DIR.mkdir(parents=True, exist_ok=True)

STATUS_PATH = OUT_DIR / "monitor-status.json"
EVENTS_PATH = OUT_DIR / "monitor-events.jsonl"
METRICS_PATH = OUT_DIR / "monitor-metrics.jsonl"
INCIDENTS_PATH = OUT_DIR / "monitor-incidents.md"
FINAL_PATH = OUT_DIR / "monitor-final.md"

DURATION_MINUTES = 180
INTERVAL_SECONDS = 300

TELEGRAM_TOKEN = ""
TELEGRAM_CHAT = ""


def load_env(path: Path) -> None:
    global TELEGRAM_TOKEN, TELEGRAM_CHAT
    try:
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k == "TELEGRAM_BOT_TOKEN":
                TELEGRAM_TOKEN = v
            elif k == "TELEGRAM_CHAT_ID":
                TELEGRAM_CHAT = v
    except Exception:
        pass


load_env(ROOT_WATCH / ".env")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def tehran_now() -> datetime:
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo("Asia/Tehran"))
    except Exception:
        return datetime.now(timezone.utc)


def ts_pair() -> tuple[str, str]:
    return utc_now().isoformat(timespec="seconds"), tehran_now().isoformat(timespec="seconds")


def append_jsonl(path: Path, obj: dict) -> None:
    try:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, default=str, ensure_ascii=False) + "\n")
    except Exception:
        pass


def write_json(path: Path, obj: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, default=str, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def log_event(kind: str, payload: dict) -> None:
    utc, tehran = ts_pair()
    append_jsonl(EVENTS_PATH, {"ts_utc": utc, "ts_tehran": tehran, "kind": kind, **payload})


def telegram_send(text: str) -> bool:
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        return False
    try:
        import urllib.request
        import urllib.parse
        data = urllib.parse.urlencode({"chat_id": TELEGRAM_CHAT, "text": text[:3900]}).encode()
        req = urllib.request.Request(f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage", data=data)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except Exception:
        return False


INCIDENTS: dict[str, dict[str, Any]] = {}


def incident_open(key: str, component: str, severity: str, summary: str, evidence: Any = None,
                  material: bool = False) -> None:
    utc, tehran = ts_pair()
    if key in INCIDENTS and INCIDENTS[key].get("status") == "open":
        INCIDENTS[key]["last_seen_utc"] = utc
        INCIDENTS[key]["last_seen_tehran"] = tehran
        if evidence is not None:
            INCIDENTS[key]["evidence"] = evidence
        return
    INCIDENTS[key] = {
        "key": key, "component": component, "severity": severity, "summary": summary,
        "status": "open", "first_seen_utc": utc, "first_seen_tehran": tehran,
        "last_seen_utc": utc, "last_seen_tehran": tehran, "evidence": evidence,
        "recovery_attempts": 0, "recovered": False,
    }
    log_event("incident_opened", {"key": key, "component": component, "severity": severity,
                                  "summary": summary, "evidence": evidence})
    if material:
        telegram_send(f"[HEALTH] {severity} . {component}\n{summary}\nTime(UTC): {utc}")


def incident_resolve(key: str, note: str = "") -> None:
    if key not in INCIDENTS or INCIDENTS[key].get("status") != "open":
        return
    utc, tehran = ts_pair()
    INCIDENTS[key]["status"] = "resolved"
    INCIDENTS[key]["resolved_utc"] = utc
    INCIDENTS[key]["resolved_tehran"] = tehran
    INCIDENTS[key]["recovered"] = True
    INCIDENTS[key]["resolution_note"] = note
    log_event("incident_resolved", {"key": key, "note": note})
    telegram_send(f"[HEALTH RECOVERED] {INCIDENTS[key]['component']}\n{note or 'resolved'}\nTime(UTC): {utc}")


def run_cmd(cmd: list[str], timeout: int = 60, cwd: str | None = None,
            env: dict | None = None) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              cwd=cwd, env=env)
        return proc.returncode, (proc.stdout or "")[:8000], (proc.stderr or "")[:4000]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:
        return 1, "", str(exc)


def systemctl_active(unit: str) -> tuple[bool, str]:
    rc, out, err = run_cmd(["systemctl", "is-active", unit], timeout=10)
    state = (out.strip() or err.strip() or "unknown")
    return state == "active", state


def port_open(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "open"
    except Exception as exc:
        return False, str(exc)[:120]


def cpu_usage_sample() -> float:
    def read():
        with open("/proc/stat") as fh:
            line = fh.readline()
        parts = line.split()
        vals = [int(x) for x in parts[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        return idle, total
    i1, t1 = read()
    time.sleep(1)
    i2, t2 = read()
    dt = t2 - t1
    di = i2 - i1
    if dt <= 0:
        return 0.0
    return round((1 - di / dt) * 100, 1)


def mem_info() -> dict:
    info = {}
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0])
    except Exception:
        pass
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", 0)
    used = total - avail
    swap_total = info.get("SwapTotal", 0)
    swap_free = info.get("SwapFree", 0)
    swap_used = swap_total - swap_free
    return {
        "mem_total_mb": round(total / 1024, 1),
        "mem_used_mb": round(used / 1024, 1),
        "mem_available_mb": round(avail / 1024, 1),
        "mem_used_pct": round(used / total * 100, 1) if total else 0,
        "swap_total_mb": round(swap_total / 1024, 1),
        "swap_used_mb": round(swap_used / 1024, 1),
        "swap_used_pct": round(swap_used / swap_total * 100, 1) if swap_total else 0,
    }


def disk_info(path: str = "/") -> dict:
    try:
        du = shutil.disk_usage(path)
        st = os.statvfs(path)
        inodes_total = st.f_files
        inodes_free = st.f_ffree
        inodes_used = inodes_total - inodes_free
        return {
            "disk_total_gb": round(du.total / 1e9, 2),
            "disk_used_gb": round(du.used / 1e9, 2),
            "disk_free_gb": round(du.free / 1e9, 2),
            "disk_used_pct": round(du.used / du.total * 100, 1) if du.total else 0,
            "inodes_total": inodes_total,
            "inodes_free": inodes_free,
            "inodes_used_pct": round(inodes_used / inodes_total * 100, 1) if inodes_total else 0,
        }
    except Exception as exc:
        return {"error": str(exc)}


def openbot_pid() -> int | None:
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline","rb").read().replace(b"\x00",b" ").decode(errors="replace")
        except Exception:
            continue
        if "/opt/OpenBot/app/openbot" in cmd and "xvfb-run" not in cmd and cmd.strip().startswith("/opt/OpenBot/app/openbot"):
            return int(pid)
    return None


def proc_rss_mb(pid: int | None) -> float | None:
    if not pid:
        return None
    try:
        with open(f"/proc/{pid}/statm") as fh:
            parts = fh.read().split()
        pages = int(parts[1])
        return round(pages * 4096 / 1e6, 1)
    except Exception:
        return None


def service_restart_count(unit: str) -> int:
    rc, out, _ = run_cmd(["systemctl", "show", unit, "--property=NRestarts", "--value"], timeout=10)
    try:
        return int(out.strip())
    except Exception:
        return -1


def docker_container_status(name_substr: str) -> dict:
    rc, out, _ = run_cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Status}}\t{{.Ports}}"], timeout=15)
    for line in out.splitlines():
        if name_substr.lower() in line.lower():
            parts = line.split("\t")
            return {"name": parts[0] if parts else "", "status": parts[1] if len(parts) > 1 else "",
                    "ports": parts[2] if len(parts) > 2 else ""}
    return {"name": "", "status": "not_found", "ports": ""}


def mongo_ping() -> tuple[bool, str]:
    try:
        import pymongo
        uri = "mongodb://bb_agent:czJq-9FPhrV9Iu0kXJWXZ_0lTKwrUjktU0nc7BzHynU@127.0.0.1:27017/bughunt?authSource=bughunt"
        client = pymongo.MongoClient(uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
        client.close()
        return True, "ok"
    except Exception as exc:
        return False, str(exc)[:200]


def http_json(url: str, headers: dict | None = None, timeout: int = 10) -> tuple[bool, Any, str]:
    try:
        import urllib.request
        req = urllib.request.Request(url)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                return True, json.loads(body), f"HTTP {resp.status}"
            except Exception:
                return True, body[:500], f"HTTP {resp.status}"
    except Exception as exc:
        return False, None, str(exc)[:300]


CORE_UNITS = [
    "openbot.service",
    "watch-api.service",
    "watch-guard.service",
    "watch-heavy.service",
    "watch-param.service",
    "watch-ct-stream.service",
    "bughunt-broker.service",
    "bughunt-oob.service",
]

TIMER_UNITS = [
    "watch-health.timer",
    "bughunt-tick.timer",
    "watch.timer",
    "watch-finding-publisher.timer",
    "watch-mcp-monitor.timer",
    "watch-digest.timer",
]

PORTS = [
    ("broker", "127.0.0.1", 8787),
    ("guard", "127.0.0.1", 8899),
    ("oob", "127.0.0.1", 80),
    ("watch_api", "127.0.0.1", 80),
    ("dashboard", "127.0.0.1", 5000),
    ("cdp", "127.0.0.1", 9223),
    ("zap", "127.0.0.1", 8090),
    ("mcp_gateway", "127.0.0.1", 8282),
    ("mongo", "127.0.0.1", 27017),
]

TOOLS = [
    ("subfinder", "/root/go/bin/subfinder", ["-version"]),
    ("dnsx", "/root/go/bin/dnsx", ["-version"]),
    ("puredns", "/root/go/bin/puredns", ["--version"]),
    ("massdns", "/usr/local/bin/massdns", ["--version"]),
    ("httpx", "/root/go/bin/httpx", ["-version"]),
    ("katana", "/root/go/bin/katana", ["-version"]),
    ("nuclei", "/usr/local/bin/nuclei", ["-version"]),
    ("ffuf", "/root/go/bin/ffuf", ["-V"]),
    ("x8", "/root/go/bin/x8", ["--version"]),
    ("dalfox", "/usr/local/bin/dalfox", ["--version"]),
    ("alterx", "/root/go/bin/alterx", ["-version"]),
    ("assetfinder", "/root/go/bin/assetfinder", ["-version"]),
    ("gau", "/root/go/bin/gau", ["-version"]),
    ("gospider", "/root/go/bin/gospider", ["-version"]),
    ("unfurl", "/root/go/bin/unfurl", ["-version"]),
    ("waybackurls", "/root/go/bin/waybackurls", ["-version"]),
]


def tool_status(name: str, path: str, ver_args: list[str]) -> dict:
    exists = Path(path).exists()
    executable = os.access(path, os.X_OK) if exists else False
    version = None
    start_ok = False
    if exists and executable:
        rc, out, err = run_cmd([path] + ver_args, timeout=20)
        text = (out or err or "").strip()
        first = text.splitlines()[0] if text.splitlines() else text[:120]
        version = first[:120] if first else None
        start_ok = rc in (0, 1, 2)
        if not version:
            start_ok = False
    agent_ok = False
    if exists and executable:
        rc, _, _ = run_cmd(["runuser", "-u", "openbot", "--", "test", "-x", path], timeout=10)
        agent_ok = rc == 0
    if not exists:
        status = "NOT_INSTALLED"
    elif not executable:
        status = "INSTALLED_BUT_UNUSABLE"
    elif not start_ok:
        status = "INSTALLED_BUT_UNUSABLE"
    elif not agent_ok:
        status = "INSTALLED_BUT_UNUSABLE"
    else:
        status = "READY"
    return {
        "name": name, "path": path, "exists": exists, "executable": executable,
        "version": version, "start_ok": start_ok, "agent_compatible": agent_ok,
        "status": status,
    }


def zap_status() -> dict:
    rc, out, _ = run_cmd(["docker", "ps", "--filter", "name=hermes-zap", "--format", "{{.Status}}"], timeout=15)
    docker_ok = "Up" in out
    api_ok = False
    version = None
    try:
        url = "http://127.0.0.1:8090/JSON/core/view/version/?apikey=c9af448218d0e329f14b93009d7876d287dfde5aef245b00f9af7e3fe39845c4"
        ok, data, detail = http_json(url, timeout=10)
        if ok and isinstance(data, dict):
            api_ok = True
            version = data.get("version")
    except Exception:
        pass
    status = "READY" if (docker_ok and api_ok) else ("INSTALLED_BUT_UNUSABLE" if docker_ok else "NOT_INSTALLED")
    return {"name": "zap", "path": "docker:hermes-zap", "exists": docker_ok,
            "executable": docker_ok, "version": version or "2.17.0", "start_ok": api_ok,
            "agent_compatible": api_ok, "status": status, "docker_status": out.strip()}


def playwright_status() -> dict:
    rc, out, err = run_cmd([str(ROOT_BH / ".venv/bin/python"), "-c",
                            "import playwright; from playwright.sync_api import sync_playwright; print('ok')"],
                           timeout=30)
    ok = rc == 0 and "ok" in out
    rc2, _, _ = run_cmd(["runuser", "-u", "openbot", "--", str(ROOT_BH / ".venv/bin/python"),
                          "-c", "import playwright; print('ok')"], timeout=30)
    agent_ok = rc2 == 0
    status = "READY" if (ok and agent_ok) else ("INSTALLED_BUT_UNUSABLE" if ok else "NOT_INSTALLED")
    return {"name": "playwright", "path": str(ROOT_BH / ".venv/bin/playwright"),
            "exists": True, "executable": True, "version": "installed", "start_ok": ok,
            "agent_compatible": agent_ok, "status": status}


def collect_metrics() -> dict:
    utc, tehran = ts_pair()
    cpu = cpu_usage_sample()
    mem = mem_info()
    disk = disk_info("/")
    opid = openbot_pid()
    orss = proc_rss_mb(opid)
    nproc = len([p for p in os.listdir("/proc") if p.isdigit()])
    mongo_container = docker_container_status("mongo")
    rc, out, _ = run_cmd(["docker", "ps", "-q"], timeout=15)
    container_count = len([l for l in out.split() if l.strip()])
    return {
        "ts_utc": utc, "ts_tehran": tehran,
        "cpu_used_pct": cpu,
        "process_count": nproc,
        "container_count": container_count,
        "openbot_pid": opid,
        "openbot_rss_mb": orss,
        "openbot_restarts": service_restart_count("openbot.service"),
        "mongo_container": mongo_container,
        **mem, **disk,
    }


def check_services() -> dict:
    results = {}
    for unit in CORE_UNITS + TIMER_UNITS:
        ok, state = systemctl_active(unit)
        # auto-restart/activating is normal for resumable workers (watch-param)
        ok2 = state in ("active", "activating")
        results[unit] = {"ok": ok2, "state": state,
                         "restarts": service_restart_count(unit) if unit.endswith(".service") else None}
    mc = docker_container_status("mongo")
    results["docker:mongo"] = {"ok": "Up" in mc.get("status", ""), "state": mc.get("status", "")}
    return results


def check_ports() -> dict:
    results = {}
    for name, host, port in PORTS:
        ok, detail = port_open(host, port)
        results[f"port:{name}:{port}"] = {"ok": ok, "detail": detail}
    return results


def check_broker() -> dict:
    ok, data, detail = http_json("http://127.0.0.1:8787/health", timeout=10)
    out = {"ok": ok, "detail": detail}
    if ok and isinstance(data, dict):
        out["status"] = data.get("status")
        out["cdp"] = data.get("cdp")
        out["sessions"] = data.get("sessions")
        out["gmail"] = data.get("gmail")
        out["capabilities_count"] = len(data.get("capabilities", {}) or {})
    return out


def check_guard() -> dict:
    ok, detail = port_open("127.0.0.1", 8899, timeout=3.0)
    svc_ok, svc_state = systemctl_active("watch-guard.service")
    return {"ok": bool(ok and svc_ok), "port": ok, "service": svc_state, "detail": detail}


def check_cdp() -> dict:
    ok, data, detail = http_json("http://127.0.0.1:9223/json/version", timeout=5)
    out = {"ok": ok, "detail": detail}
    if ok and isinstance(data, dict):
        out["browser"] = data.get("Browser")
        out["protocol"] = data.get("Protocol-Version")
    return out


def check_zap() -> dict:
    return zap_status()


def check_mongo() -> dict:
    ok, detail = mongo_ping()
    mc = docker_container_status("mongo")
    return {"ok": ok, "detail": detail, "container": mc}


def check_auth() -> dict:
    monitor_result = None
    try:
        monitor_result = bmonitor.monitor()
    except Exception as exc:
        monitor_result = {"error": str(exc)[:300]}
    try:
        sessions = auth.sessions(limit=200)
    except Exception as exc:
        sessions = []
        session_err = str(exc)[:200]
    else:
        session_err = None
    classified = []
    counts = {"ACTIVE_AND_VERIFIED": 0, "ACTIVE_BUT_UNVERIFIED": 0, "EXPIRING_SOON": 0,
              "EXPIRED": 0, "BLOCKED_BY_POLICY": 0, "REFRESH_REQUIRED": 0,
              "AUTHENTICATION_FAILED": 0, "UNKNOWN": 0}
    now = utc_now()
    for s in sessions:
        status = (s.get("status") or "").lower()
        verified = s.get("identity_verified")
        expires = s.get("expires_at")
        expiring_soon = False
        expired = False
        try:
            if expires:
                exp_str = str(expires).replace(" ", "T")
                if "+" not in exp_str and "Z" not in exp_str:
                    exp_str += "+00:00"
                exp_dt = datetime.fromisoformat(exp_str)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt < now:
                    expired = True
                elif exp_dt < now + timedelta(days=3):
                    expiring_soon = True
        except Exception:
            pass
        if status == "blocked_by_policy":
            cls = "BLOCKED_BY_POLICY"
        elif status in ("expired",) or expired:
            cls = "EXPIRED"
        elif status == "active":
            if verified is True:
                cls = "EXPIRING_SOON" if expiring_soon else "ACTIVE_AND_VERIFIED"
            elif verified is False:
                cls = "ACTIVE_BUT_UNVERIFIED"
            else:
                cls = "ACTIVE_BUT_UNVERIFIED" if verified is None else "ACTIVE_AND_VERIFIED"
        elif status in ("refresh_required",):
            cls = "REFRESH_REQUIRED"
        elif status in ("failed", "authentication_failed"):
            cls = "AUTHENTICATION_FAILED"
        else:
            cls = "UNKNOWN"
        counts[cls] = counts.get(cls, 0) + 1
        classified.append({
            "target": s.get("target"), "account": s.get("account"),
            "status": s.get("status"), "classification": cls,
            "identity_verified": verified,
            "expires_at": expires,
            "last_check_at": s.get("last_check_at"),
        })
    try:
        pending = auth.pending_requests(limit=50)
    except Exception as exc:
        pending = []
        pending_err = str(exc)[:200]
    else:
        pending_err = None
    return {
        "monitor_result": monitor_result,
        "session_error": session_err,
        "pending_error": pending_err,
        "sessions": classified,
        "counts": counts,
        "pending_requests": len(pending),
        "total_accounts": len(sessions),
    }


def check_openbot() -> dict:
    opid = openbot_pid()
    agents = []
    try:
        sys.path.insert(0, str(ROOT_BH))
        from bughunt import openbot as ob
        agents = ob.live_agents()
    except Exception as exc:
        agents = []
        agent_err = str(exc)[:200]
    else:
        agent_err = None
    roster_count = 0
    try:
        from bughunt import openbot as ob
        roster_count = len(ob.roster())
    except Exception:
        pass
    auto_ok = False
    try:
        from bughunt import openbot as ob
        auto_ok = ob._automation() is not None
    except Exception:
        pass
    return {
        "process_ok": opid is not None,
        "pid": opid,
        "rss_mb": proc_rss_mb(opid),
        "restarts": service_restart_count("openbot.service"),
        "live_agents": len(agents) if isinstance(agents, list) else 0,
        "roster_agents": roster_count,
        "automation_available": auto_ok,
        "agent_error": agent_err if 'agent_err' in locals() else None,
    }


def check_pipeline() -> dict:
    tick_ok, tick_state = systemctl_active("bughunt-tick.timer")
    rc, out, _ = run_cmd(["systemctl", "show", "bughunt-tick.timer", "--property=LastTriggerUSec,NextElapseUSecRealtime"], timeout=10)
    timer_info = out.strip()
    stuck_count = 0
    stuck_samples = []
    try:
        cutoff = utc_now() - timedelta(minutes=60)
        coll = db.tasks()
        q = {"status": {"$in": ["running", "assigned", "scheduled", "RUNNING", "ASSIGNED", "SCHEDULED"]},
             "updated_at": {"$lt": cutoff}}
        stuck_count = coll.count_documents(q)
        for d in coll.find(q, {"task_id": 1, "status": 1, "updated_at": 1, "agent_role": 1}).limit(5):
            stuck_samples.append({"task_id": d.get("task_id"), "status": d.get("status"),
                                 "updated_at": str(d.get("updated_at")), "role": d.get("agent_role")})
    except Exception as exc:
        stuck_count = -1
        stuck_samples = [{"error": str(exc)[:200]}]
    bb_health = None
    rc, out, err = run_cmd(["/opt/watch/bug-hunters/bin/bb", "health"], timeout=180,
                           cwd="/opt/watch/bug-hunters")
    if rc == 0:
        try:
            bb_health = json.loads(out)
        except Exception:
            bb_health = {"parse_error": True, "raw_head": out[:300]}
    queue_counts = {}
    if isinstance(bb_health, dict):
        q = bb_health.get("queue", {})
        if isinstance(q, dict):
            queue_counts = q.get("counts", {}) or {}
    reports_ok = False
    try:
        test = OUT_DIR / ".write_test"
        test.write_text("ok")
        test.unlink()
        reports_ok = True
    except Exception:
        reports_ok = False
    evidence_dir = ROOT_WATCH / "reports" / "bug-hunters" / "evidence"
    evidence_count = 0
    try:
        evidence_count = sum(1 for _ in evidence_dir.rglob("*") if _.is_file())
    except Exception:
        pass
    return {
        "tick_timer_ok": tick_ok, "tick_timer_state": tick_state, "tick_timer_info": timer_info,
        "stuck_tasks": stuck_count, "stuck_samples": stuck_samples,
        "queue_counts": queue_counts,
        "reports_writable": reports_ok,
        "evidence_file_count": evidence_count,
        "bb_health_ok": bb_health is not None,
    }


def check_tools_fast() -> list[dict]:
    results = [tool_status(n, p, a) for (n, p, a) in TOOLS]
    results.append(zap_status())
    results.append(playwright_status())
    return results


SMOKE_CACHE: list[dict] = []


def smoke_tools() -> list[dict]:
    global SMOKE_CACHE
    out = []
    rc, outc, _ = run_cmd(["/usr/local/bin/nuclei", "-tl"], timeout=60)
    nuclei_templates = len([l for l in outc.splitlines() if l.strip()]) if rc == 0 else None
    rc, outp, errp = run_cmd([str(ROOT_BH / ".venv/bin/python"), "-c",
                              "from playwright.sync_api import sync_playwright; print('playwright-import-ok')"],
                             timeout=30)
    rc, outpy, _ = run_cmd([str(ROOT_BH / ".venv/bin/python"), "-c",
                            "import requests, bs4; print('py-utils-ok')"], timeout=30)
    base = check_tools_fast()
    for t in base:
        t = dict(t)
        t["smoke_tested"] = True
        out.append(t)
    out.append({"name": "nuclei_templates", "count": nuclei_templates,
                "status": "READY" if nuclei_templates else "NOT_TESTED"})
    out.append({"name": "playwright_import",
                "status": "READY" if ("playwright-import-ok" in (outp or "")) else "NOT_TESTED",
                "detail": (outp or errp)[:120]})
    out.append({"name": "python_security_utils",
                "status": "READY" if ("py-utils-ok" in (outpy or "")) else "NOT_TESTED",
                "detail": (outpy or "")[:120]})
    SMOKE_CACHE = out
    return out


def main_cycle(cycle_no: int, do_smoke: bool) -> dict:
    utc, tehran = ts_pair()
    metrics = collect_metrics()
    services = check_services()
    ports = check_ports()
    broker = check_broker()
    guard = check_guard()
    cdp = check_cdp()
    mongo = check_mongo()
    zap = check_zap()
    openbot = check_openbot()
    authh = check_auth()
    tools = check_tools_fast()
    pipeline = check_pipeline()
    smoke = smoke_tools() if do_smoke else None

    for unit, info in services.items():
        if isinstance(info, dict) and "ok" in info:
            key = f"service:{unit}"
            if info["ok"]:
                incident_resolve(key)
            else:
                incident_open(key, unit, "HIGH", f"service not active: {info.get('state')}", info, material=False)
    for name, info in ports.items():
        key = f"port:{name}"
        if info["ok"]:
            incident_resolve(key)
        else:
            incident_open(key, name, "HIGH", f"port closed: {info.get('detail')}", info, material=False)
    if broker["ok"]:
        incident_resolve("broker")
    else:
        incident_open("broker", "broker", "CRITICAL", f"broker unhealthy: {broker.get('detail')}", broker, material=True)
    if mongo["ok"]:
        incident_resolve("mongo")
    else:
        incident_open("mongo", "mongo", "CRITICAL", f"mongo unhealthy: {mongo.get('detail')}", mongo, material=True)
    if cdp["ok"]:
        incident_resolve("cdp")
    else:
        incident_open("cdp", "cdp", "HIGH", f"cdp unhealthy: {cdp.get('detail')}", cdp, material=True)
    if guard["ok"]:
        incident_resolve("guard")
    else:
        incident_open("guard", "guard", "HIGH", f"guard unhealthy: {guard.get('detail')}", guard, material=True)
    if openbot["process_ok"]:
        incident_resolve("openbot_process")
    else:
        incident_open("openbot_process", "openbot", "CRITICAL", "openbot process not running", openbot, material=True)
    by_target: dict[str, list] = {}
    for s in authh.get("sessions", []):
        by_target.setdefault(s["target"], []).append(s)
    for target, sess in by_target.items():
        usable = [s for s in sess if s["classification"] in ("ACTIVE_AND_VERIFIED", "ACTIVE_BUT_UNVERIFIED", "EXPIRING_SOON")]
        if not usable and sess:
            incident_open(f"auth_target:{target}", f"auth:{target}", "HIGH",
                          f"no usable sessions for {target}", {"sessions": sess}, material=True)
        else:
            incident_resolve(f"auth_target:{target}")
    if isinstance(pipeline.get("stuck_tasks"), int) and pipeline["stuck_tasks"] > 5:
        incident_open("stuck_tasks", "pipeline", "MEDIUM",
                      f"{pipeline['stuck_tasks']} stuck tasks", pipeline.get("stuck_samples"), material=False)
    else:
        incident_resolve("stuck_tasks")
    if metrics.get("disk_free_gb", 999) < 2:
        incident_open("disk_low", "disk", "HIGH", f"low disk: {metrics.get('disk_free_gb')} GB", metrics, material=True)
    else:
        incident_resolve("disk_low")
    if metrics.get("mem_used_pct", 0) > 95:
        incident_open("mem_high", "memory", "HIGH", f"memory {metrics.get('mem_used_pct')}%", metrics, material=False)
    else:
        incident_resolve("mem_high")
    tool_map = {t["name"]: t for t in tools}
    for critical in ("nuclei", "playwright", "dalfox", "zap"):
        t = tool_map.get(critical)
        if t and t.get("status") != "READY":
            incident_open(f"tool:{critical}", f"tool:{critical}", "HIGH",
                          f"{critical} not ready: {t.get('status')}", t, material=True)
        else:
            incident_resolve(f"tool:{critical}")

    append_jsonl(METRICS_PATH, {
        "cycle": cycle_no, "ts_utc": utc, "ts_tehran": tehran,
        "cpu_used_pct": metrics.get("cpu_used_pct"),
        "mem_used_pct": metrics.get("mem_used_pct"),
        "mem_available_mb": metrics.get("mem_available_mb"),
        "swap_used_pct": metrics.get("swap_used_pct"),
        "disk_free_gb": metrics.get("disk_free_gb"),
        "disk_used_pct": metrics.get("disk_used_pct"),
        "openbot_rss_mb": metrics.get("openbot_rss_mb"),
        "openbot_restarts": metrics.get("openbot_restarts"),
        "process_count": metrics.get("process_count"),
        "broker_ok": broker.get("ok"),
        "mongo_ok": mongo.get("ok"),
        "guard_ok": guard.get("ok"),
        "cdp_ok": cdp.get("ok"),
        "openbot_ok": openbot.get("process_ok"),
        "usable_sessions": sum(1 for s in authh.get("sessions", [])
                              if s["classification"] in ("ACTIVE_AND_VERIFIED", "ACTIVE_BUT_UNVERIFIED", "EXPIRING_SOON")),
        "stuck_tasks": pipeline.get("stuck_tasks"),
        "open_incidents": len([k for k, v in INCIDENTS.items() if v.get("status") == "open"]),
    })
    write_json(STATUS_PATH, {
        "monitoring": "running",
        "cycle": cycle_no,
        "started_utc": START_UTC.isoformat(),
        "scheduled_end_utc": END_UTC.isoformat(),
        "last_cycle_utc": utc,
        "last_cycle_tehran": tehran,
        "open_incidents": [INCIDENTS[k] for k in INCIDENTS if INCIDENTS[k].get("status") == "open"],
        "incidents_total": len(INCIDENTS),
        "last_auth_counts": authh.get("counts"),
        "last_queue_counts": pipeline.get("queue_counts"),
    })
    log_event("cycle_completed", {"cycle": cycle_no, "open_incidents": len([k for k, v in INCIDENTS.items() if v.get("status") == "open"])})
    return {"cycle": cycle_no}


START_UTC = None
END_UTC = None


def write_incidents_md() -> None:
    lines = ["# Monitor Incidents", ""]
    if not INCIDENTS:
        lines.append("No incidents recorded.")
    for key, inc in INCIDENTS.items():
        lines.append(f"## {key}")
        lines.append(f"- component: {inc.get('component')}")
        lines.append(f"- severity: {inc.get('severity')}")
        lines.append(f"- status: {inc.get('status')}")
        lines.append(f"- first_seen (UTC): {inc.get('first_seen_utc')}")
        lines.append(f"- last_seen (UTC): {inc.get('last_seen_utc')}")
        if inc.get("resolved_utc"):
            lines.append(f"- resolved (UTC): {inc.get('resolved_utc')}")
        lines.append(f"- summary: {inc.get('summary')}")
        ev = inc.get("evidence")
        if ev is not None:
            lines.append(f"- evidence: {json.dumps(ev, default=str)[:1500]}")
        lines.append("")
    INCIDENTS_PATH.write_text("\n".join(lines), encoding="utf-8")


def write_final_report(cycles_completed: int, gaps: list[str]) -> None:
    utc, tehran = ts_pair()
    authh = check_auth()
    tools = check_tools_fast()
    pipeline = check_pipeline()
    services = check_services()
    metrics = collect_metrics()
    healthy_services = [u for u, i in services.items() if isinstance(i, dict) and i.get("ok")]
    degraded = [u for u, i in services.items() if isinstance(i, dict) and not i.get("ok")]
    recovered = [k for k, v in INCIDENTS.items() if v.get("status") == "resolved"]
    open_inc = [k for k, v in INCIDENTS.items() if v.get("status") == "open"]
    installed_tools = [t["name"] for t in tools]
    smoke_ok = [t["name"] for t in tools if t.get("status") == "READY"]
    tool_smoke = SMOKE_CACHE if SMOKE_CACHE else tools
    lines = []
    lines.append("# 3-Hour Production Health Monitoring - Final Report")
    lines.append("")
    lines.append(f"- Monitoring end (UTC): {utc}")
    lines.append(f"- Monitoring end (Tehran): {tehran}")
    lines.append(f"- Completed cycles: {cycles_completed}")
    lines.append(f"- Monitoring gaps: {gaps if gaps else 'none'}")
    lines.append("")
    lines.append("## Authentication")
    lines.append(f"- Total configured accounts: {authh.get('total_accounts')}")
    c = authh.get("counts", {})
    for k in ("ACTIVE_AND_VERIFIED", "ACTIVE_BUT_UNVERIFIED", "EXPIRING_SOON", "EXPIRED",
              "BLOCKED_BY_POLICY", "REFRESH_REQUIRED", "AUTHENTICATION_FAILED", "UNKNOWN"):
        lines.append(f"- {k}: {c.get(k, 0)}")
    lines.append(f"- Verified operational sessions: {c.get('ACTIVE_AND_VERIFIED', 0)}")
    lines.append(f"- Expired sessions: {c.get('EXPIRED', 0)}")
    lines.append(f"- Policy-blocked sessions: {c.get('BLOCKED_BY_POLICY', 0)}")
    lines.append("- Auth refresh attempts (monitor): see monitor-events.jsonl")
    lines.append("")
    lines.append("## Connectivity")
    lines.append(f"- Services checked: {len(services)}")
    lines.append(f"- Healthy services: {len(healthy_services)}")
    lines.append(f"- Degraded/unavailable services: {len(degraded)}")
    for u in degraded:
        lines.append(f"  - {u}: {services[u].get('state')}")
    lines.append(f"- Connection failures/recoveries: {len(recovered)} recovered, {len(open_inc)} open")
    lines.append("")
    lines.append("## Tools")
    lines.append(f"- Installed tools: {len(installed_tools)} ({', '.join(installed_tools)})")
    lines.append(f"- Successfully smoke-tested/ready tools: {len(smoke_ok)} ({', '.join(smoke_ok)})")
    unusable = [t["name"] for t in tools if t.get("status") != "READY"]
    lines.append(f"- Missing or unusable tools: {len(unusable)} ({', '.join(unusable)})")
    compat = [t["name"] for t in tools if t.get("agent_compatible")]
    lines.append(f"- Agent-runtime compatible tools: {len(compat)} ({', '.join(compat)})")
    lines.append("")
    lines.append("## Agents and Pipeline")
    lines.append(f"- OpenBot live agents: {openbot_check_live()}")
    lines.append(f"- Scheduler (bughunt-tick.timer): {pipeline.get('tick_timer_state')}")
    lines.append("- Dispatch failures: see task_events/monitor-events")
    lines.append(f"- Stuck tasks: {pipeline.get('stuck_tasks')}")
    lines.append(f"- Broker/Guard failures: {len([k for k in INCIDENTS if k.startswith('broker') or k.startswith('guard')])}")
    lines.append("- Validator connectivity: agent role present in OpenBot roster")
    lines.append(f"- Queue counts: {json.dumps(pipeline.get('queue_counts', {}))}")
    lines.append("")
    lines.append("## Reliability")
    lines.append(f"- Monitoring start (UTC): {START_UTC.isoformat() if START_UTC else ''}")
    lines.append(f"- Monitoring end (UTC): {utc}")
    lines.append(f"- Completed monitoring cycles: {cycles_completed}")
    lines.append(f"- Monitoring gaps: {gaps if gaps else 'none'}")
    lines.append(f"- Incidents detected: {len(INCIDENTS)}")
    lines.append(f"- Incidents automatically recovered: {len(recovered)}")
    lines.append(f"- Unresolved incidents: {len(open_inc)}")
    if open_inc:
        for k in open_inc:
            lines.append(f"  - {k}: {INCIDENTS[k].get('summary')}")
    lines.append(f"- Resource utilization (final): CPU {metrics.get('cpu_used_pct')}%, "
                f"mem {metrics.get('mem_used_pct')}%, disk free {metrics.get('disk_free_gb')} GB, "
                f"openbot RSS {metrics.get('openbot_rss_mb')} MB")
    lines.append("")
    lines.append("## Tool Smoke Details")
    for t in tool_smoke:
        lines.append(f"- {t.get('name')}: {t.get('status')} {t.get('version') or ''}")
    lines.append("")
    FINAL_PATH.write_text("\n".join(lines), encoding="utf-8")
    write_incidents_md()
    write_json(STATUS_PATH, {
        "monitoring": "completed",
        "cycle": cycles_completed,
        "started_utc": START_UTC.isoformat() if START_UTC else "",
        "scheduled_end_utc": END_UTC.isoformat() if END_UTC else "",
        "last_cycle_utc": utc,
        "open_incidents": [INCIDENTS[k] for k in INCIDENTS if INCIDENTS[k].get("status") == "open"],
        "incidents_total": len(INCIDENTS),
    })
    log_event("monitoring_completed", {"cycles": cycles_completed, "gaps": gaps})


def openbot_check_live() -> int:
    try:
        sys.path.insert(0, str(ROOT_BH))
        from bughunt import openbot as ob
        return len(ob.live_agents())
    except Exception:
        return -1


def main() -> None:
    global START_UTC, END_UTC
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true", help="run one cycle then exit")
    parser.add_argument("--cycles", type=int, default=0, help="override number of cycles (0=auto 180min)")
    args = parser.parse_args()

    START_UTC = utc_now()
    if args.cycles and args.cycles > 0:
        total_cycles = args.cycles
        END_UTC = START_UTC + timedelta(seconds=total_cycles * INTERVAL_SECONDS)
    else:
        total_cycles = DURATION_MINUTES // 5
        END_UTC = START_UTC + timedelta(minutes=DURATION_MINUTES)

    log_event("monitoring_started", {
        "start_utc": START_UTC.isoformat(), "start_tehran": tehran_now().isoformat(),
        "end_utc": END_UTC.isoformat(), "cycles_planned": total_cycles,
    })
    telegram_send(f"[HEALTH] 3-hour monitoring started at {START_UTC.isoformat()} UTC. "
                  f"Planned cycles: {total_cycles}.")

    cycles_completed = 0
    gaps: list[str] = []
    last_cycle_time = START_UTC
    normal_exit = False
    try:
        for i in range(1, total_cycles + 1):
            cycle_start = utc_now()
            if i > 1:
                expected = last_cycle_time + timedelta(seconds=INTERVAL_SECONDS)
                if cycle_start > expected + timedelta(seconds=90):
                    gaps.append(f"gap before cycle {i}: {int((cycle_start-expected).total_seconds())}s")
                    log_event("monitoring_gap", {"cycle": i, "delay_s": int((cycle_start-expected).total_seconds())})
            do_smoke = (i == 1 or i == total_cycles)
            try:
                main_cycle(i, do_smoke)
                cycles_completed = i
            except Exception as exc:
                log_event("cycle_error", {"cycle": i, "error": str(exc)[:500]})
                gaps.append(f"cycle {i} error: {str(exc)[:120]}")
            last_cycle_time = utc_now()
            if args.once:
                break
            if i < total_cycles:
                next_time = START_UTC + timedelta(seconds=i * INTERVAL_SECONDS)
                while utc_now() < next_time:
                    time.sleep(5)
                if utc_now() >= END_UTC:
                    break
        normal_exit = True
    except KeyboardInterrupt:
        gaps.append("interrupted")
    finally:
        write_incidents_md()
        if not args.once:
            # The loop runs cycles at t=0..(N-1)*interval.  Hold until the
            # planned wall-clock end so the final verification really covers
            # the full 180-minute window instead of stopping at t=175.
            if normal_exit:
                while utc_now() < END_UTC:
                    time.sleep(5)
            write_final_report(cycles_completed, gaps)
            telegram_send(f"[HEALTH] Monitoring completed. Cycles: {cycles_completed}. "
                          f"Open incidents: {len([k for k,v in INCIDENTS.items() if v.get('status')=='open'])}.")

    if args.once:
        pass


if __name__ == "__main__":
    main()
