"""Bounded, evidence-first execution of the installed security tools.

This module is deliberately *not* another scheduler.  It is the adapter layer
that the existing ``bb`` CLI and the existing specialist tasks use to turn a
Watch-observed input into one real Dalfox, ZAP or Nuclei execution, and to make
the raw output consumable by the existing Target Intel / Coverage / Finding
pipeline.

Design rules:
* every run is bound to one program, host, endpoint and observed parameter;
* live Watch scope is re-checked immediately before dispatch;
* host cooldowns, coverage and duplicate execution are honoured;
* tools run with bounded workers, request rate, wall clock and payload budget;
* a tool error is a tool error, never a security negative;
* raw output is written under the reports evidence tree and indexed in Mongo.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import time
import uuid
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import (
    parse_qsl, urlencode, urlparse, urlsplit, urlunsplit,
)

from . import auth, config, coverage, db, intel, run_budget, testmode

TOOLS = {
    "dalfox": {"binary": "/usr/local/bin/dalfox", "version_cmd": ["--version"]},
    "nuclei": {"binary": "/usr/local/bin/nuclei", "version_cmd": ["-version"]},
    "zap": {"api": "http://127.0.0.1:8090", "version": "2.17.0",
            "mcp": "http://127.0.0.1:8282/mcp"},
    "x8": {"binary": "/root/go/bin/x8", "version_cmd": ["--version"]},
    "katana": {"binary": "/root/go/bin/katana", "version_cmd": ["-version"]},
}

ZAP_KEY_FILE = Path("/opt/watch/mcp/zap-mcp.env")

# Paths that can never become a useful input surface for this pilot (or are
# prohibited by program rules).  This is a filter, not a scope decision.
STATIC_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|"
    r"pdf|zip|gz|tar|tgz|rar|7z|exe|dmg|apk|jar|war|bin|iso|txt|xml|csv|cssx|less|sass|scss)$", re.I)
AUTH_RE = re.compile(
    r"(?:^|/)(?:login|logout|signin|sign-in|signup|sign-up|register|auth|oauth2?|"
    r"saml2?|sso|authorize|token|password|reset|verify|otp|mfa|2fa|pwd|newsession|requestaccess|"
    r"userhome|user-home|accountchooser|account-chooser)(?:/|$|\.|_)",
    re.I)
TRACKER_RE = re.compile(
    r"(?:^|/)(?:signals?|beacon|telemetry|analytics|tracking|track|collect|"
    r"pixel|impression|_incapsula|cdn-cgi|beacon\.min)(?:/|$|\.|_)", re.I)
DYNAMIC_HINT_RE = re.compile(
    r"(?:search|catalog|product|item|detail|query|filter|sort|page|list|offer|"
    r"inventory|article|news|event|shop|store|order|report|download|export|"
    r"preview|view|find|lookup|suggest|api|graphql|petition|form|apply|"
    r"account|profile|invoice|quote|cart|checkout|price|quantity|document|doc|"
    r"file|media|image|redirect|url|link|host|domain|lang|locale|theme|template)",
    re.I)
MARKER_RE = re.compile(r"(?:WATCHXSS|STAGE\d*XSS|OOB-|ssrf-T-|bbx7marker|"
                       r"WATCHINTERACTIVE|interactive_marker)", re.I)
# A URL retained after an earlier quote/payload probe is not a benign baseline.
# Scanning it repeats a mutated input and hides the real parameter value.
PRIOR_PROBE_RE = re.compile(
    r"(?:%27|%22|%3c|%3e|%00|%0d|%0a|\\x27|\\x22)", re.I)

# Parameters that are cache-busters, analytics IDs or framework noise.
JUNK_PARAM_RE = re.compile(
    r"^(?:v|ver|version|_|cb|cachebust|ts|t|_t|timestamp|rand|random|"
    r"_ga|_gl|gclid|fbclid|msclkid|utm_\w+|ref|referrer|source|"
    r"PHPSESSID|JSESSIONID|ASP\.NET_SessionId|sessionid|sid|"
    r"__cf_chl_\w+|incap_ses_\w+|visid_incap_\w+|SWJIYLWA|SWUDNSAI|"
    r"cip|cinfo|cts|cb|incident_id|edet|p4ssw0rD|pwd|passwd|password|"
    r"session_hint|iss|SAMLRequest|SAMLResponse|RelayState|access_token|"
    r"id_token|refresh_token|jwt|nonce)$",
    re.I)
WEAK_PARAM_RE = re.compile(
    r"^(?:lang|locale|hl|zlang|ui|theme|template|style|format|fmt|output|"
    r"view|mode|type|page|sort|order|dir|limit|offset|start|count|size|"
    r"callback|jsonp|width|wid|height|hei|qlt|quality|revision|includeBom|"
    r"touch-point|include|extended|length|plain)$", re.I)
STRONG_PARAM_RE = re.compile(
    r"(?:url|uri|link|redirect|next|return|callback|host|domain|file|path|"
    r"doc|name|q|query|search|term|keyword|filter|id|uuid|product|item|"
    r"user|account|email|message|comment|title|body|data|input|value|param|"
    r"target|dest|destination|source|src|ref|template|theme|lang)", re.I)


def _now() -> str:
    return db.iso()


def _tool_uid() -> str:
    return f"TR-{db.utcnow():%Y%m%d}-{uuid.uuid4().hex[:8]}"


def _evidence_dir(run_id: str) -> Path:
    root = config.REPORTS / "evidence" / "tool-runs"
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o2770)
        if os.geteuid() == 0:
            os.chown(root, 0, auth_openbot_gid())
    except OSError:
        pass
    path = root / run_id
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o2770)
        if os.geteuid() == 0:
            os.chown(path, 0, auth_openbot_gid())
    except OSError:
        pass
    return path


def auth_openbot_gid() -> int:
    try:
        import grp
        return grp.getgrnam("openbot").gr_gid
    except (KeyError, ImportError):
        return -1


def _write_evidence(path: Path, text: str) -> str:
    path.write_text(text, encoding="utf-8", errors="replace")
    try:
        os.chmod(path, 0o640)
        if os.geteuid() == 0:
            os.chown(path, 0, auth_openbot_gid())
    except OSError:
        pass
    return str(path)


def _run_as_openbot(cmd: list[str], *, timeout: int, cwd: str | None = None,
                    stdin: str | None = None) -> subprocess.CompletedProcess:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin:/root/go/bin",
        "HOME": "/var/lib/openbot",
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
    }
    if os.geteuid() == 0:
        return subprocess.run(
            ["sudo", "-n", "-u", "openbot", "-H", "env", *[f"{k}={v}" for k, v in env.items()],
             *cmd],
            capture_output=True, text=True, timeout=timeout, cwd=cwd, input=stdin)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          cwd=cwd, input=stdin, env={**os.environ, **env})


# ---------------------------------------------------------------------------
# Readiness audit
# ---------------------------------------------------------------------------

def _version(binary: str, args: list[str], as_openbot: bool = True) -> dict[str, Any]:
    try:
        present = Path(binary).exists()
    except OSError as exc:
        return {"path": binary, "present": False,
                "error": f"{type(exc).__name__}: service user cannot inspect binary"}
    if not present:
        return {"path": binary, "present": False, "error": "not installed"}
    try:
        if as_openbot:
            proc = _run_as_openbot([binary, *args], timeout=15)
        else:
            proc = subprocess.run([binary, *args], capture_output=True, text=True,
                                  timeout=15)
        text = (proc.stdout or proc.stderr or "").strip()
        return {"path": binary, "present": True,
                "executable": proc.returncode == 0,
                "returncode": proc.returncode,
                "version": text.splitlines()[0][:160] if text else "",
                "error": None if proc.returncode == 0 else text[-400:]}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"path": binary, "present": True, "executable": False,
                "error": f"{type(exc).__name__}: {exc}"}


def _zap_key() -> str:
    try:
        for line in ZAP_KEY_FILE.read_text().splitlines():
            if line.startswith("ZAP_API_KEY="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return os.environ.get("ZAP_API_KEY", "")


def _openbot_mcp_key(server: str = "zap-watch") -> str:
    """Read the OpenBot MCP Authorization value for a status handshake.

    The value is never returned in reports or evidence.  This is the same
    credential OpenBot already gives the agent when it calls the MCP server;
    the helper only checks that the *gateway* path is usable.
    """
    import sqlite3
    path = os.environ.get(
        "OPENBOT_DB",
        "/var/lib/openbot/.config/OpenBot/openbot.db")
    if not os.path.exists(path):
        return ""
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        row = con.execute(
            "select headers_json from projection_mcp_servers where name=?",
            (server,)).fetchone()
        con.close()
        if not row:
            return ""
        for header in json.loads(row[0] or "[]"):
            if str(header.get("key") or "").lower() == "authorization":
                return str(header.get("value") or "")
    except (sqlite3.Error, ValueError, TypeError):
        return ""
    return ""


def _mcp_call(payload: dict[str, Any], *, key: str, timeout: int = 15) -> dict[str, Any]:
    import urllib.request
    req = urllib.request.Request(
        TOOLS["zap"]["mcp"], data=json.dumps(payload).encode(),
        method="POST",
        headers={"Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream",
                 "Authorization": key})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        body = response.read().decode("utf-8", "replace")
    # Streamable HTTP may return an SSE frame; prefer the last data line.
    if body.startswith("event:") or "\ndata:" in body:
        body = next((line[5:].strip() for line in body.splitlines()
                     if line.startswith("data:")), body)
    return json.loads(body or "{}")


def zap_mcp_status() -> dict[str, Any]:
    """Prove the real ZAP MCP transport, not only that a port is listening."""
    key = _openbot_mcp_key()
    out: dict[str, Any] = {
        "at": _now(), "url": TOOLS["zap"]["mcp"],
        "key_available": bool(key), "initialized": False,
        "tools": 0, "server": None, "error": None,
    }
    if not key:
        out["error"] = "OpenBot MCP Authorization value is not readable"
        return out
    try:
        init = _mcp_call(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "watch-tool-audit",
                                       "version": "1"}}}, key=key)
        out["initialized"] = bool(init.get("result"))
        out["server"] = (init.get("result") or {}).get("serverInfo")
        tools = _mcp_call(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
             "params": {}}, key=key)
        names = [row.get("name") for row in
                 (tools.get("result") or {}).get("tools") or [] if row.get("name")]
        out["tools"] = len(names)
        out["tool_names"] = names
        out["supports_observed_request_import"] = any(
            name in {"zap_send_request", "zap_import_har", "zap_import_urls", "zap_import_observed_request"}
            for name in names)
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    return out


def _zap(path: str, params: dict[str, Any] | None = None, *,
          timeout: int = 30) -> dict[str, Any]:
    import urllib.parse
    import urllib.request
    data = dict(params or {})
    data["apikey"] = _zap_key()
    url = f"{TOOLS['zap']['api']}{path}?{urllib.parse.urlencode(data)}"
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace") or "{}")


def tool_quality() -> dict[str, Any]:
    """Task-binding and refusal-quality telemetry for the tool adapter."""
    runs = db.db()["tool_runs"]
    total = runs.count_documents({})
    bound = runs.count_documents({"task_id": {"$nin": [None, ""]}})
    archived = runs.count_documents({"archived": True})
    active_total = total - archived
    active_bound = runs.count_documents({
        "task_id": {"$nin": [None, ""]}, "archived": {"$ne": True}})
    statuses = Counter(row.get("status") for row in
                       runs.find({}, {"status": 1}))
    preflight = sum(statuses.get(name, 0) for name in (
        "INVALID_MARKER", "ENDPOINT_NOT_VERIFIED", "TASK_BINDING_REQUIRED",
        "TOOL_DISABLED", "BLOCKED_TRANSPORT"))
    last = runs.find_one({}, {"started_at": 1, "run_id": 1},
                         sort=[("_id", -1)]) or {}
    def rate(value: int) -> float:
        return round((100.0 * value / total), 1) if total else 0.0
    return {
        "total_runs": total,
        "task_bound_runs": bound,
        "unbound_runs": total - bound,
        "bound_tool_run_rate": rate(bound),
        "active_runs": active_total,
        "active_bound_runs": active_bound,
        "active_bound_tool_run_rate": (
            round(100.0 * active_bound / active_total, 1) if active_total else 0.0),
        "archived_unbound_runs": archived,
        "invalid_marker_runs": statuses.get("INVALID_MARKER", 0),
        "invalid_marker_rate": rate(statuses.get("INVALID_MARKER", 0)),
        "tool_error_runs": statuses.get("TOOL_ERROR", 0),
        "tool_error_rate": rate(statuses.get("TOOL_ERROR", 0)),
        "preflight_rejections": preflight,
        "last_run_at": (str(last.get("started_at"))
                        if last.get("started_at") else None),
        "last_run_id": last.get("run_id"),
        "statuses": dict(sorted(statuses.items())),
    }


def archive_unbound(*, apply: bool = False) -> dict[str, Any]:
    """Audit historical unbound tool runs without deleting their evidence.

    Runs explicitly linked to a handoff Task are marked linked but never count
    as Task coverage.  Unlinked pilot/legacy runs are archived.  Nothing is
    removed; the evidence tree and the original run record remain audit-able.
    """
    runs = db.db()["tool_runs"]
    query = {"task_id": {"$in": [None, ""]}}
    rows = list(runs.find(query, {"_id": 0, "run_id": 1, "handoff_task_id": 1,
                                  "archived": 1, "linked_task_id": 1}))
    linked = [row for row in rows if row.get("handoff_task_id")]
    archived = [row for row in rows if not row.get("handoff_task_id")]
    if apply:
        now = _now()
        for row in linked:
            runs.update_one(
                {"run_id": row["run_id"]},
                {"$set": {"linked_task_id": row["handoff_task_id"],
                          "legacy_unbound": True, "coverage_eligible": False,
                          "archived_at": now}})
        if archived:
            runs.update_many(
                {"run_id": {"$in": [row["run_id"] for row in archived]}},
                {"$set": {"archived": True,
                          "archive_reason": "unbound_pilot_legacy",
                          "coverage_eligible": False,
                          "archived_at": now}})
    return {"apply": bool(apply), "scanned": len(rows),
            "linked_to_handoff": len(linked),
            "archived": len(archived),
            "already_linked": sum(1 for row in linked if row.get("linked_task_id")),
            "note": ("Linked runs are retained for provenance but never count as "
                     "Task-bound coverage." if linked else "No handoff-linked runs.")}


def audit() -> dict[str, Any]:
    """Actual installed tools, service-user execution and integration state."""
    out: dict[str, Any] = {"at": _now(), "tools": {}}
    for name in ("dalfox", "nuclei"):
        out["tools"][name] = _version(TOOLS[name]["binary"], TOOLS[name]["version_cmd"])
        out["tools"][name]["broker"] = "mcp-gateway/stdio-guard" if name == "dalfox" else "agent-task"
        out["tools"][name]["evidence"] = "tool_runs + evidence/tool-runs"
    try:
        version = _zap("/JSON/core/view/version/").get("version")
        out["tools"]["zap"] = {
            "present": True, "api": TOOLS["zap"]["api"], "version": version,
            "key_configured": bool(_zap_key()),
            "broker": "zap-mcp-gateway 127.0.0.1:8282",
            "evidence": "ZAP history + tool_runs + evidence/tool-runs",
        }
    except Exception as exc:
        # The service user cannot read the root-only ZAP API key.  Agents use
        # the authenticated MCP gateway instead; report that real path rather
        # than claiming ZAP is absent because the direct API refused them.
        gateway = ("127.0.0.1", 8282)
        try:
            socket.create_connection(gateway, timeout=2).close()
            out["tools"]["zap"] = {
                "present": True, "api": "http://127.0.0.1:8282 (MCP)",
                "version": "gateway", "key_configured": None,
                "direct_api_error": f"{type(exc).__name__}: {exc}",
                "broker": "zap-mcp-gateway 127.0.0.1:8282",
                "evidence": "ZAP history + tool_runs + evidence/tool-runs",
            }
        except OSError:
            out["tools"]["zap"] = {"present": False,
                                   "error": f"{type(exc).__name__}: {exc}"}
    # Prove the actual MCP handshake when the OpenBot MCP credential is
    # readable.  This catches the previous failure mode: a listening port with
    # a disconnected inner bridge returning RemoteDisconnected on tools/call.
    out["tools"]["zap_mcp"] = zap_mcp_status()
    for name in ("x8", "katana"):
        info = _version(TOOLS[name]["binary"], TOOLS[name]["version_cmd"])
        # These are Watch heavy-lane tools owned by root; the service user
        # cannot execute them.  Record the concrete blocker and point to the
        # recon evidence that is already usable.
        info["service_user_executable"] = False
        info["blocker"] = ("binary lives under /root/go/bin; Watch heavy lane runs "
                           "it as root. Use `bb intel recon` for its outputs.")
        info["recon_view"] = "bb intel recon --program <p> --host <h>"
        out["tools"][name] = info
    out["recon_sources"] = {
        "katana_urls": db.watch()["urls"].count_documents(
            {"sources": "katana"}),
        "x8_checked_endpoints": db.watch()["endpoints"].count_documents(
            {"x8_checked": True}),
        "browser_intel": db.target_intel().count_documents(
            {"discovery_source": "browser.capture"}),
    }
    out["policy"] = {
        "task_binding_required": config.get("BUGHUNT_TOOL_REQUIRE_TASK", "1") != "0",
        "zap_active": ("enabled" if config.get("BUGHUNT_ALLOW_ZAP_ACTIVE", "0") == "1"
                       else "disabled_unmetered"),
        "pre_scan_url_hygiene": True,
        "endpoint_verification_required": True,
        "metered_scanner_transport": bool(_metered_scanner_proxy()),
        "scanner_transport_note": (
            "configure BUGHUNT_METERED_SCANNER_PROXY to enable Task-bound "
            "dalfox/nuclei; otherwise the adapter fails closed"
            if not _metered_scanner_proxy() else "metered transport configured"),
    }
    out["quality"] = tool_quality()
    proxy = _metered_scanner_proxy()
    reachable = False
    if proxy:
        try:
            parsed = urlsplit(proxy)
            socket.create_connection((parsed.hostname or "", parsed.port or 80),
                                     timeout=2).close()
            reachable = True
        except OSError:
            reachable = False
    out["transport"] = {"metered_scanner_proxy": proxy or None,
                        "reachable": reachable}
    out["limits"] = {
        "workers": 2, "dalfox_rate_limit": 5,
        "dalfox_max_payloads_per_param": 12, "dalfox_scan_timeout": 60,
        "nuclei_rate_limit": 5, "nuclei_concurrency": 5,
        "nuclei_max_time": 90, "zap_active_max_seconds": 60,
        "per_host_endpoints": 2, "pilot_target": 100,
        "zap_active": "disabled" if config.get("BUGHUNT_ALLOW_ZAP_ACTIVE", "0") != "1" else "enabled",
    }
    from . import lab_scope
    if lab_scope.enabled():
        out["limits"] = {
            "execution_context": lab_scope.CONTEXT,
            "hunting_workers": 1,
            "total_http_requests_per_task": lab_scope.TOTAL_REQUEST_BUDGET,
            "browser_requests_per_capture": 60,
            "dalfox_rate_limit": 1, "dalfox_workers": 1,
            "dalfox_scan_timeout_seconds": 15,
            "dalfox_payloads_per_parameter": 4,
            "nuclei_rate_limit": 1, "nuclei_concurrency": 1,
            "nuclei_max_time_seconds": 15, "nuclei_redirects": False,
            "zap_passive_requests": 1, "zap_active_scan": "disabled",
        }
    out["storage"] = {
        "tool_runs": db.db()["tool_runs"].count_documents({}),
        "evidence_root": str(config.REPORTS / "evidence" / "tool-runs"),
    }
    return out


# ---------------------------------------------------------------------------
# Candidate supply
# ---------------------------------------------------------------------------

def _host_http(program: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in db.watch()["http"].find(
            {"program_name": program, "status_code": {"$in": [200, 400, 500]}},
            {"subdomain": 1, "status_code": 1, "content_type": 1, "tech": 1,
             "headers": 1, "title": 1}):
        out[(row.get("subdomain") or "").lower()] = row
    return out


def _good_param(name: str) -> bool:
    name = str(name or "").strip()
    if not name or len(name) > 60:
        return False
    if not re.match(r"^[A-Za-z][A-Za-z0-9_.\[\]-]{0,59}$", name):
        return False
    if name.lower().startswith("amp;"):
        return False
    return not JUNK_PARAM_RE.match(name)


def _path_ok(path: str) -> bool:
    low = (path or "/").lower()
    if STATIC_RE.search(low) or AUTH_RE.search(low) or TRACKER_RE.search(low):
        return False
    if low.startswith(("/static/", "/assets/", "/images/", "/fonts/", "/css/",
                       "/js/", "/media/", "/_next/", "/_nuxt/")):
        return False
    if any(x in low for x in ("/wp-content/", "/wp-includes/", "/sites/default/",
                              "/core/themes/", "/modules/system/",
                              "/errorpages/", "errorpage", "exceptionerror",
                              "/admin/", "/console/", "/manage/",
                              "/is/image/", "adobestock", "thumbnail", "/logo",
                              "sprite", "/icon", "/banner", "redirectsso",
                              "sign-in", "signin", ".js.html", ".css.html",
                              "atl.site", "/global/style/", "/styles/")):
        return False
    if re.search(r"(?:^|/)(?:404|500|error|exception|not[-_]?found)(?:/|$|\.)", low):
        return False
    return True


def _content_type_ok(content_type: str) -> bool:
    ct = (content_type or "").lower()
    if not ct:
        return True
    if any(x in ct for x in ("image/", "font/", "audio/", "video/",
                             "text/css", "javascript", "octet-stream")):
        return False
    return any(x in ct for x in ("html", "json", "text/plain", "xml",
                                 "x-www-form-urlencoded", "graphql"))


def _quality(surface: dict[str, Any]) -> int:
    score = 30
    path = surface.get("path") or "/"
    params = surface.get("params") or []
    host_info = surface.get("host_info") or {}
    ct = str(surface.get("content_type") or host_info.get("content_type") or "").lower()
    if DYNAMIC_HINT_RE.search(path):
        score += 25
    if any(STRONG_PARAM_RE.search(p) for p in params):
        score += 20
    if any(not WEAK_PARAM_RE.match(p) for p in params):
        score += 10
    if "html" in ct:
        score += 10
    if "json" in ct:
        score += 12
    if int(host_info.get("status_code") or 0) == 200:
        score += 5
    if surface.get("source") == "verified_intel":
        score += 20
    if surface.get("source") == "browser":
        score += 25
    if len(params) > 6:
        score -= 10
    return max(0, min(100, score))


def _surface_key(surface: dict[str, Any]) -> tuple[str, str, str]:
    return (surface.get("program") or "", (surface.get("host") or "").lower(),
            coverage.normalize_path(surface.get("path") or "/"))


def _from_intel(program: str) -> list[dict[str, Any]]:
    out = []
    query = {
        "program": program,
        "observation_level": "http_verified",
        "endpoint_valid": {"$ne": False},
        "waf_blocked": {"$ne": True},
        "authentication_required": {"$ne": True},
        "observed_status": {"$in": [200, 400, 500]},
        "$or": [{"observed_parameters.0": {"$exists": True}},
                {"observed_body_parameters.0": {"$exists": True}}],
    }
    for record in db.target_intel().find(query).sort(
            [("confidence_score", -1), ("last_observed", -1)]).limit(400):
        host = (record.get("host") or "").lower()
        path = record.get("normalized_endpoint") or "/"
        params = [p for p in (record.get("observed_parameters") or [])
                  if _good_param(p)]
        body = [p for p in (record.get("observed_body_parameters") or [])
                if _good_param(p)]
        if not path or not _path_ok(path):
            continue
        if MARKER_RE.search(record.get("endpoint") or "") or PRIOR_PROBE_RE.search(record.get("endpoint") or ""):
            continue
        if record.get("method") not in (None, "GET", "HEAD") and not body:
            continue
        out.append({
            "program": program, "host": host, "path": path,
            "endpoint": record.get("endpoint") or f"https://{host}{path}",
            "method": str(record.get("method") or "GET").upper(),
            "params": params, "body_params": body,
            "content_type": record.get("content_type") or "",
            "known_functionality": record.get("known_functionality") or "",
            "source": "verified_intel", "intel": record,
            "has_request_evidence": bool(record.get("observed_request_parameters")),
        })
    return out


def _from_watch_urls(program: str) -> list[dict[str, Any]]:
    """Observed crawl/browser URLs with real query-parameter names."""
    out = []
    for row in db.watch()["urls"].find(
            {"program_name": program, "params": {"$type": "array", "$ne": []}},
            {"url": 1, "params": 1, "sources": 1, "subdomain": 1, "last_update": 1}
            ).sort("last_update", -1).limit(30000):
        url = row.get("url") or ""
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        if not host or not _path_ok(parsed.path or "/"):
            continue
        qs = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params = [p for p in (row.get("params") or []) if p in qs and _good_param(p)]
        if not params:
            continue
        if MARKER_RE.search(url) or PRIOR_PROBE_RE.search(url):
            continue
        out.append({
            "program": program, "host": host, "path": parsed.path or "/",
            "endpoint": url, "method": "GET", "params": params,
            "body_params": [], "content_type": "",
            "known_functionality": "", "source": "urls",
            "sources": row.get("sources") or [],
        })
    return out


def _from_crawl_endpoints(program: str) -> list[dict[str, Any]]:
    out = []
    for ep in db.watch()["endpoints"].find(
            {"program_name": program,
             "params_from_crawl": {"$type": "array", "$ne": []}},
            {"subdomain": 1, "path": 1, "params": 1, "params_from_crawl": 1,
             "example_url": 1, "hit_count": 1}).sort("hit_count", -1).limit(20000):
        host = (ep.get("subdomain") or "").lower()
        path = ep.get("path") or "/"
        if not host or not _path_ok(path):
            continue
        if MARKER_RE.search(ep.get("example_url") or "") or PRIOR_PROBE_RE.search(ep.get("example_url") or ""):
            continue
        params = [p for p in (ep.get("params_from_crawl") or [])
                  if _good_param(p)]
        if not params:
            continue
        out.append({
            "program": program, "host": host, "path": path,
            "endpoint": ep.get("example_url") or f"https://{host}{path}",
            "method": "GET", "params": params, "body_params": [],
            "content_type": "", "known_functionality": "",
            "source": "endpoints", "hit_count": ep.get("hit_count") or 0,
        })
    return out


def select_surfaces(programs: Iterable[str] | None = None, *,
                    limit: int = 100, per_host: int = 2,
                    include_unverified: bool = False) -> dict[str, Any]:
    """Rank real Watch surfaces, keeping discovery and test eligibility apart."""
    names = list(programs or db.program_names())
    covered = {}
    existing = {}
    for program in names:
        covered[program] = coverage.snapshot(program)
        existing[program] = {
            (row.get("asset") or "", coverage.normalize_path(row.get("endpoint") or "/"))
            for row in db.tasks().find(
                {"program_name": program,
                 "status": {"$in": ["queued", "assigned", "running", "completed",
                                     "needs_review", "blocked_waf", "blocked_rate_limit"]}},
                {"asset": 1, "endpoint": 1}).limit(5000)
        }
    surfaces: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    stats = Counter()
    scope_cache: dict[tuple[str, str], bool] = {}
    cooldown_cache: dict[tuple[str, str], Any] = {}
    for program in names:
        info = _host_http(program)
        pool = _from_intel(program) + _from_watch_urls(program) + _from_crawl_endpoints(program)
        for surface in pool:
            host = surface["host"]
            scope_key = (program, host)
            if scope_key not in scope_cache:
                scope_cache[scope_key] = auth.host_in_program_scope(program, host)
            if not scope_cache[scope_key]:
                stats["out_of_scope"] += 1
                continue
            if scope_key not in cooldown_cache:
                cooldown_cache[scope_key] = coverage.host_blocked(program, host)
            if cooldown_cache[scope_key]:
                stats["host_cooldown"] += 1
                continue
            surface["host_info"] = info.get(host, {})
            if not surface.get("content_type"):
                surface["content_type"] = (surface["host_info"].get("content_type") or "")
            if not _content_type_ok(surface.get("content_type") or ""):
                stats["static_or_binary_content"] += 1
                continue
            if not (surface.get("params") or surface.get("body_params")):
                stats["no_observed_input"] += 1
                continue
            key = (program, host, coverage.normalize_path(surface["path"]), "")
            if key in seen:
                stats["duplicate"] += 1
                continue
            seen.add(key)
            if (host, coverage.normalize_path(surface["path"])) in existing[program]:
                # Already has a terminal task for this exact path; a different
                # parameter set can still be a distinct input surface.
                stats["already_tasked_path"] += 1
            surface["priority"] = _quality(surface)
            surfaces.append(surface)
    # Prefer verified request/response evidence, then dynamic high-value paths.
    surfaces.sort(key=lambda s: (
        1 if s.get("source") == "verified_intel" else 0,
        1 if s.get("has_request_evidence") else 0,
        int(s.get("priority") or 0),
    ), reverse=True)
    picked: list[dict[str, Any]] = []
    host_count: Counter[str] = Counter()
    program_count: Counter[str] = Counter()
    program_cap = max(10, limit // max(1, len(names)) + 15)
    for surface in surfaces:
        if len(picked) >= limit:
            break
        host = surface["host"]
        program = surface["program"]
        if host_count[host] >= per_host:
            stats["per_host_cap"] += 1
            continue
        if program_count[program] >= program_cap:
            stats["per_program_cap"] += 1
            continue
        host_count[host] += 1
        program_count[program] += 1
        picked.append(surface)
    return {"at": _now(), "programs": names, "candidates": picked,
            "counts": dict(program_count), "stats": dict(stats),
            "pool_size": len(surfaces)}


def verify_surface(surface: dict[str, Any], *, task_id: str = "") -> dict[str, Any]:
    """One bounded read-only baseline through the existing observation path."""
    program = surface.get("program") or ""
    host = surface.get("host") or ""
    url = surface.get("endpoint") or ""
    if not auth.host_in_program_scope(program, host):
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "live scope check failed"}
    result = intel.observe_http(
        program, host, url, method=surface.get("method") or "GET",
        role="discovery", max_requests=2, capture_excerpt=True,
        task_id=task_id)
    return result


def _safe_url(url: str) -> str:
    """Keep the exact observed request shape; only strip markers."""
    return url


# A scanner URL must be a real observed endpoint, not an already-mutated test
# URL or a JavaScript expression captured from a page bundle.  The old pilot
# spent 119 requests on a URL that still carried WATCHXSS579, and another scan
# targeted a literal `" + getProductType...() + "` string.
JS_EXPR_RE = re.compile(
    r"""["']\s*\+\s*[A-Za-z_$][\w.$\[\]]*\s*\+""")
MALFORMED_URL_RE = re.compile(
    r"(?:%5[cC]%22|\\x22|\\u0022|%22%20data-|javascript:)", re.I)


def _preflight_surface(surface: dict[str, Any], *, tool: str,
                       task_id: str = "", pilot_id: str = "",
                       verified_override: bool = False) -> dict[str, Any] | None:
    """Refuse an unsafe/unbound/unverified scanner launch before any request.

    Returns a recorded zero-request refusal, or ``None`` when the surface is
    admissible.  The checks are deliberately before ``run_budget`` and before
    the binary starts so a rejection cannot consume a target request.
    """
    program = str(surface.get("program") or "")
    host = str(surface.get("host") or "")
    url = str(surface.get("endpoint") or "")
    run_id = _tool_uid()
    is_test = bool(surface.get("test_mode") or
                   testmode.is_test_target(url, program=program))
    if MARKER_RE.search(url) or PRIOR_PROBE_RE.search(url) or JS_EXPR_RE.search(url) or MALFORMED_URL_RE.search(url):
        return _blocked_scanner_run(
            run_id, tool, surface, task_id,
            "pre_scan_url_hygiene: URL contains a prior test marker, a "
            "JavaScript expression, or a malformed encoded fragment",
            status="INVALID_MARKER")
    if (not task_id and not pilot_id and not is_test and
            config.get("BUGHUNT_TOOL_REQUIRE_TASK", "1") != "0"):
        return _blocked_scanner_run(
            run_id, tool, surface, task_id,
            "task_binding_required: run bb tool exec with --task-id",
            status="TASK_BINDING_REQUIRED")
    if tool not in {"dalfox", "nuclei"} or is_test or verified_override:
        return None
    record = surface.get("intel") or intel.get(
        program, host, urlparse(url).path or "/",
        str(surface.get("method") or "GET")) or {}
    status = record.get("final_status") or record.get("observed_status")
    try:
        status = int(status)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        status = None
    verified = bool(
        (record.get("observation_level") == "http_verified" or
         record.get("discovery_source") in {"http.observe", "openbot.browser",
                                            "browser.capture"})
        and record.get("endpoint_valid") is not False
        and record.get("waf_blocked") is not True
        and status is not None and 200 <= status < 400)
    if not verified:
        return _blocked_scanner_run(
            run_id, tool, surface, task_id,
            "endpoint_not_verified: run bb intel observe/recon and use the "
            "retained 2xx/3xx observation first",
            status="ENDPOINT_NOT_VERIFIED")
    return None


def _metered_scanner_proxy() -> str:
    """A loopback scanner transport that counts each HTTP exchange.

    The production Guard CONNECT tunnel is a blind TLS relay: it sees one
    CONNECT regardless of how many HTTP requests the scanner multiplexes.  A
    task-bound scanner is therefore refused unless this explicit local
    metering transport is configured.  Loopback-only prevents a scanner from
    being pointed at an arbitrary third-party proxy.
    """
    value = str(config.get("BUGHUNT_METERED_SCANNER_PROXY") or "").strip()
    if not value:
        return ""
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in {
            "127.0.0.1", "::1", "localhost"}:
        return ""
    return value


def _scanner_transport_problem(task_id: str) -> str:
    """Why a task-bound scanner may not launch under the current transport."""
    if not task_id:
        return ""
    task = db.tasks().find_one({"task_id": task_id}, {"_id": 0}) or {}
    if not task:
        return "task_not_found"
    if not _metered_scanner_proxy():
        return "scanner_transport_unmetered"
    return ""


def _task_max_requests(task_id: str) -> int:
    task = db.tasks().find_one({"task_id": task_id}, {"budget": 1}) or {}
    try:
        return max(0, int((task.get("budget") or {}).get("max_requests") or 0))
    except (TypeError, ValueError):
        return 0


def _metered_scanner_count(proxy_url: str, *, run_id: str,
                           task_id: str) -> int | None:
    """Ask the metered transport for its authoritative forwarded count.

    A scanner can count refused attempts as requests (Dalfox did so in the
    local envelope test).  The transport sees what actually left for the
    target, so its count is the only exact source.  No control endpoint means
    the transport is not verifiable and must not be trusted.
    """
    from urllib.parse import urlencode
    from urllib.request import ProxyHandler, Request, build_opener
    try:
        parsed = urlsplit(proxy_url)
        if not parsed.hostname:
            return None
        base = f"{parsed.scheme}://{parsed.netloc}"
        query = urlencode({"run_id": run_id, "task_id": task_id})
        opener = build_opener(ProxyHandler({}))
        request = Request(f"{base}/__watch_meter?{query}",
                          headers={"Accept": "application/json"})
        with opener.open(request, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8", "replace") or "{}")
        if data.get("ok") is True and data.get("forwarded") is not None:
            return max(0, int(data["forwarded"]))
    except Exception:
        return None
    return None


def _scanner_url(url: str, *, metered: bool) -> str:
    """Point the scanner at plain HTTP when a metered proxy lifts it to TLS.

    Go's HTTP transport always opens CONNECT for an ``https://`` URL.  The
    metered transport is a plain forward proxy, so an HTTPS surface is given
    to the scanner as HTTP; the proxy restores HTTPS before the Guard
    exchange.  The target still receives TLS and the Guard still admits the
    exact URL.
    """
    if not metered:
        return url
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        return url
    return urlunsplit(("http", parsed.netloc, parsed.path or "/",
                       parsed.query, ""))


def _metered_scanner_arm(proxy_url: str, *, run_id: str, task_id: str,
                         limit: int, host: str = "", scheme: str = "https",
                         role: str = "") -> bool:
    """Give the metered transport the hard envelope it must enforce."""
    from urllib.request import ProxyHandler, Request, build_opener
    try:
        parsed = urlsplit(proxy_url)
        if not parsed.hostname:
            return False
        task = (db.tasks().find_one({"task_id": task_id},
                                    {"agent_role": 1, "asset": 1, "endpoint": 1})
                if task_id else {}) or {}
        host = str(host or task.get("asset") or "").strip().lower()
        role = str(role or task.get("agent_role") or "").strip()
        if not host or not role:
            return False
        base = f"{parsed.scheme}://{parsed.netloc}"
        payload = json.dumps({
            "run_id": run_id, "task_id": task_id, "limit": int(limit),
            "host": host, "scheme": str(scheme or "https").lower(),
            "role": role,
        }).encode()
        request = Request(
            f"{base}/__watch_meter/arm", data=payload, method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json"})
        with build_opener(ProxyHandler({})).open(request, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8", "replace") or "{}")
        return data.get("ok") is True
    except Exception:
        return False


def _metered_scanner_disarm(proxy_url: str, *, task_id: str) -> None:
    """Release the host arm after the scan; failures are non-fatal (TTL)."""
    from urllib.request import ProxyHandler, Request, build_opener
    try:
        parsed = urlsplit(proxy_url)
        if not parsed.hostname or not task_id:
            return
        base = f"{parsed.scheme}://{parsed.netloc}"
        payload = json.dumps({"task_id": task_id}).encode()
        request = Request(
            f"{base}/__watch_meter/disarm", data=payload, method="POST",
            headers={"Content-Type": "application/json"})
        with build_opener(ProxyHandler({})).open(request, timeout=5):
            return
    except Exception:
        return


def _blocked_scanner_run(run_id: str, tool: str, surface: dict[str, Any],
                         task_id: str, reason: str,
                         *, run: dict[str, Any] | None = None,
                         status: str = "BLOCKED_TRANSPORT") -> dict[str, Any]:
    """Record a zero-request scanner refusal without launching the binary."""
    evidence = _evidence_dir(run_id)
    payload = {
        "run_id": run_id, "tool": tool, "tool_version":
            (TOOLS.get(tool) or {}).get("version", ""),
        "program": surface.get("program") or "",
        "host": surface.get("host") or "",
        "endpoint": surface.get("endpoint") or "",
        "method": surface.get("method") or "GET",
        "parameters": surface.get("params") or [],
        "task_id": task_id or None, "status": status,
        "started_at": _now(), "duration_ms": 0,
        "ok": False, "request_count": 0, "findings": [],
        "error": reason,
        "accounting_transport": "unmetered" if "unmetered" in reason else "none",
        "evidence_dir": str(evidence),
        "evidence": str(evidence / "evidence.txt"),
    }
    if run:
        payload.update({k: v for k, v in run.items() if k not in payload})
    _write_evidence(evidence / "evidence.txt",
                    json.dumps(payload, ensure_ascii=False, indent=2))
    _record_run(payload)
    return payload


# ---------------------------------------------------------------------------
# Tool executions
# ---------------------------------------------------------------------------

def _record_run(run: dict[str, Any]) -> dict[str, Any]:
    from . import lab_scope
    if lab_scope.enabled():
        run["lab_context"] = lab_scope.CONTEXT
    db.db()["tool_runs"].insert_one(dict(run))
    return run


def _record_lab_denial(run_id: str, tool: str, program: str, host: str,
                       url: str, task_id: str, reason: str) -> None:
    """Keep preflight denials auditable without creating evidence or traffic."""
    from . import lab_scope
    if not lab_scope.enabled():
        return
    _record_run({
        "run_id": run_id, "tool": tool, "program": program, "host": host,
        "endpoint": url, "task_id": task_id or None,
        "started_at": _now(), "duration_ms": 0,
        "status": "BLOCKED_SCOPE", "request_count": 0,
        "findings": [], "findings_count": 0,
        "error": str(reason)[:500], "evidence": None,
    })


def _lab_admit(program: str, url: str, task_id: str, reservation: int = 1) -> tuple[str | None, int]:
    """Check exact active task scope and reserve the tool's bounded request envelope."""
    from . import lab_scope
    if not lab_scope.enabled():
        return None, 0
    problem = lab_scope.url_problem(url, task_id=task_id, program=program)
    if problem:
        return problem, 0
    if not lab_scope.reserve(task_id, reservation):
        return "lab request budget exhausted", 0
    return None, reservation


def _lab_settle(task_id: str, reserved: int, actual: int) -> None:
    from . import lab_scope
    if reserved > actual:
        lab_scope.release(task_id, reserved - max(0, int(actual)))


def _intel_update(program: str, host: str, endpoint: str, *,
                  tool: str, run_id: str, findings: list[dict[str, Any]],
                  evidence: str, outcome: str, notes: str = "") -> None:
    """Attach tool evidence to Target Intel without overwriting observation."""
    path = coverage.normalize_path(endpoint)
    doc = db.target_intel().find_one({"program": program, "host": host,
                                      "normalized_endpoint": path})
    if not doc:
        return
    row = {
        "tool": tool, "run_id": run_id, "at": _now(),
        "outcome": outcome, "findings": len(findings),
        "evidence": evidence,
        "parameters": sorted({str(f.get("parameter") or "") for f in findings
                              if f.get("parameter")}),
        "note": notes[:400],
    }
    db.target_intel().update_one(
        {"_id": doc["_id"]},
        {"$push": {"tool_evidence": row},
         "$set": {"last_tool_run": row}})


def run_dalfox(surface: dict[str, Any], *, pilot_id: str = "",
               task_id: str = "") -> dict[str, Any]:
    run_id = _tool_uid()
    program, host = surface.get("program"), surface.get("host")
    url = surface.get("endpoint") or ""
    preflight = _preflight_surface(surface, tool="dalfox", task_id=task_id,
                                   pilot_id=pilot_id)
    if preflight:
        return preflight
    from . import lab_scope
    in_lab = lab_scope.enabled()
    # A task-bound scanner may not use the blind Guard CONNECT tunnel: one
    # CONNECT can carry many HTTP requests.  Production scanners are refused
    # unless an explicit loopback metering transport is configured.
    if not in_lab:
        transport_problem = _scanner_transport_problem(task_id)
        if transport_problem:
            return _blocked_scanner_run(run_id, "dalfox", surface, task_id,
                                        transport_problem)
    lab_problem, lab_reserved = _lab_admit(program or "", url, task_id, 50)
    if lab_problem:
        _record_lab_denial(run_id, "dalfox", program or "", host or "",
                           url, task_id, lab_problem)
        return {"ok": False, "tool": "dalfox", "run_id": run_id,
                "task_id": task_id, "status": "BLOCKED_SCOPE",
                "error": lab_problem, "request_count": 0}
    params = [p for p in (surface.get("params") or []) if _good_param(p)][:3]
    if not params:
        _lab_settle(task_id, lab_reserved, 0)
        return {"ok": False, "tool": "dalfox", "error": "no observed parameter"}
    if lab_reserved:
        params = params[:1]
    run_run_id = ""
    run_reserved = 0
    payload_cap = 4 if lab_reserved else 12
    if task_id and not in_lab:
        run_run_id = run_budget.run_id_for_task(task_id)
        if not run_run_id:
            return _blocked_scanner_run(run_id, "dalfox", surface, task_id,
                                        "run_budget_required")
        remaining = run_budget.available(run_run_id)
        task_max = _task_max_requests(task_id)
        if task_max:
            remaining = min(remaining, task_max)
        if remaining < 2:
            return _blocked_scanner_run(run_id, "dalfox", surface, task_id,
                                        "run_budget_exhausted")
        payload_cap = max(1, min(12, remaining - 2))
        envelope = max(2, min(remaining,
                              len(params) * (payload_cap + 1) + 1))
        ok, why, _ = run_budget.reserve(
            run_run_id, envelope, task_id=task_id, source="dalfox",
            scanner=True)
        if not ok:
            return _blocked_scanner_run(run_id, "dalfox", surface, task_id, why)
        run_reserved = envelope
        if not _metered_scanner_arm(_metered_scanner_proxy(),
                                    run_id=run_run_id, task_id=task_id,
                                    limit=envelope, host=str(host or ""),
                                    scheme=urlsplit(url).scheme):
            run_budget.release(run_run_id, envelope, task_id=task_id,
                               source="dalfox_arm_failed")
            return _blocked_scanner_run(run_id, "dalfox", surface, task_id,
                                        "metered_transport_arm_failed")
    evidence = _evidence_dir(run_id)
    out_json = evidence / "dalfox.json"
    err_txt = evidence / "dalfox.stderr.txt"
    scan_url = _scanner_url(url, metered=bool(run_run_id))
    cmd = [
        TOOLS["dalfox"]["binary"], "scan", scan_url,
        "--skip-discovery", "--skip-mining", "--skip-mining-dict",
        "--skip-mining-dom", "--skip-reflection-header",
        "--skip-reflection-cookie", "--skip-reflection-path",
        "--workers", "1" if lab_reserved else "2",
        "--rate-limit", "1" if lab_reserved else "5",
        "--timeout", "5" if lab_reserved else "10",
        "--scan-timeout", "15" if lab_reserved else "60",
        "--max-payloads-per-param", str(payload_cap),
        "--format", "json", "-o", str(out_json), "--silence", "--no-color",
    ]
    for param in params:
        cmd.extend(["-p", f"{param}:query"])
    from . import guard
    if task_id and guard.enabled():
        proxy = _metered_scanner_proxy() if run_run_id else guard.proxy_argument(task_id)
        if proxy:
            cmd.extend(["--proxy", proxy])
    started = time.time()
    error = None
    try:
        proc = _run_as_openbot(cmd, timeout=100)
        stderr = proc.stderr or ""
        stdout = proc.stdout or ""
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        stderr = str(exc)
        stdout = ""
        returncode = -9
        error = "TIMEOUT"
    duration = int((time.time() - started) * 1000)
    _write_evidence(err_txt, f"COMMAND: {shlex.join(cmd)}\nSTDERR:\n{stderr}\nSTDOUT:\n{stdout}")
    payload: dict[str, Any] = {}
    try:
        payload = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        error = error or f"OUTPUT_PARSE: {type(exc).__name__}"
    findings = []
    for item in payload.get("findings") or []:
        findings.append({
            "parameter": item.get("param") or "",
            "type": item.get("type") or "",
            "detection_method": item.get("detection_method") or "",
            "severity": item.get("severity") or "unknown",
            "confidence": item.get("confidence") or "unknown",
            "evidence": (item.get("evidence") or "")[:1000],
            "payload": (item.get("payload") or "")[:500],
            "message": (item.get("message_str") or "")[:1000],
            "raw_ref": str(out_json),
        })
    meta = payload.get("meta") or {}
    total_requests = int(meta.get("total_requests") or 0)
    _lab_settle(task_id, lab_reserved, total_requests)
    accounted = total_requests
    accounting_overrun = False
    transport_verified = False
    accounting_error = ""
    run_after: dict[str, Any] = {}
    if run_reserved:
        # The transport sees what actually left for the target; the tool's
        # own counter can include requests the transport refused.  Require the
        # metered control endpoint, otherwise charge conservatively and mark
        # the run unverifiable.
        transport_count = _metered_scanner_count(
            _metered_scanner_proxy(), run_id=run_run_id, task_id=task_id)
        if transport_count is None:
            accounted = max(run_reserved, total_requests)
            accounting_error = "metered_transport_count_unavailable"
        else:
            accounted = transport_count
            transport_verified = True
        run_after = run_budget.settle(
            run_run_id, run_reserved, accounted, task_id=task_id,
            source="dalfox")
        accounting_overrun = accounted > run_reserved
        _metered_scanner_disarm(_metered_scanner_proxy(), task_id=task_id)
    failed = int(meta.get("failed_requests") or 0)
    waf_blocks = 0
    m = re.search(r"WAF block stats:\s*(\d+)", stderr or "")
    if m:
        waf_blocks = int(m.group(1))
    reflected = [f for f in findings if f["type"] == "R"]
    verified = [f for f in findings if f["type"] == "V"]
    ast = [f for f in findings if f["type"] == "A"]
    if error == "TIMEOUT":
        status = "TOOL_ERROR"
    elif failed and not total_requests:
        status = "TOOL_ERROR"
    elif waf_blocks:
        status = "BLOCKED_WAF"
    elif verified:
        # Dalfox "V" still needs an independent browser/context check before
        # it can become a finding; reflection alone is only a hypothesis.
        status = "CANDIDATE"
    elif reflected or ast:
        status = "HYPOTHESIS"
    elif total_requests:
        status = "TESTED_NEGATIVE"
    else:
        status = "INCONCLUSIVE"
    if accounting_overrun or accounting_error:
        # The scan exceeded its authorized envelope, or its transport count
        # could not be verified.  Keep the tool result for audit, but it is
        # not a clean test and the run is exhausted/unverifiable.
        status = "TOOL_ERROR"
    evidence_txt = evidence / "evidence.txt"
    lines = [
        f"TOOL: dalfox 3.2.4", f"RUN: {run_id}",
        f"PROGRAM: {program}", f"TARGET: {url}",
        f"PARAMETERS: {', '.join(params)}",
        f"REQUEST: GET {url}",
        f"STATUS: {status}",
        f"TOOL_REQUESTS: {total_requests}",
        f"TARGET_REQUESTS: {accounted}",
        f"TRANSPORT_VERIFIED: {transport_verified}",
        f"ACCOUNTING_ERROR: {accounting_error or '-'}",
        f"RUN_BUDGET: {run_run_id or '-'}",
        f"RUN_RESERVED: {run_reserved}",
        f"RUN_ACCOUNTED: {accounted}",
        f"RUN_REMAINING: {(run_after or {}).get('remaining', '-')}",
        f"ACCOUNTING_TRANSPORT: {'metered-http' if run_run_id else ('lab' if in_lab else 'pilot')}",
        f"ACCOUNTING_OVERRUN: {accounting_overrun}",
        f"FAILED_REQUESTS: {failed}",
        f"WAF_BLOCKS: {waf_blocks}",
        f"DURATION_MS: {duration}",
        f"FINDINGS: {len(findings)} reflected={len(reflected)} "
        f"verified={len(verified)} ast={len(ast)}",
        "",
        "RAW_OUTPUT: " + str(out_json),
        "STDERR: " + str(err_txt),
        "",
        "FINDING EVIDENCE:",
    ]
    for finding in findings[:20]:
        lines.append(json.dumps(finding, ensure_ascii=False)[:1800])
    _write_evidence(evidence_txt, "\n".join(lines))
    run = {
        "run_id": run_id, "tool": "dalfox", "tool_version": "3.2.4",
        "program": program, "host": host, "endpoint": url,
        "method": surface.get("method") or "GET",
        "parameters": params, "source": surface.get("source") or "",
        "pilot_id": pilot_id or None, "task_id": task_id or None,
        "started_at": _now(),
        "duration_ms": duration, "status": status, "returncode": returncode,
        "request_count": accounted, "failed_requests": failed,
        "tool_request_count": total_requests,
        "target_request_count": accounted,
        "run_budget_id": run_run_id or None,
        "run_budget_reserved": run_reserved,
        "run_budget_accounted": accounted,
        "run_budget_remaining": (run_after or {}).get("remaining"),
        "accounting_transport": ("metered-http" if run_run_id else
                                 ("lab" if in_lab else "pilot")),
        "accounting_overrun": accounting_overrun,
        "transport_verified": transport_verified,
        "accounting_error": accounting_error,
        "waf_blocks": waf_blocks, "findings": findings,
        "findings_count": len(findings), "reflected_count": len(reflected),
        "verified_count": len(verified), "ast_count": len(ast), "error": error,
        "evidence_dir": str(evidence), "evidence": str(evidence_txt),
        "command": shlex.join(cmd),
    }
    _record_run(run)
    _intel_update(program, host, url, tool="dalfox", run_id=run_id,
                  findings=findings, evidence=str(evidence_txt),
                  outcome=status, notes=f"requests={total_requests} waf={waf_blocks}")
    run["ok"] = status in {"CANDIDATE", "HYPOTHESIS", "TESTED_NEGATIVE", "BLOCKED_WAF"}
    return run


# --- ZAP -------------------------------------------------------------------

def _zap_raw_request(url: str, *, method: str = "GET", body: str = "",
                     content_type: str = "") -> tuple[str, str]:
    parsed = urlsplit(url)
    host = parsed.netloc
    method = (method or "GET").upper()
    payload = body or ""
    head = (f"{method} {url} HTTP/1.1\r\nHost: {host}\r\n"
            f"User-Agent: watch-zap/1.0\r\nAccept: */*\r\n")
    if payload:
        head += f"Content-Type: {content_type or 'application/json'}\r\n"
        head += f"Content-Length: {len(payload.encode())}\r\n"
    raw = head + "Connection: close\r\n\r\n" + payload
    return raw, host


def import_zap_observation(task_id: str, role: str, evidence_path: str) -> dict:
    """Root gateway: import one retained exchange, without replay or secrets.

    ZAP's exim importer populates history and passive analysis from HAR. All
    target traffic already went through the task's Observer/Broker and Guard.
    """
    from . import evidence, http_policy, lab_scope
    import tempfile
    task = db.tasks().find_one({"task_id": task_id}) or {}
    allowed = {"WATCH_IDOR_BAC", "WATCH_INJECTION", "WATCH_BUSINESS_LOGIC",
               "WATCH_MASS_ASSIGNMENT", "WATCH_FILE_UPLOAD", "WATCH_VALIDATOR"}
    if role not in allowed or task.get("agent_role") != role or task.get("status") != "running":
        raise ValueError("running task owned by an assigned ZAP specialist required")
    if lab_scope.enabled() and lab_scope.hold_problem("ZAP observed import"):
        raise ValueError("operator hold is active")
    path = Path(evidence_path).resolve()
    if not path.is_relative_to(config.REPORTS / "evidence") or not path.is_file():
        raise ValueError("original shared evidence artifact required")
    provenance = (task.get("target_intel") or {}).get("request_provenance") or {}
    references = set(task.get("evidence_references") or []) | set(
        provenance.get("request_evidence") or []) | set(provenance.get("response_evidence") or [])
    declared = str((task.get("target_intel") or {}).get("evidence_path") or "")
    if declared:
        references.add(declared)
    rows = [row for row in evidence.exchanges([str(path)])
            if row.get("task_id") == task_id or str(path) in references]
    rows = [row for row in rows if urlsplit(row["url"]).hostname == task.get("asset")
            and urlsplit(row["url"]).path == urlsplit(task.get("endpoint") or "").path]
    if len(rows) != 1 or not auth.host_in_program_scope(task.get("program_name") or "", task.get("asset") or ""):
        raise ValueError("one original exchange for this task's in-scope endpoint required")
    row = rows[0]
    run_id = _tool_uid()
    folder = _evidence_dir(run_id)
    # No cookies, Authorization, browser session or response Set-Cookie is
    # imported. The recorded request body and response are redacted again.
    request_body = http_policy.redact_sensitive_body(row.get("request_body") or "")
    response_body = http_policy.redact_sensitive_body(row.get("response_body") or "")
    request_type = row.get("request_content_type") or (task.get("target_intel") or {}).get(
        "request_content_type") or "application/json"
    try:
        original_headers = json.loads(row.get("headers") or "{}")
    except (ValueError, TypeError):
        original_headers = {}
    response_type = next((str(value) for name, value in original_headers.items()
                          if name.lower() == "content-type"), "application/octet-stream")
    safe_headers = [{"name": name, "value": config.redact(str(value))}
                    for name, value in original_headers.items()
                    if name.lower() in {"content-type", "server", "location"}]
    parsed = urlsplit(row["url"])
    safe_query = urlencode([(name, "<redacted>" if re.search(
        r"token|password|passwd|secret|cookie|session|api.?key", name, re.I) else value)
                           for name, value in parse_qsl(parsed.query, keep_blank_values=True)])
    safe_url = urlunsplit((parsed.scheme, parsed.netloc.rsplit("@", 1)[-1], parsed.path, safe_query, ""))
    har = {"log": {"version": "1.2", "creator": {"name": "Watch", "version": "1"},
                   "entries": [{"startedDateTime": row.get("at") or _now(), "time": 0,
                       "request": {"method": row["method"], "url": safe_url, "httpVersion": "HTTP/1.1",
                                   "headers": [{"name": "Content-Type", "value": request_type}] if request_body else [],
                                   "queryString": [], "cookies": [], "headersSize": -1,
                                   "bodySize": len(request_body.encode()),
                                   "postData": {"mimeType": request_type,
                                                "text": request_body}},
                       "response": {"status": row["status"], "statusText": "", "httpVersion": "HTTP/1.1",
                                    "headers": safe_headers, "cookies": [], "redirectURL": "", "headersSize": -1,
                                    "bodySize": len(response_body.encode()),
                                    "content": {"size": len(response_body.encode()), "mimeType": response_type,
                                                "text": response_body}},
                       "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0}}]}}
    har_path = folder / "observed.har"
    _write_evidence(har_path, json.dumps(har, ensure_ascii=False))
    remote = f"/tmp/{run_id}.har"
    started = time.time()
    error = None
    try:
        subprocess.run(["docker", "cp", str(har_path), "hermes-zap:" + remote],
                       check=True, capture_output=True, timeout=15)
        # docker cp creates a root-owned file; ZAP runs as its unprivileged
        # container user. This file contains only the redacted exchange.
        subprocess.run(["docker", "exec", "--user", "0", "hermes-zap",
                        "chmod", "0644", remote], check=True, capture_output=True, timeout=10)
        imported = _zap("/JSON/exim/action/importHar/", {"filePath": remote})
        if imported.get("code") or str(imported.get("Result") or imported.get("result") or "").upper() != "OK":
            raise ValueError("ZAP did not accept HAR import")
    except Exception as exc:
        error = type(exc).__name__ + ": observed import failed"
        if hasattr(exc, "read"):
            try:
                response_error = json.loads(exc.read().decode("utf-8", "replace"))
                error += ": " + str(response_error.get("code") or response_error.get("message") or "")[:100]
            except (ValueError, OSError):
                pass
    finally:
        subprocess.run(["docker", "exec", "hermes-zap", "rm", "-f", remote],
                       capture_output=True, timeout=10)
    run = {"run_id": run_id, "tool": "zap-passive", "task_id": task_id,
           "program": task.get("program_name"), "host": task.get("asset"),
           "endpoint": safe_url, "method": row["method"],
           "status": "TOOL_ERROR" if error else "OBSERVED", "ok": not error,
           "observed_request_import": True, "import_kind": "offline_har",
           "request_count": 0, "original_exchange_id": row["exchange_id"],
           "original_evidence": str(path), "credentials_imported": False,
           "response_complete": bool(row.get("body_complete")),
           "request_content_type": request_type, "response_content_type": response_type,
           "duration_ms": round((time.time() - started) * 1000), "error": error,
           "evidence": str(folder / "evidence.txt"), "evidence_dir": str(folder)}
    _write_evidence(folder / "evidence.txt", json.dumps(run, ensure_ascii=False, indent=2))
    _record_run(run)
    return run


def _zap_messages() -> int:
    try:
        return int(_zap("/JSON/core/view/numberOfMessages/").get("numberOfMessages") or 0)
    except Exception:
        return 0


def _zap_alerts(url: str) -> list[dict[str, Any]]:
    try:
        data = _zap("/JSON/alert/view/alerts/", {"baseurl": url, "start": 0, "count": 100})
    except Exception:
        return []
    out = []
    for alert in data.get("alerts") or []:
        out.append({
            "plugin_id": alert.get("pluginId"),
            "alert": alert.get("alert"),
            "risk": alert.get("risk"),
            "confidence": alert.get("confidence"),
            "url": alert.get("url"),
            "method": alert.get("method"),
            "parameter": alert.get("param") or "",
            "attack": (alert.get("attack") or "")[:500],
            "evidence": (alert.get("evidence") or "")[:1000],
            "cwe": alert.get("cweid"),
            "source_message_id": alert.get("sourceMessageId"),
            "description": (alert.get("description") or "")[:1200],
        })
    return out


def run_zap_passive(surface: dict[str, Any], *, pilot_id: str = "",
                    task_id: str = "", observed: dict[str, Any] | None = None) -> dict[str, Any]:
    # Every identity, including the service user, uses the same root gateway.
    # The ZAP API key never leaves it. Import existing exchanges without a
    # second target request outside Guard or a task's authentication context.
    preflight = _preflight_surface(
        surface, tool="zap-passive", task_id=task_id, pilot_id=pilot_id,
        verified_override=bool(observed or surface.get("intel")))
    if preflight:
        return preflight
    observed_record = observed or surface.get("intel") or {}
    provenance = observed_record.get("request_provenance") or {}
    original = observed_record.get("evidence_path") or next(iter(
        provenance.get("response_evidence") or []), "")
    try:
        from . import interactive, openbot
        actor = interactive.actor()
        sessions = openbot._query(
            "select s.external_session_id from projection_provider_sessions s "
            "join projection_threads t on t.thread_id=s.thread_id "
            "where t.agent_id=? and s.external_session_id is not null limit 1",
            (actor["agent_id"],))
        if not sessions:
            raise ValueError("native provider session required")
        reply = _mcp_call({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "zap_import_observed_request",
                                      "arguments": {"task_id": task_id, "evidence_path": original},
                                      "_meta": {"ai.opencode/sessionID": sessions[0]["external_session_id"]}}},
                          key=_openbot_mcp_key(), timeout=45)
        if reply.get("error"):
            raise ValueError(str(reply["error"].get("message") or "MCP import refused"))
        return json.loads(reply["result"]["content"][0]["text"])
    except Exception as exc:
        run_id = _tool_uid()
        folder = _evidence_dir(run_id)
        run = {"run_id": run_id, "tool": "zap-passive", "task_id": task_id,
               "program": surface.get("program"), "host": surface.get("host"),
               "endpoint": surface.get("endpoint"), "status": "TOOL_ERROR", "ok": False,
               "request_count": 0, "error": config.redact(str(exc))[:300],
               "evidence": str(folder / "evidence.txt")}
        _write_evidence(folder / "evidence.txt", json.dumps(run))
        _record_run(run)
        return run


def run_zap_active(surface: dict[str, Any], *, pilot_id: str = "",
                   task_id: str = "", max_seconds: int = 60) -> dict[str, Any]:
    """Targeted, non-recursive active scan on one explicitly selected URL."""
    run_id = _tool_uid()
    program, host = surface.get("program"), surface.get("host")
    url = surface.get("endpoint") or ""
    if config.get("BUGHUNT_ALLOW_ZAP_ACTIVE", "0") != "1":
        return _blocked_scanner_run(
            run_id, "zap-active", surface, task_id,
            "zap_active_disabled: active scanning is not task-metered; "
            "use zap-passive/observed-request import",
            status="TOOL_DISABLED")
    from . import lab_scope
    if lab_scope.enabled():
        _record_lab_denial(
            run_id, "zap-active", program or "", host or "", url, task_id,
            "active ZAP scan is disabled in the blind lab; passive import is available")
        return {"ok": False, "tool": "zap-active", "run_id": run_id,
                "task_id": task_id, "status": "BLOCKED_BUDGET",
                "error": "active ZAP scan is disabled in the blind lab; passive import is available",
                "request_count": 0}
    if task_id:
        folder = _evidence_dir(run_id)
        run = {"run_id": run_id, "tool": "zap-active", "task_id": task_id,
               "program": program, "host": host, "endpoint": url,
               "status": "TOOL_ERROR", "ok": False, "request_count": 0,
               "error": "native ZAP active scanning lacks per-request Task Guard/budget binding; use guarded tools and offline passive import",
               "evidence": str(folder / "evidence.txt")}
        _write_evidence(folder / "evidence.txt", json.dumps(run))
        _record_run(run)
        return run
    evidence = _evidence_dir(run_id)
    before = _zap_messages()
    started = time.time()
    scan_id = None
    error = None
    # ZAP active scan only accepts a URL that already exists in its Sites
    # tree.  Seed exactly this observed request first (one request), then run
    # the non-recursive targeted scan.
    try:
        raw, _host = _zap_raw_request(url)
        _zap("/JSON/core/action/sendRequest/",
             {"request": raw, "followRedirects": "false"}, timeout=45)
        time.sleep(1)
    except Exception as exc:
        error = f"SEED_{type(exc).__name__}: {exc}"
    try:
        if error:
            raise RuntimeError(error)
        data = _zap("/JSON/ascan/action/scan/",
                    {"url": url, "recurse": "false", "inScopeOnly": "false"},
                    timeout=30)
        scan_id = data.get("scan")
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    progress = 0
    while scan_id and time.time() - started < max_seconds:
        try:
            progress = int(_zap("/JSON/ascan/view/scanProgress/",
                                {"scanId": scan_id}, timeout=10).get("scanProgress") or 0)
        except Exception:
            progress = 0
        if progress >= 100:
            break
        time.sleep(3)
    stopped = False
    if scan_id and progress < 100:
        try:
            _zap("/JSON/ascan/action/stop/", {"scanId": scan_id}, timeout=10)
            stopped = True
        except Exception:
            pass
    duration = int((time.time() - started) * 1000)
    after = _zap_messages()
    alerts = _zap_alerts(url)
    technical = [a for a in alerts if str(a.get("risk")).lower() in {"high", "medium"}
                 and a.get("confidence") in {"High", "Medium"}]
    interesting_re = re.compile(
        r"(?:cross[- ]site|\bxss\b|sql injection|\bsqli\b|injection|"
        r"path traversal|directory traversal|remote (?:os|command)|"
        r"command execution|xml external|\bxxe\b|\bssrf\b|"
        r"server[- ]side request|open redirect|\bcrlf\b|header injection|"
        r"template injection|expression language|deserialization|log4j|"
        r"shellshock|request smuggling|buffer overflow)", re.I)
    interesting = [a for a in technical
                   if interesting_re.search(f"{a.get('alert')} {a.get('parameter')}")]
    if error:
        status = "TOOL_ERROR"
    elif interesting:
        status = "HYPOTHESIS"
    elif stopped:
        status = "INCONCLUSIVE"
    else:
        status = "TESTED_NEGATIVE"
    evidence_txt = evidence / "evidence.txt"
    lines = [
        "TOOL: OWASP ZAP 2.17.0 targeted active scan (recurse=false)",
        f"RUN: {run_id}", f"PROGRAM: {program}", f"TARGET: {url}",
        f"REQUEST: GET {url}", f"STATUS: {status}",
        f"SCAN_ID: {scan_id}", f"PROGRESS: {progress}", f"STOPPED_EARLY: {stopped}",
        f"ZAP_REQUESTS_ISSUED: {max(0, after - before)}",
        f"DURATION_MS: {duration}", f"ALERTS: {len(alerts)}",
        "", "ALERTS:",
    ]
    for alert in alerts[:40]:
        lines.append(json.dumps(alert, ensure_ascii=False)[:1600])
    _write_evidence(evidence_txt, "\n".join(lines))
    run = {
        "run_id": run_id, "tool": "zap-active", "tool_version": "2.17.0",
        "program": program, "host": host, "endpoint": url,
        "method": "GET", "parameters": surface.get("params") or [],
        "source": surface.get("source") or "", "pilot_id": pilot_id or None,
        "task_id": task_id or None, "duration_ms": duration,
        "status": status, "scan_id": scan_id, "progress": progress,
        "stopped_early": stopped, "request_count": max(0, after - before),
        "alerts": alerts, "technical_alerts": technical,
        "interesting_alerts": interesting,
        "alerts_count": len(alerts), "error": error,
        "evidence_dir": str(evidence), "evidence": str(evidence_txt),
    }
    _record_run(run)
    _intel_update(program, host, url, tool="zap-active", run_id=run_id,
                  findings=technical, evidence=str(evidence_txt),
                  outcome=status, notes=f"alerts={len(alerts)}")
    run["ok"] = status in {"HYPOTHESIS", "TESTED_NEGATIVE", "INCONCLUSIVE"}
    return run


# --- Nuclei ----------------------------------------------------------------

TECH_TAGS = {
    "wordpress": "wordpress", "drupal": "drupal", "joomla": "joomla",
    "confluence": "confluence", "jenkins": "jenkins", "gitlab": "gitlab",
    "jira": "jira", "servicenow": "servicenow", "sharepoint": "sharepoint",
    "exchange": "exchange", "spring": "spring", "tomcat": "tomcat",
    "weblogic": "weblogic", "websphere": "websphere", "apache": "apache",
    "nginx": "nginx", "iis": "iis", "asp.net": "aspnet",
    "php": "php", "node.js": "nodejs", "next.js": "nextjs",
    "grafana": "grafana", "kibana": "kibana", "elasticsearch": "elasticsearch",
    "jenkins": "jenkins", "kubernetes": "kubernetes", "docker": "docker",
    "git": "git", "sap": "sap", "oracle": "oracle", "vmware": "vmware",
}


NUCLEI_CURATED = [
    "http/exposures/configs/git-config.yaml",
    "http/exposures/configs/phpinfo-files.yaml",
    "http/exposures/configs/aws-credentials.yaml",
    "http/exposures/configs/laravel-env.yaml",
    "http/exposures/backups/backup-directory-listing.yaml",
    "http/exposures/backups/php-backup-files.yaml",
]


def nuclei_tags(surface: dict[str, Any]) -> list[str]:
    """Only technology-specific tags.  The generic catalog is never run."""
    info = surface.get("host_info") or {}
    tech = [str(t).lower() for t in (info.get("tech") or [])]
    functionality = str(surface.get("known_functionality") or "").lower()
    path = str(surface.get("path") or "").lower()
    tags = []
    for key, tag in TECH_TAGS.items():
        if any(key in t for t in tech) or key in functionality or key in path:
            tags.append(tag)
    return sorted(set(tags))


def nuclei_plan(surface: dict[str, Any]) -> dict[str, Any]:
    tags = nuclei_tags(surface)
    if tags:
        return {"mode": "technology-tags", "tags": tags, "templates": []}
    return {"mode": "curated-exposures", "tags": [],
            "templates": [str(Path("/var/lib/openbot/nuclei-templates") / t)
                          for t in NUCLEI_CURATED
                          if (Path("/var/lib/openbot/nuclei-templates") / t).exists()]}


def run_nuclei(surface: dict[str, Any], *, pilot_id: str = "",
               task_id: str = "", tags: list[str] | None = None,
               templates: list[str] | None = None,
               max_seconds: int = 90) -> dict[str, Any]:
    run_id = _tool_uid()
    program, host = surface.get("program"), surface.get("host")
    url = surface.get("endpoint") or ""
    preflight = _preflight_surface(surface, tool="nuclei", task_id=task_id,
                                   pilot_id=pilot_id)
    if preflight:
        return preflight
    from . import lab_scope
    in_lab = lab_scope.enabled()
    if not in_lab:
        transport_problem = _scanner_transport_problem(task_id)
        if transport_problem:
            return _blocked_scanner_run(run_id, "nuclei", surface, task_id,
                                        transport_problem)
    lab_problem, lab_reserved = _lab_admit(program or "", url, task_id, 20)
    if lab_problem:
        _record_lab_denial(run_id, "nuclei", program or "", host or "",
                           url, task_id, lab_problem)
        return {"ok": False, "tool": "nuclei", "run_id": run_id,
                "task_id": task_id, "status": "BLOCKED_SCOPE",
                "error": lab_problem, "request_count": 0}
    run_run_id = ""
    run_reserved = 0
    if task_id and not in_lab:
        run_run_id = run_budget.run_id_for_task(task_id)
        if not run_run_id:
            return _blocked_scanner_run(run_id, "nuclei", surface, task_id,
                                        "run_budget_required")
        remaining = run_budget.available(run_run_id)
        task_max = _task_max_requests(task_id)
        if task_max:
            remaining = min(remaining, task_max)
        if remaining < 2:
            return _blocked_scanner_run(run_id, "nuclei", surface, task_id,
                                        "run_budget_exhausted")
        envelope = min(remaining, max(2, min(20, remaining)))
        ok, why, _ = run_budget.reserve(
            run_run_id, envelope, task_id=task_id, source="nuclei",
            scanner=True)
        if not ok:
            return _blocked_scanner_run(run_id, "nuclei", surface, task_id, why)
        run_reserved = envelope
        if not _metered_scanner_arm(_metered_scanner_proxy(),
                                    run_id=run_run_id, task_id=task_id,
                                    limit=envelope, host=str(host or ""),
                                    scheme=urlsplit(url).scheme):
            run_budget.release(run_run_id, envelope, task_id=task_id,
                               source="nuclei_arm_failed")
            return _blocked_scanner_run(run_id, "nuclei", surface, task_id,
                                        "metered_transport_arm_failed")
    evidence = _evidence_dir(run_id)
    out_jsonl = evidence / "nuclei.jsonl"
    stats_json = evidence / "nuclei-stats.jsonl"
    err_txt = evidence / "nuclei.stderr.txt"
    plan = nuclei_plan(surface)
    if tags is not None:
        chosen = tags
        chosen_templates = templates or []
    else:
        chosen = plan["tags"]
        chosen_templates = templates if templates is not None else plan["templates"]
    if lab_reserved:
        max_seconds = min(15, int(max_seconds))
        chosen_templates = chosen_templates[:1]
    scan_url = _scanner_url(url, metered=bool(run_run_id))
    cmd = [
        TOOLS["nuclei"]["binary"], "-u", scan_url,
        "-severity", "medium,high,critical",
        "-etags", "dos,fuzz,intrusive,brute-force,default-login",
        "-rl", "1" if lab_reserved else "5",
        "-c", "1" if lab_reserved else "5", "-bs", "1", "-timeout", "5" if lab_reserved else "8", "-retries", "0",
        *( ["-dr"] if lab_reserved else [] ),
        "-ni", "-duc", "-silent", "-jsonl", "-o", str(out_jsonl),
        "-stats-json", "-stats-interval", "1", "-max-time", f"{max_seconds}s",
        "-no-color",
    ]
    if chosen:
        cmd[cmd.index("-severity"):cmd.index("-severity")] = ["-tags", ",".join(chosen)]
    if chosen_templates:
        cmd[cmd.index("-severity"):cmd.index("-severity")] = ["-t", ",".join(chosen_templates)]
    from . import guard
    if task_id and guard.enabled():
        proxy = _metered_scanner_proxy() if run_run_id else guard.proxy_argument(task_id)
        if proxy:
            cmd.extend(["-proxy", proxy])
    started = time.time()
    error = None
    try:
        proc = _run_as_openbot(cmd, timeout=max_seconds + 30)
        stderr, stdout, returncode = proc.stderr or "", proc.stdout or "", proc.returncode
    except subprocess.TimeoutExpired as exc:
        stderr, stdout, returncode = str(exc), "", -9
        error = "TIMEOUT"
    duration = int((time.time() - started) * 1000)
    _write_evidence(err_txt, f"COMMAND: {shlex.join(cmd)}\nTAGS: {chosen}\n"
                             f"STDERR:\n{stderr}\nSTDOUT:\n{stdout}")
    findings = []
    try:
        for line in out_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info") or {}
            findings.append({
                "template_id": item.get("template-id") or "",
                "name": info.get("name") or "",
                "severity": info.get("severity") or "unknown",
                "matched_at": item.get("matched-at") or "",
                "matcher": item.get("matcher-name") or "",
                "tags": info.get("tags") or [],
                "description": (info.get("description") or "")[:1200],
                "extracted": item.get("extracted-results") or [],
                "request": (item.get("request") or "")[:8000],
                "response": (item.get("response") or "")[:12000],
                "curl_command": (item.get("curl-command") or "")[:4000],
                "raw_ref": str(out_jsonl),
            })
    except OSError:
        pass
    requests = 0
    for source_text in (
            (stats_json.read_text(encoding="utf-8", errors="replace")
             if stats_json.exists() else ""),
            stdout or "", stderr or ""):
        for line in source_text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                requests = max(requests, int(item.get("requests") or 0))
    _lab_settle(task_id, lab_reserved, requests)
    accounted = requests
    accounting_overrun = False
    transport_verified = False
    accounting_error = ""
    run_after: dict[str, Any] = {}
    if run_reserved:
        transport_count = _metered_scanner_count(
            _metered_scanner_proxy(), run_id=run_run_id, task_id=task_id)
        if transport_count is None:
            accounted = max(run_reserved, requests)
            accounting_error = "metered_transport_count_unavailable"
        else:
            accounted = transport_count
            transport_verified = True
        run_after = run_budget.settle(
            run_run_id, run_reserved, accounted, task_id=task_id,
            source="nuclei")
        _metered_scanner_disarm(_metered_scanner_proxy(), task_id=task_id)
        accounting_overrun = accounted > run_reserved
    waf_blocked = bool(re.search(r"(?:WAF|blocked|challenge|captcha)", stderr or "",
                                 re.I)) and not findings
    if error:
        status = "TOOL_ERROR"
    elif findings:
        status = "HYPOTHESIS"
    elif waf_blocked:
        status = "BLOCKED_WAF"
    elif accounted:
        status = "TESTED_NEGATIVE"
    else:
        status = "INCONCLUSIVE"
    if accounting_overrun or accounting_error:
        status = "TOOL_ERROR"
    evidence_txt = evidence / "evidence.txt"
    lines = [
        "TOOL: nuclei v3.11.1", f"RUN: {run_id}", f"PROGRAM: {program}",
        f"TARGET: {url}", f"REQUEST: GET {url}", f"STATUS: {status}",
        f"TEMPLATE_MODE: {plan.get('mode')}",
        f"TEMPLATE_TAGS: {', '.join(chosen)}",
        f"TEMPLATES: {', '.join(Path(t).name for t in chosen_templates)}",
        f"NUCLEI_REQUESTS: {requests}", f"TARGET_REQUESTS: {accounted}",
        f"TRANSPORT_VERIFIED: {transport_verified}",
        f"ACCOUNTING_ERROR: {accounting_error or '-'}",
        f"DURATION_MS: {duration}",
        f"RUN_BUDGET: {run_run_id or '-'}",
        f"RUN_RESERVED: {run_reserved}",
        f"RUN_ACCOUNTED: {accounted}",
        f"RUN_REMAINING: {(run_after or {}).get('remaining', '-')}",
        f"ACCOUNTING_TRANSPORT: {'metered-http' if run_run_id else ('lab' if in_lab else 'pilot')}",
        f"ACCOUNTING_OVERRUN: {accounting_overrun}",
        f"FINDINGS: {len(findings)}", "",
    ]
    for finding in findings[:20]:
        lines.append(json.dumps({k: finding[k] for k in
                                 ("template_id", "name", "severity", "matched_at",
                                  "matcher", "extracted")}, ensure_ascii=False))
    _write_evidence(evidence_txt, "\n".join(lines))
    run = {
        "run_id": run_id, "tool": "nuclei", "tool_version": "3.11.1",
        "program": program, "host": host, "endpoint": url,
        "method": "GET", "parameters": surface.get("params") or [],
        "source": surface.get("source") or "", "pilot_id": pilot_id or None,
        "task_id": task_id or None, "duration_ms": duration,
        "status": status, "request_count": accounted, "findings": findings,
        "tool_request_count": requests,
        "target_request_count": accounted,
        "run_budget_id": run_run_id or None,
        "run_budget_reserved": run_reserved,
        "run_budget_accounted": accounted,
        "run_budget_remaining": (run_after or {}).get("remaining"),
        "accounting_transport": ("metered-http" if run_run_id else
                                 ("lab" if in_lab else "pilot")),
        "accounting_overrun": accounting_overrun,
        "transport_verified": transport_verified,
        "accounting_error": accounting_error,
        "findings_count": len(findings), "tags": chosen,
        "templates": chosen_templates, "template_mode": plan.get("mode"),
        "error": error,
        "evidence_dir": str(evidence), "evidence": str(evidence_txt),
        "command": shlex.join(cmd),
    }
    _record_run(run)
    _intel_update(program, host, url, tool="nuclei", run_id=run_id,
                  findings=findings, evidence=str(evidence_txt),
                  outcome=status, notes=f"requests={requests}")
    run["ok"] = status in {"HYPOTHESIS", "TESTED_NEGATIVE", "BLOCKED_WAF", "INCONCLUSIVE"}
    return run


# ---------------------------------------------------------------------------
# Specialist handoff (existing WATCH_ENRICHMENT queue)
# ---------------------------------------------------------------------------

def handoff_task(run: dict[str, Any]) -> str | None:
    """Queue tool output for the owning specialist, using the existing queue.

    This is intentionally an enrichment task: the raw tool result must be
    interpreted and independently verified by the specialist, so it is not a
    confirmed test and must not bypass the quality gate.
    """
    status = str(run.get("status") or "")
    if status not in {"CANDIDATE", "HYPOTHESIS"}:
        return None
    tool = str(run.get("tool") or "")
    findings = run.get("findings") or run.get("technical_alerts") or []
    finding_text = " ".join(str(f.get("template_id") or "") + " " +
                            str(f.get("name") or "") + " " +
                            " ".join(f.get("tags") or [])
                            for f in findings).lower()
    if "cors" in finding_text:
        category, role = "WATCH_IDOR_BAC", "WATCH_IDOR_BAC"
    elif tool == "dalfox":
        category = role = "WATCH_XSS"
    elif tool in {"nuclei", "zap-active", "zap-passive"}:
        category = role = "WATCH_INJECTION"
    else:
        category = role = "WATCH_XSS"
    if not findings:
        return None
    from . import tasks
    signature = "|".join([
        str(run.get("program") or ""), str(run.get("host") or ""),
        coverage.normalize_path(run.get("endpoint") or "/"), category,
        ",".join(sorted(str(p) for p in (run.get("parameters") or []))),
        tool,
    ]).lower()
    if db.tasks().find_one({"metadata.tool_signature": signature,
                            "status": {"$in": ["queued", "assigned", "running",
                                               "completed", "needs_review", "failed"]}}):
        return None
    runtime_required = any(
        str(f.get("detection_method") or "").lower() == "ast" or
        str(f.get("type") or "").upper() == "A"
        for f in findings)
    brief = (
        f"TOOL RESULT ANALYSIS — not a new generic probe.\n"
        f"Tool: {tool} ({run.get('tool_version')})\n"
        f"Run: {run.get('run_id')}\nProgram: {run.get('program')}\n"
        f"Target: {run.get('endpoint')}\nParameter(s): {', '.join(run.get('parameters') or [])}\n"
        f"Tool status: {status}\nEvidence: {run.get('evidence')}\n"
        f"Raw output directory: {run.get('evidence_dir')}\n\n"
        "The tool has already executed. Do NOT repeat the same scan. Read the raw "
        "output, determine the exact sink/context and independently verify the "
        "claim with one minimal request through `bb intel observe --task-id <this-task>`. "
        "A Dalfox AST 'A' result, a ZAP alert or a Nuclei template match is a "
        "hypothesis, not a confirmed vulnerability. If it reproduces, create a "
        "candidate with `bb finding new`; if it does not, record TESTED_NEGATIVE "
        "with the actual coverage. Preserve the tool's request count and errors.\n\n"
        + ("RUNTIME CONFIRMATION REQUIRED: this is a static AST/type-A hint. "
           "Do not create a Finding until an observed browser/application "
           "execution confirms the sink and payload context. If runtime "
           "confirmation is unavailable, record INCONCLUSIVE, not a negative.\n\n"
           if runtime_required else "")
        + f"Tool findings (bounded):\n"
        + "\n".join(json.dumps({k: v for k, v in f.items()
                                if k in {"parameter", "type", "severity", "alert",
                                         "confidence", "template_id", "matched_at",
                                         "evidence", "extracted"}},
                               ensure_ascii=False)[:900] for f in findings[:8])
    )
    task, created = tasks.create(
        program=run.get("program") or "", asset=run.get("host") or "",
        endpoint=run.get("endpoint") or "", category="WATCH_ENRICHMENT",
        agent_role=role, title=f"Analyze {tool} result {run.get('run_id')}",
        brief=brief, priority=65, created_by="tool-runner",
        behavior="tool_result_analysis",
        max_requests=5, timeout_minutes=30,
        metadata={"tool_run_id": run.get("run_id"), "tool": tool,
                  "tool_status": status, "tool_evidence": run.get("evidence"),
                  "tool_findings": len(findings),
                  "tool_signature": signature,
                  "runtime_confirmation_required": runtime_required,
                  "discovery_goal": "tool_result_analysis"})
    return task.get("task_id") if created else None


# ---------------------------------------------------------------------------
# Pilot runner
# ---------------------------------------------------------------------------

def run_pilot(programs: Iterable[str] | None = None, *, limit: int = 100,
              pilot_id: str = "", verify: bool = True,
              dalfox_limit: int | None = None, zap_limit: int | None = None,
              nuclei_limit: int | None = None,
              active_zap_limit: int = 0,
              dry_run: bool = False) -> dict[str, Any]:
    """Bounded multi-program pilot.  Two workers, per-host budgets."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    pilot_id = pilot_id or f"PILOT-{db.utcnow():%Y%m%dT%H%M%S}"
    # Verify a slightly wider window so the final tested cohort can still
    # reach the requested size when some Watch endpoints are stale/blocked.
    selected = select_surfaces(programs, limit=min(limit + 40, 160))
    surfaces = selected["candidates"]
    result: dict[str, Any] = {
        "pilot_id": pilot_id, "at": _now(), "selected": len(surfaces),
        "programs": selected["counts"], "selection_stats": selected["stats"],
        "verified": 0, "verification_failures": 0, "runs": [],
        "by_tool": {}, "errors": [],
    }
    if dry_run:
        result["surfaces"] = surfaces
        return result
    verified: list[dict[str, Any]] = []
    if verify:
        # Baseline verification is one request at a time, two per host max.
        for surface in surfaces:
            try:
                observed = verify_surface(surface)
            except Exception as exc:
                result["verification_failures"] += 1
                result["errors"].append({"host": surface.get("host"),
                                         "error": f"{type(exc).__name__}: {exc}"})
                continue
            if observed.get("ok") and observed.get("final_status") in (200, 400, 500):
                record = observed.get("record") or {}
                surface["intel"] = record
                surface["content_type"] = record.get("content_type") or surface.get("content_type")
                surface["verified"] = True
                surface["baseline_evidence"] = observed.get("evidence_path")
                verified.append(surface)
                result["verified"] += 1
            else:
                result["verification_failures"] += 1
                result["errors"].append({"host": surface.get("host"),
                                         "endpoint": surface.get("endpoint"),
                                         "result": observed.get("result"),
                                         "reason": observed.get("reason")})
    else:
        verified = surfaces
        result["verified"] = len(verified)

    # One primary tool per verified surface: Dalfox for HTML/GET inputs,
    # ZAP passive for JSON/API/other traffic.  Nuclei is an additional
    # technology-selected check on a bounded subset, never a catalog sweep.
    verified = verified[:limit]
    result["verified"] = len(verified)
    plan: list[tuple[str, dict[str, Any]]] = []
    dalfox_surfaces = [s for s in verified
                       if "html" in str(s.get("content_type") or "").lower()
                       and s.get("params") and s.get("method") in {"GET", "HEAD"}]
    zap_surfaces = [s for s in verified if s not in dalfox_surfaces]
    if dalfox_limit is not None:
        dalfox_surfaces = dalfox_surfaces[:dalfox_limit]
    if zap_limit is not None:
        zap_surfaces = zap_surfaces[:zap_limit]
    for surface in dalfox_surfaces:
        plan.append(("dalfox", surface))
    for surface in zap_surfaces:
        plan.append(("zap-passive", surface))
    if nuclei_limit is None:
        nuclei_limit = max(10, limit // 5)
    nuclei_surfaces = [s for s in verified if nuclei_tags(s)][:nuclei_limit]
    for surface in nuclei_surfaces:
        plan.append(("nuclei", surface))

    import threading
    host_locks: dict[str, Any] = {}
    host_locks_guard = threading.Lock()

    def host_lock(host: str):
        with host_locks_guard:
            return host_locks.setdefault(host, threading.Lock())

    def execute(tool: str, surface: dict[str, Any]) -> dict[str, Any]:
        try:
            with host_lock(str(surface.get("host") or "")):
                if tool == "dalfox":
                    return run_dalfox(surface, pilot_id=pilot_id)
                if tool == "zap-passive":
                    baseline = run_zap_passive(surface, pilot_id=pilot_id)
                    return baseline
                if tool == "nuclei":
                    return run_nuclei(surface, pilot_id=pilot_id)
        except Exception as exc:
            return {"ok": False, "tool": tool, "status": "TOOL_ERROR",
                    "error": f"{type(exc).__name__}: {exc}",
                    "endpoint": surface.get("endpoint")}
        return {"ok": False, "tool": tool, "status": "TOOL_ERROR",
                "error": "unrouted"}

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(execute, tool, surface) for tool, surface in plan]
        for future in as_completed(futures):
            run = future.result()
            result["runs"].append(run)
            result["by_tool"][run.get("tool")] = result["by_tool"].get(run.get("tool"), 0) + 1
            if run.get("status") not in {"CANDIDATE", "HYPOTHESIS", "TESTED_NEGATIVE",
                                          "BLOCKED_WAF", "OBSERVED", "INCONCLUSIVE"}:
                result["errors"].append({"tool": run.get("tool"),
                                         "endpoint": run.get("endpoint"),
                                         "status": run.get("status"),
                                         "error": run.get("error")})

    # Bounded targeted active ZAP only where the passive phase produced a
    # hypothesis or the endpoint is an explicitly selected API.
    if active_zap_limit:
        active_targets = [r for r in result["runs"]
                          if r.get("tool") == "zap-passive"
                          and r.get("status") in {"HYPOTHESIS", "OBSERVED"}][:active_zap_limit]
        for run in active_targets:
            surface = next((s for s in verified
                            if s.get("endpoint") == run.get("endpoint")), None)
            if surface:
                result["runs"].append(run_zap_active(surface, pilot_id=pilot_id))

    result["finished_at"] = _now()
    result["summary"] = summarize(result["runs"])
    db.db()["tool_pilots"].insert_one({k: v for k, v in result.items()
                                       if k not in {"runs", "surfaces"}})
    return result


def summarize(runs: list[dict[str, Any]]) -> dict[str, Any]:
    by_status = Counter(str(r.get("status") or "") for r in runs)
    by_tool = Counter(str(r.get("tool") or "") for r in runs)
    requests = 0
    for run in runs:
        try:
            requests += int(run.get("request_count") or 0)
        except (TypeError, ValueError):
            pass
    return {
        "runs": len(runs), "by_tool": dict(by_tool), "by_status": dict(by_status),
        "requests": requests,
        "findings": sum(len(r.get("findings") or []) for r in runs
                        if r.get("tool") == "dalfox"),
        "nuclei_matches": sum(len(r.get("findings") or []) for r in runs
                              if r.get("tool") == "nuclei"),
        "zap_alerts": sum(len(r.get("alerts") or []) for r in runs
                          if str(r.get("tool") or "").startswith("zap")),
        "errors": sum(1 for r in runs if r.get("status") == "TOOL_ERROR"),
        "blocked_waf": by_status.get("BLOCKED_WAF", 0),
        "negatives": by_status.get("TESTED_NEGATIVE", 0),
    }


def list_runs(limit: int = 50, status: str | None = None) -> list[dict[str, Any]]:
    query = {"status": status} if status else {}
    return list(db.db()["tool_runs"].find(query, {"_id": 0}).sort(
        "at", -1).limit(limit))


def ensure_indexes() -> None:
    db.db()["tool_runs"].create_index("run_id", unique=True)
    db.db()["tool_runs"].create_index([("program", 1), ("host", 1), ("at", -1)])
    db.db()["tool_runs"].create_index([("status", 1), ("at", -1)])
    db.db()["tool_pilots"].create_index("pilot_id")


# ---------------------------------------------------------------------------
# Existing-scheduler hooks (no new service)
# ---------------------------------------------------------------------------

def observation_pass(limit: int = 1, programs: Iterable[str] | None = None) -> dict[str, Any]:
    """The Scheduler selects work; only an admitted Agent Task sends traffic.

    The former direct Observer call had no Task credentials. Guard rejected
    it, and a local HTTP 407 could become "observed" target intelligence.
    Existing discovery/enrichment Tasks already provide the bounded route.
    """
    return {"at": _now(), "observed": 0,
            "skipped": "requires_task_bound_observation",
            "route": "existing_discovery_and_enrichment_tasks"}


def _tool_plan_exists(program: str, host: str, tool: str, path: str) -> bool:
    """True when this program/host/tool/path already has a plan task.

    Query strings and minor parameter ordering must not manufacture another
    Dalfox task for the same surface.
    """
    query = {"program_name": program, "asset": host,
             "metadata.tool_plan": tool,
             "status": {"$in": ["queued", "assigned", "running", "completed",
                                "needs_review", "failed"]}}
    for row in db.tasks().find(query, {"_id": 0, "endpoint": 1, "metadata": 1}):
        stored = str((row.get("metadata") or {}).get("tool_path") or "")
        if stored and coverage.normalize_path(stored) == path:
            return True
        if not stored and coverage.normalize_path(row.get("endpoint") or "") == path:
            return True
    return False


def _record_tool_plan_skip(reason: str, *, run: dict[str, Any] | None = None) -> None:
    """Make an automatic-scanner refusal auditable without creating a Task."""
    run = run or {}
    payload = {"at": _now(), "reason": reason,
               "run_id": run.get("run_id") or "",
               "remaining": run_budget.available(run) if run else 0}
    try:
        db.set_state("tool_plan_last_skip", payload)
    except Exception:
        pass
    if run.get("run_id"):
        run_budget.log_event(str(run["run_id"]), "scanner_task_skipped",
                             source="tool_runner", note=reason)


def ensure_tool_plan_tasks(limit: int = 1) -> list[str]:
    """Queue a specialist task that *executes* an installed tool.

    The task is a normal WATCH_ENRICHMENT item in the existing queue.  The
    specialist can either call the policy-enforced MCP server it already owns
    or the same adapter through ``bb tool exec``.  The result lands in
    ``tool_runs`` and is then handed back to the specialist by
    :func:`ensure_handoffs`.

    Automatic scanner Tasks are admitted only inside an explicit owner run
    that authorises a metered scanner transport and still has budget.  There is
    no implicit scanner allowance: a run without it gets no automatic scanner
    Task at all.
    """
    from . import tasks
    run = run_budget.active()
    if not run:
        _record_tool_plan_skip("no_active_run_budget")
        return []
    if not run.get("metered_scanners"):
        _record_tool_plan_skip("metered_scanner_transport_not_authorized", run=run)
        return []
    if not _metered_scanner_proxy():
        _record_tool_plan_skip("metered_scanner_proxy_not_configured", run=run)
        return []
    remaining = run_budget.available(run)
    if remaining < 2:
        _record_tool_plan_skip("run_budget_exhausted", run=run)
        return []
    open_count = db.tasks().count_documents({
        "category": "WATCH_ENRICHMENT",
        "metadata.tool_plan": {"$exists": True},
        "status": {"$in": ["queued", "assigned", "running"]}})
    if open_count >= 3:
        return []
    created: list[str] = []
    run_programs = {str(p) for p in (run.get("programs") or []) if str(p)}
    for program in db.program_names():
        if len(created) >= limit:
            break
        if run_programs and program not in run_programs:
            continue
        for surface in _from_intel(program)[:40]:
            if len(created) >= limit:
                break
            host = surface.get("host") or ""
            url = surface.get("endpoint") or ""
            if not auth.host_in_program_scope(program, host):
                continue
            if coverage.host_blocked(program, host):
                continue
            if db.db()["tool_runs"].find_one({"program": program, "host": host,
                                             "endpoint": url,
                                             "status": {"$in": ["CANDIDATE", "HYPOTHESIS",
                                                                 "TESTED_NEGATIVE", "BLOCKED_WAF"]}}):
                continue
            tool_path = coverage.normalize_path(url)
            if _tool_plan_exists(program, host, "dalfox", tool_path):
                continue
            ct = str(surface.get("content_type") or "").lower()
            if "html" in ct and surface.get("params") and surface.get("method") in {"GET", "HEAD"}:
                tool, role = "dalfox", "WATCH_XSS"
                command = (f"bb tool exec --tool dalfox --program {program} "
                           f"--host {host} --url {shlex.quote(url)} "
                           + " ".join(f"--param {shlex.quote(p)}" for p in surface["params"][:3]))
                mcp = ("Use the deterministic `bb tool exec` command above. It "
                       "writes the required `tool_runs` document and evidence file; "
                       "do not substitute a second MCP scan for this task.")
            else:
                # The current zap-watch MCP exposes reads/scans but not the
                # raw-request import needed to feed an observed API request.
                # Do not manufacture a task that cannot execute; the operator
                # tool path handles ZAP with the key (documented blocker).
                continue
            brief = (
                "TOOL EXECUTION — the installed tool is the primary action.\n"
                f"Program: {program}\nHost: {host}\nEndpoint: {url}\n"
                f"Observed parameter(s): {', '.join(surface.get('params') or [])}\n"
                f"Owner run budget: {run.get('run_id')} remaining={remaining}; "
                f"this Task max_requests={min(60, remaining)}. The scanner transport "
                "is metered per HTTP exchange.\n"
                f"Run exactly one bounded execution:\n  {command}\n"
                f"{mcp}\n"
                "Do not invent a manual marker test for every URL and do not "
                "run another tool in the same task. Read the resulting tool "
                "run, distinguish reflection / potential injection / confirmed "
                "execution, and record the real request count, errors and "
                "evidence. A tool alert alone is a hypothesis, not a finding. "
                "Then hand credible output to the Validator through the normal "
                "finding flow."
            )
            task, made = tasks.create(
                program=program, asset=host, endpoint=url,
                category="WATCH_ENRICHMENT", agent_role=role,
                title=f"Execute {tool} on {surface.get('path')}",
                brief=brief, priority=55, created_by="tool-runner",
                behavior="tool_execution",
                max_requests=min(60, remaining), timeout_minutes=30,
                target_intel=surface.get("intel") or {},
                metadata={"tool_plan": tool, "tool_command": command,
                          "tool_path": coverage.normalize_path(url),
                          "discovery_goal": "tool_execution",
                          "run_id": run.get("run_id"),
                          "scanner_transport": "metered-http",
                          "run_budget_limit": remaining,
                          "parameters": surface.get("params") or []})
            if made:
                created.append(task.get("task_id"))
                run_budget.attach(str(run.get("run_id")), str(task.get("task_id")))
    return [task_id for task_id in created if task_id]


def ensure_handoffs(limit: int = 2) -> list[str]:
    """Turn unhandled tool hypotheses into analysis tasks for specialists."""
    tasks_created = []
    query = {
        "status": {"$in": ["CANDIDATE", "HYPOTHESIS"]},
        "handoff_task_id": {"$exists": False},
    }
    for run in db.db()["tool_runs"].find(query).sort("at", -1).limit(limit):
        task_id = handoff_task(run)
        if task_id:
            db.db()["tool_runs"].update_one(
                {"run_id": run["run_id"]},
                {"$set": {"handoff_task_id": task_id, "handoff_at": _now()}})
            tasks_created.append(task_id)
    return tasks_created

def invalidate_marker_runs() -> list[str]:
    """Never let a URL carrying a previous test marker become a candidate."""
    ids = []
    for run in db.db()["tool_runs"].find({"endpoint": {"$regex": "WATCHXSS|STAGE[0-9]*XSS|bbx7marker|OOB-", "$options": "i"}}):
        db.db()["tool_runs"].update_one(
            {"run_id": run["run_id"]},
            {"$set": {"status": "INVALID_MARKER",
                      "invalidation": "endpoint URL contained a prior test marker; reflection is not a new signal"}})
        if run.get("handoff_task_id"):
            db.tasks().update_one({"task_id": run["handoff_task_id"],
                                   "status": {"$in": ["queued", "assigned", "running"]}},
                                  {"$set": {"status": "failed",
                                            "result": {"status": "failed",
                                                       "summary": "invalidated: prior test marker in target URL"},
                                            "updated_at": db.utcnow()}})
        ids.append(run["run_id"])
    return ids
