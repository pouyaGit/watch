"""Thin client for OpenBot's native agent runtime.

* Reads the agent roster from OpenBot's own projection database (read-only).
* Sends a message or runs a routine through OpenBot's documented local-scripts
  API (``$XDG_CONFIG_HOME/OpenBot/automation``), when an agent has Local
  scripts enabled.
* Never starts, stops or reconfigures OpenBot.
"""
from __future__ import annotations

import json
import os
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import db

OPENBOT_HOME = Path(os.environ.get("OPENBOT_DATA_HOME", "/var/lib/openbot"))
OPENBOT_DB = OPENBOT_HOME / ".config" / "OpenBot" / "openbot.db"
AUTOMATION_DIR = OPENBOT_HOME / ".config" / "OpenBot" / "automation"


def roster() -> list[dict[str, Any]]:
    if not OPENBOT_DB.exists():
        return []
    agents = []
    try:
        con = sqlite3.connect(f"file:{OPENBOT_DB}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        for row in con.execute("select agent_id, model, agent_json from projection_agents"):
            try:
                data = json.loads(row["agent_json"])
            except Exception:
                continue
            agents.append({
                "id": data.get("id") or row["agent_id"],
                "name": data.get("name") or "",
                "model": data.get("model") or row["model"],
                "allow_automation": bool(data.get("allowAutomation")),
                "notifications": bool(data.get("notifications")),
                "updated_at": data.get("updatedAt"),
            })
        con.close()
    except sqlite3.Error:
        return agents
    return agents


def _mapping() -> dict[str, Any]:
    return db.db()["agents"]


def set_mapping(role: str, agent_id: str, name: str) -> None:
    _mapping().update_one({"role": role},
                          {"$set": {"role": role, "agent_id": agent_id, "name": name,
                                    "updated_at": db.utcnow()}},
                          upsert=True)


def mapping() -> dict[str, dict[str, Any]]:
    return {doc["role"]: doc for doc in _mapping().find({}, {"_id": 0})}


def resolve(role: str) -> dict[str, Any] | None:
    """Resolve a role to the live roster, including allow_automation.

    The Mongo mapping stores identity only; automation/notification flags live
    in OpenBot's roster. Merging them here is what makes `bb tick` and the
    login dispatcher use the agent's real Local scripts setting.
    """
    agents = roster()
    found = mapping().get(role)
    if found:
        live = next((a for a in agents if a["id"] == found["agent_id"]), None)
        return {**found, **(live or {}), "role": role}
    for agent in agents:
        if role.lower() in (agent.get("name") or "").lower():
            return {"role": role, "agent_id": agent["id"], "name": agent["name"],
                    **agent}
    return None


def role_for_name(name: str) -> str | None:
    low = (name or "").lower()
    table = [
        ("coordinator", "WATCH_COORDINATOR"),
        ("prioritizer", "WATCH_PRIORITIZER"),
        ("idor", "WATCH_IDOR_BAC"),
        ("ssrf", "WATCH_SSRF"),
        ("xss", "WATCH_XSS"),
        ("mass assignment", "WATCH_MASS_ASSIGNMENT"),
        ("injection", "WATCH_INJECTION"),
        ("auth", "WATCH_AUTH_SESSION"),
        ("business logic", "WATCH_BUSINESS_LOGIC"),
        ("upload", "WATCH_FILE_UPLOAD"),
        ("research", "WATCH_SECURITY_RESEARCH"),
        ("validator", "WATCH_VALIDATOR"),
        ("reporter", "WATCH_REPORTER"),
    ]
    if low.startswith("watch_"):
        first = (name or "").split(" ")[0].split("—")[0].strip().upper()
        if first.startswith("WATCH_") and len(first) > 6:
            return first
    for key, role in table:
        if key in low:
            return role
    return None


def sync_mapping() -> list[dict[str, Any]]:
    out = []
    for agent in roster():
        role = role_for_name(agent["name"])
        if role:
            set_mapping(role, agent["id"], agent["name"])
            out.append({"role": role, **agent})
    return out


# --- local-scripts API -----------------------------------------------------

def _automation() -> tuple[str, str] | None:
    try:
        url = (AUTOMATION_DIR / "url").read_text().strip()
        token = (AUTOMATION_DIR / "token").read_text().strip()
        return url, token
    except OSError:
        return None


def live_agents() -> list[dict[str, Any]]:
    """Agents that actually exist in the OpenBot runtime right now."""
    rows = _call("GET", "/v1/agents")
    return rows if isinstance(rows, list) else []


def role_available(role: str) -> bool:
    resolved = resolve(role) or {}
    agent_id = resolved.get("agent_id")
    return bool(agent_id and any(row.get("id") == agent_id
                                 for row in live_agents()))


def automation_agents() -> list[dict[str, Any]]:
    conn = _automation()
    if not conn:
        return []
    url, token = conn
    req = urllib.request.Request(url + "/v1/agents")
    req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return []


def _call(method: str, path: str, payload: dict[str, Any] | None = None,
          timeout: int = 30) -> dict[str, Any]:
    conn = _automation()
    if not conn:
        return {"error": "automation_unavailable"}
    url, token = conn
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url + path, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode()
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            out = json.loads(body)
        except Exception:
            out = {"error": body[:300]}
        out["http_status"] = exc.code
        return out
    except Exception as exc:
        return {"error": str(exc)}


def send_message(agent_id: str, text: str, client_message_id: str) -> dict[str, Any]:
    import secrets

    return _call("POST", f"/v1/agents/{agent_id}/messages",
                 {"text": text, "clientMessageId": client_message_id or secrets.token_hex(8)},
                 timeout=60)


def delivery(agent_id: str, delivery_id: str) -> dict[str, Any]:
    return _call("GET", f"/v1/agents/{agent_id}/deliveries/{delivery_id}")


def pending_attention(agent_id: str) -> dict[str, Any]:
    return _call("GET", f"/v1/agents/{agent_id}/pending")


def _query(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    if not OPENBOT_DB.exists():
        return []
    try:
        con = sqlite3.connect(f"file:{OPENBOT_DB}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        rows = [dict(row) for row in con.execute(sql, params)]
        con.close()
        return rows
    except sqlite3.Error:
        return []


def active_deliveries(agent_id: str) -> list[dict[str, Any]]:
    return _query(
        "select delivery_id, status, created_at from projection_deliveries "
        "where recipient_agent_id=? and status in ('queued','starting','running') "
        "order by rowid", (agent_id,))


def delivery_is_active_for_agent(agent_id: str, delivery_id: str) -> bool:
    """True only for a real OpenBot delivery still addressed to this Agent.

    The Task must be claimed from the native delivery that the Scheduler
    actually sent. A Task ID, an old delivery ID or a delivery addressed to
    another Agent is not ownership proof.
    """
    if not agent_id or not delivery_id:
        return False
    return bool(_query(
        "select delivery_id from projection_deliveries "
        "where delivery_id=? and recipient_agent_id=? "
        "and status in ('queued','starting','running') limit 1",
        (delivery_id, agent_id)))


def active_worker_count() -> int | None:
    """Count workers already occupied across all bug-hunt DB namespaces."""
    rows = _query(
        "select count(distinct recipient_agent_id) as n from projection_deliveries "
        "where status in ('queued','starting','running')")
    return int((rows[0] or {}).get("n") or 0) if rows else None


def active_turn_id(agent_id: str) -> str | None:
    row = _query("select active_turn_id from projection_threads "
                 "where agent_id=? limit 1", (agent_id,))
    return row[0].get("active_turn_id") if row else None


def agent_has_active_turn(agent_id: str) -> bool:
    return bool(active_turn_id(agent_id))


def _native_provider_messages(external_session_id: str) -> list[dict]:
    """Read a bounded history from the existing OpenBot-owned OpenCode server.

    The internal provider password stays in this root process. It is unrelated
    to target accounts. Never start a provider, import history, or fall back to
    a caller-selected URL/session. Unknown runtime schemas fail closed.
    """
    import base64
    import re
    if os.geteuid() != 0 or not re.fullmatch(r'ses_[A-Za-z0-9]+', external_session_id):
        return []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if '/openbot.service' not in (proc/'cgroup').read_text():
                continue
            if (proc/'exe').readlink().name != 'opencode':
                continue
            values = dict(row.split(b'=',1) for row in (proc/'environ').read_bytes().split(b'\0') if b'=' in row)
            password = values.get(b'OPENCODE_PASSWORD')
            if not password:
                continue
            inodes = set()
            for fd in (proc/'fd').iterdir():
                try:
                    link = str(fd.readlink())
                    if link.startswith('socket:['):inodes.add(link[8:-1])
                except OSError:
                    pass
            ports = []
            for line in (proc/'net/tcp').read_text().splitlines()[1:]:
                columns = line.split()
                address, port = columns[1].split(':')
                if columns[3] == '0A' and address == '0100007F' and columns[9] in inodes:
                    ports.append(int(port,16))
            for port in ports:
                request = urllib.request.Request(
                    f'http://127.0.0.1:{port}/api/session/{external_session_id}/message?limit=12',
                    headers={'Authorization':'Basic '+base64.b64encode(b'opencode:'+password).decode()})
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(request,timeout=3) as response:
                        raw = response.read(4*1024*1024+1)
                    if len(raw)>4*1024*1024:
                        continue
                    messages = json.loads(raw).get('data')
                    if isinstance(messages,list):return messages
                except Exception:
                    continue
        except (OSError,ValueError):
            continue
    return []


def _shell_segments(command: str) -> list[list[str]]:
    """Tokenize a provider-owned shell command into simple-command segments."""
    import shlex
    lexer = shlex.shlex(str(command or ''), posix=True,
                        punctuation_chars=';&|<>\n')
    lexer.whitespace = ' \t\r'
    lexer.whitespace_split = True
    lexer.commenters = ''
    segments: list[list[str]] = []
    current: list[str] = []
    for token in lexer:
        if token in {';', '\n', '&&', '||', '|', '&'}:
            if current:
                segments.append(current)
            current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def _shell_argv(tokens: list[str]) -> list[str]:
    """Drop trailing redirections; keep the exact command and its arguments."""
    redirects = {'>', '>>', '<', '<<', '>&', '<&', '&>'}
    argv: list[str] = []
    for index, token in enumerate(tokens):
        following = tokens[index + 1] if index + 1 < len(tokens) else ''
        if token in redirects or (token.isdigit() and following in redirects):
            break
        argv.append(token)
    return argv


def shell_command_attests(command: str, expected: str) -> bool:
    """True when a provider-owned shell command runs the exact expected argv.

    Agents normally execute the plan inside a short shell wrapper, for example
    ``export BB=/opt/watch/bug-hunters/bin/bb\\n$BB auth request ... 2>&1 | head``.
    The provider record still attests the same command, but byte-for-byte string
    equality rejected it. This matcher accepts only a simple-command segment
    whose resolved executable and complete argument vector equal the canonical
    plan command. It does not accept the text as an argument to echo/printf, a
    different executable, changed arguments or a merely printed command.
    """
    import re
    import shlex
    try:
        expected_argv = shlex.split(str(expected or ''))
    except ValueError:
        return False
    if not expected_argv:
        return False
    variables: dict[str, str] = {}
    assignment = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=(.*)', re.S)
    variable = re.compile(r'\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?')
    for segment in _shell_segments(command):
        if not segment:
            continue
        index = 1 if segment[0] in {'export', 'env'} else 0
        while index < len(segment):
            match = assignment.fullmatch(segment[index])
            if not match:
                break
            variables[match.group(1)] = match.group(2)
            index += 1
        if index >= len(segment):
            continue
        argv = _shell_argv(segment[index:])
        if not argv:
            continue
        resolved = []
        for token in argv:
            match = variable.fullmatch(token)
            resolved.append(variables.get(match.group(1), token) if match else token)
        if resolved == expected_argv:
            return True
    return False


def native_request_receipt(external_session_id: str, command: str, started_at) -> str | None:
    """Attest exact command intent from provider-owned tool records, not model text."""
    from datetime import datetime, timezone
    try:
        start = datetime.fromisoformat(str(started_at).replace('Z','+00:00'))
        if start.tzinfo is None:start=start.replace(tzinfo=timezone.utc)
        minimum = start.timestamp()*1000
    except (TypeError,ValueError):
        return None
    def shell(name):
        return str(name or '').lower().split('.')[-1] in {'bash','shell','run','exec_command'}
    for message in reversed(_native_provider_messages(external_session_id)):
        content = message.get('content') or []
        if message.get('type') != 'assistant' or not isinstance(content,list):
            continue
        for part in reversed(content):
            if not isinstance(part,dict) or part.get('type')!='tool' or not part.get('id'):
                continue
            state, timing = part.get('state') or {}, part.get('time') or {}
            created = timing.get('created',0)
            if not isinstance(created,(int,float)) or state.get('status')!='completed':
                continue
            if created < 100_000_000_000:created *= 1000
            if not minimum <= created <= datetime.now(timezone.utc).timestamp()*1000+5000:
                continue
            inp = state.get('input') or {}
            if (shell(part.get('name')) and isinstance(inp,dict) and
                    shell_command_attests(inp.get('command'), command) and
                    (state.get('metadata') or {}).get('exit')==0):
                return part['id']
            if part.get('name')!='execute':
                continue
            # OpenCode execute records actual nested tool inputs in metadata.
            # Never parse its JavaScript, printed logs or target-controlled text.
            calls = (state.get('metadata') or {}).get('toolCalls') or []
            for index, call in reversed(list(enumerate(calls))):
                args = call.get('input') or {}
                if (shell(call.get('tool')) and call.get('status')=='completed' and
                        isinstance(args,dict) and
                        shell_command_attests(args.get('command'), command)):
                    return f'{part["id"]}:{index}'
    return None


def _control_status() -> dict[str, str]:
    import socket

    path = "/run/openbot/control.sock"
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect(path)
        sock.sendall(b"GET /v1/status HTTP/1.1\r\nHost: openbot\r\n"
                     b"Connection: close\r\n\r\n")
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        sock.close()
    except OSError:
        return {}
    text = b"".join(chunks).decode("utf-8", "replace")
    body = text.split("\r\n\r\n", 1)[-1]
    out = {}
    for line in body.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def memory_level() -> str:
    """OpenBot's memory level: ok, low or critical (unknown if unavailable)."""
    return _control_status().get("memory_level", "unknown")


def delivery_status(delivery_id: str) -> str | None:
    row = _query("select status from projection_deliveries where delivery_id=?",
                 (delivery_id,))
    return row[0].get("status") if row else None
