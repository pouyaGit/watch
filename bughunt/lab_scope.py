"""Exact, task-bound authorization for the selected private blind lab.

Production requests never inherit the lab exception.  The wrapper sets the
execution context only for the separate lab database and output directories.
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import socket
import uuid
from datetime import timedelta
from urllib.parse import urlsplit

from . import db, lab_hold

CONTEXT = os.environ.get("BUGHUNT_EXECUTION_CONTEXT", "juice-shop-blind")
PROGRAM = os.environ.get("BUGHUNT_LAB_PROGRAM", CONTEXT)
HOST = os.environ.get("BUGHUNT_LAB_HOST", "watch-blind-lab")
IP = os.environ.get("BUGHUNT_LAB_IP", "172.29.118.10")
PORT = int(os.environ.get("BUGHUNT_LAB_PORT", "3000"))
BASE_URL = f"http://{HOST}:{PORT}"
TOTAL_REQUEST_BUDGET = int(os.environ.get("BUGHUNT_LAB_REQUEST_LIMIT", "200"))
REFERENCE_PATTERN = re.compile(
    os.environ.get("BUGHUNT_LAB_REFERENCE_REGEX",
                   r"challenge|score.?board|hacking.?instructor|tutorial|solution"),
    re.I)
_SESSION_FIELDS = {"token", "access_token", "accesstoken", "authtoken", "jwt"}
_SENSITIVE_FIELDS = {"password", "passwd", "token", "access_token", "accesstoken",
                     "authtoken", "jwt", "secret", "authorization", "cookie"}


def enabled() -> bool:
    return os.environ.get("BUGHUNT_EXECUTION_CONTEXT", "") == CONTEXT


def hold_problem(action: str = "target access") -> str | None:
    if not enabled():
        return None
    return lab_hold.problem(action)


def task_for(task_id: str) -> dict | None:
    if not enabled() or not task_id or hold_problem():
        return None
    return db.tasks().find_one({"task_id": task_id, "lab_context": CONTEXT,
                                "program_name": PROGRAM,
                                "asset": HOST, "status": "running"},
                               {"_id": 0})


def task_spec_problem(program: str, asset: str, endpoint: str) -> str | None:
    if not enabled():
        return None
    held = hold_problem("Task creation")
    if held:
        return held
    if program != PROGRAM or asset.lower().rstrip(".") != HOST:
        return "lab Task must use the configured Program and exact host"
    try:
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "http" or parsed.hostname != HOST or parsed.port != PORT or
                parsed.username or parsed.password or parsed.fragment not in ("", "validate")):
            return "lab Task endpoint must use the exact HTTP origin and port"
        if REFERENCE_PATTERN.search(parsed.path):
            return "lab Task cannot target blind-evaluation reference material"
        addresses = {ipaddress.ip_address(row[4][0]) for row in
                     socket.getaddrinfo(HOST, PORT, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return "lab target did not resolve to the configured address"
    if addresses != {ipaddress.ip_address(IP)}:
        return "lab DNS resolution differs from the pinned address"
    return None


def url_problem(url: str, *, task_id: str, program: str | None = None) -> str | None:
    """Return a denial before traffic unless this is the exact active lab task."""
    if not enabled():
        return None
    held = hold_problem("HTTP request")
    if held:
        return held
    task = task_for(task_id)
    if not task:
        return "no active lab Task owns this request"
    if program and program != PROGRAM:
        return "program does not match the lab Task"
    try:
        parsed = urlsplit(url)
        # Chromium canonicalizes an explicit default port away (for example,
        # http://host:80/ becomes http://host/). Compare the effective port so
        # that this remains the same exact origin without widening scope.
        effective_port = parsed.port or (80 if parsed.scheme == "http" else 443)
        if (parsed.scheme != "http" or parsed.hostname != HOST or
                effective_port != PORT or parsed.username or parsed.password or
                parsed.fragment):
            return "URL is outside the exact lab origin"
        if REFERENCE_PATTERN.search(parsed.path):
            return "blind-evaluation reference material is not available to Agents"
        answers = {ipaddress.ip_address(row[4][0])
                   for row in socket.getaddrinfo(HOST, PORT, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return "lab target did not resolve to the configured address"
    if answers != {ipaddress.ip_address(IP)}:
        return "lab DNS resolution differs from the pinned address"
    return None


def reserve(task_id: str, count: int = 1) -> bool:
    """Atomically charge a bounded request allowance in the lab database."""
    if not enabled():
        return True
    if hold_problem("request budget"):
        return False
    count = max(1, int(count))
    task = task_for(task_id)
    if not task:
        return False
    configured = (task.get("budget") or {}).get("max_requests")
    budget = min(TOTAL_REQUEST_BUDGET, int(configured or TOTAL_REQUEST_BUDGET))
    result = db.db()["lab_request_budgets"].update_one(
        {"task_id": task_id, "used": {"$lte": budget - count}},
        {"$inc": {"used": count}})
    return result.modified_count == 1


def initialize_budget(task_id: str, maximum: int) -> None:
    if enabled():
        db.db()["lab_request_budgets"].update_one(
            {"task_id": task_id},
            {"$setOnInsert": {"task_id": task_id, "used": 0,
                               "budget": min(TOTAL_REQUEST_BUDGET, int(maximum))}},
            upsert=True)
        db.db()["lab_http_sessions"].create_index(
            "expires_at", expireAfterSeconds=0, name="lab_http_session_expiry")


def release(task_id: str, count: int = 1) -> None:
    if enabled() and task_id:
        db.db()["lab_request_budgets"].update_one(
            {"task_id": task_id}, {"$inc": {"used": -max(0, int(count))}})


def usage(task_id: str) -> dict:
    if not enabled():
        return {}
    row = db.db()["lab_request_budgets"].find_one({"task_id": task_id}, {"_id": 0})
    return row or {"task_id": task_id, "used": 0, "budget": TOTAL_REQUEST_BUDGET}


def expand_identity_placeholders(task_id: str, body: str) -> str:
    """Fill generic disposable-account placeholders without exposing secrets."""
    if not enabled() or not any(marker in body for marker in
                                ("{{LAB_EMAIL}}", "{{LAB_USERNAME}}", "{{LAB_PASSWORD}}")):
        return body
    if not task_for(task_id):
        raise ValueError("no active lab Task owns this request")
    collection = db.db()["lab_http_sessions"]
    row = collection.find_one({"task_id": task_id}) or {}
    email = row.get("lab_email") or f"watch-{uuid.uuid4().hex[:12]}@example.invalid"
    username = row.get("lab_username") or email.split("@", 1)[0]
    password = row.get("lab_password") or secrets.token_urlsafe(24)
    collection.update_one({"task_id": task_id}, {"$set": {
        "task_id": task_id, "lab_email": email, "lab_username": username,
        "lab_password": password, "updated_at": db.utcnow(),
        "expires_at": db.utcnow().replace(microsecond=0) + timedelta(hours=2),
    }}, upsert=True)
    return (body.replace("{{LAB_EMAIL}}", email)
            .replace("{{LAB_USERNAME}}", username)
            .replace("{{LAB_PASSWORD}}", password))


def request_session_headers(task_id: str) -> dict[str, str]:
    """Return only the task's lab-local auth context to the guarded transport."""
    if not enabled() or not task_for(task_id):
        return {}
    row = db.db()["lab_http_sessions"].find_one({"task_id": task_id}) or {}
    expires_at = row.get("expires_at")
    # PyMongo commonly returns stored datetimes as naive UTC values even when
    # timezone-aware datetimes were written. Normalize both sides to naive UTC.
    if expires_at is not None and getattr(expires_at, "tzinfo", None) is not None:
        expires_at = expires_at.replace(tzinfo=None)
    now = db.utcnow()
    if getattr(now, "tzinfo", None) is not None:
        now = now.replace(tzinfo=None)
    if expires_at and expires_at <= now:
        clear_session(task_id)
        return {}
    headers: dict[str, str] = {}
    if row.get("bearer"):
        headers["Authorization"] = "Bearer " + str(row["bearer"])
    if row.get("cookie"):
        headers["Cookie"] = str(row["cookie"])
    return headers


def capture_response_session(task_id: str, headers: dict, body: str) -> None:
    """Keep app-issued credentials task-bound and out of returned evidence."""
    if not enabled() or not task_for(task_id):
        return
    values: dict[str, str] = {}
    try:
        import json
        payload = json.loads(body)
    except (TypeError, ValueError):
        payload = None

    def visit(value):
        if isinstance(value, dict):
            for key, item in value.items():
                normalized = re.sub(r"[^a-z0-9_]", "", str(key).lower())
                if normalized in _SESSION_FIELDS and isinstance(item, str) and item:
                    values["bearer"] = item
                else:
                    visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)
    visit(payload)
    set_cookie = next((str(value) for key, value in headers.items()
                       if str(key).lower() == "set-cookie"), "")
    if set_cookie:
        cookie = set_cookie.split(";", 1)[0].strip()
        if cookie and "=" in cookie:
            values["cookie"] = cookie
    if values:
        db.db()["lab_http_sessions"].update_one(
            {"task_id": task_id}, {"$set": {**values, "task_id": task_id,
                "updated_at": db.utcnow(),
                "expires_at": db.utcnow().replace(microsecond=0) + timedelta(hours=2)}},
            upsert=True)


def clear_session(task_id: str) -> None:
    if enabled() and task_id:
        db.db()["lab_http_sessions"].delete_one({"task_id": task_id})


def redact_body(body: str) -> str:
    """Redact credentials from JSON evidence while preserving response shape."""
    try:
        import json
        payload = json.loads(body)
    except (TypeError, ValueError):
        return body

    def clean(value):
        if isinstance(value, dict):
            return {key: ("<redacted>" if
                          (str(key).lower().replace("-", "_") in _SENSITIVE_FIELDS or
                           "password" in str(key).lower() or
                           "token" in str(key).lower()) else clean(item))
                    for key, item in value.items()}
        if isinstance(value, list):
            return [clean(item) for item in value]
        return value
    return json.dumps(clean(payload), ensure_ascii=False, separators=(",", ":"))
