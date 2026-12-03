"""Authentication Broker for agent-driven login.

The broker no longer owns a Chromium profile and it contains no CSS selectors.
The OpenBot agent drives its own persistent browser tab through the native
`openbot_browser` tools (snapshot -> decide -> type/click/submit_secret), while
this service:

* stores credentials encrypted (never in prompts, Mongo or logs),
* answers OpenBot's secure secret card over the local CDP bridge with the
  password, Gmail OTP, fixture OTP or TOTP,
* tracks the login attempt state machine and its limits,
* exports the authenticated cookies/state from the live OpenBot browser into an
  encrypted session for every specialist,
* detects expiry and resumes only the tasks that waited for that context.

The only browser is OpenBot's.  Playwright here is a CDP client and an HTTP
request context, never a second Chromium launch.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlparse, urlsplit, urlunsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from . import auth, cdp, config, db, dell_playwright, gmail_otp, guard, login, notify, tasks, vault

APP = FastAPI(title="Watch Authentication Broker", docs_url=None, redoc_url=None)


@APP.on_event("startup")
def _ensure_private_storage() -> None:
    # This service runs as root and owns Vault, browser-profile and session
    # storage. Non-root hunting workers must never initialise these paths.
    config.ensure_private_dirs()


@APP.on_event("shutdown")
def _shutdown_optional_backends() -> None:
    try:
        dell_playwright.shutdown()
    except Exception:
        pass

SESSION_TTL_HOURS = 12
MAX_BODY = 200_000
LOGIN_ERROR_CLASSIFICATION_VERSION = "broker-login-errors-v1"
RESOURCE_REF_EXECUTION_VERSION = "dell-resource-ref-execution-v1"
_locks: dict[str, threading.Lock] = {}
_auth_transport_slots = threading.BoundedSemaphore(2)
_otp_inbox: dict[str, dict[str, Any]] = {}
_otp_lock = threading.Lock()
_captcha_inbox: dict[str, dict[str, Any]] = {}
_captcha_lock = threading.Lock()


# --- tokens ----------------------------------------------------------------

def _read_token(name: str) -> str:
    path = Path(f"/etc/bughunt/{name}")
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _check(token: str, expected: str) -> bool:
    return bool(expected) and hmac.compare_digest(token, expected)


def agent_auth(authorization: str = Header(default="")) -> str:
    token = authorization.removeprefix("Bearer ").strip()
    if not _check(token, _read_token("broker.token")):
        raise HTTPException(status_code=401, detail="unauthorized")
    return "agent"


def admin_auth(authorization: str = Header(default="")) -> str:
    token = authorization.removeprefix("Bearer ").strip()
    if not (_check(token, _read_token("broker.token")) or
            _check(token, _read_token("admin.token"))):
        raise HTTPException(status_code=401, detail="unauthorized")
    return "admin"


def _is_admin(authorization: str) -> bool:
    token = authorization.removeprefix("Bearer ").strip()
    return _check(token, _read_token("admin.token"))


def _login_retry_after_seconds(exc: login.LoginRefused) -> int:
    seconds = max(0, int(getattr(exc, "retry_after", 0) or 0))
    next_at = getattr(exc, "next_attempt_at", None)
    if next_at:
        try:
            seconds = max(seconds, int((next_at - db.utcnow()).total_seconds() + 0.999))
        except (TypeError, ValueError, OverflowError):
            pass
    return max(1, seconds) if seconds else 0


def _safe_target_diagnostic(evidence: dict[str, Any] | None) -> dict[str, Any]:
    """Return only structured, non-secret HTTP metadata from the target."""
    evidence = evidence or {}
    allowed = ("source", "status", "classification", "navigation_stage",
               "final_url", "redirect_classification", "retry_after_seconds",
               "challenge_classification", "observed_at")
    out = {key: evidence[key] for key in allowed if key in evidence}
    safe_header_names = {"content-type", "server", "via", "retry-after",
                         "x-akamai-request-id", "x-akamai-error",
                         "x-akamai-transformed", "location"}
    headers = evidence.get("response_headers") or {}
    if isinstance(headers, dict):
        out["response_headers"] = {
            str(key).lower(): config.redact(str(value))[:200]
            for key, value in headers.items()
            if str(key).lower() in safe_header_names
        }
    chain = evidence.get("redirect_chain") or []
    if isinstance(chain, list):
        out["redirect_chain"] = [
            {key: config.redact(str(row.get(key) or ""))[:300]
             for key in ("status", "url", "redirect_to") if key in row}
            for row in chain[-12:] if isinstance(row, dict)
        ]
    return out


def _login_refusal_http_exception(exc: login.LoginRefused) -> HTTPException:
    code = str(getattr(exc, "code", "") or "login_refused")
    message = config.redact(str(exc))[:600]
    evidence = _safe_target_diagnostic(getattr(exc, "evidence", None))
    target_status = getattr(exc, "http_status", None) or evidence.get("status")
    if code in {"target_access_denied", "target_rate_limited"} or target_status in {403, 429}:
        status = 429 if target_status == 429 else 403
        retry_after = (evidence.get("retry_after_seconds") or
                       getattr(exc, "retry_after", 0) or 0)
        headers = {"Retry-After": str(max(1, int(retry_after)))} if status == 429 and retry_after else None
        return HTTPException(status_code=status, headers=headers, detail={
            "code": "TARGET_ACCESS_DENIED", "reason_code": code,
            "message": message, "target": evidence})
    retry_after = _login_retry_after_seconds(exc)
    if retry_after:
        next_at = getattr(exc, "next_attempt_at", None)
        try:
            next_iso = db.iso(next_at) if next_at else None
        except Exception:
            next_iso = None
        return HTTPException(status_code=429,
            headers={"Retry-After": str(retry_after)},
            detail={"code": "BROKER_COOLDOWN", "reason_code": code,
                    "message": message, "retry_after_seconds": retry_after,
                    "next_attempt_at": next_iso})
    status = 409 if code == "account_login_active" else 400
    return HTTPException(status_code=status,
        detail={"code": "BROKER_LOGIN_REFUSED", "reason_code": code,
                "message": message})


def _authorization_refusal_http_exception(exc: Exception) -> HTTPException:
    return HTTPException(status_code=403,
        detail={"code": "BROKER_AUTHORIZATION_REFUSED",
                "reason_code": "owner_thread_agent_gate",
                "message": config.redact(str(exc))[:600]})


def any_auth(authorization: str = Header(default="")) -> str:
    """Broker token for WATCH_AUTH_SESSION, or admin token for the owner CLI."""
    token = authorization.removeprefix("Bearer ").strip()
    if (_check(token, _read_token("broker.token")) or
            _check(token, _read_token("admin.token"))):
        return "ok"
    raise HTTPException(status_code=401, detail="unauthorized")


# --- helpers ---------------------------------------------------------------

def _key(target: str, account: str) -> str:
    return auth.session_key(target, account)


def _session(target: str, account: str) -> dict[str, Any] | None:
    return db.auth_sessions().find_one({"target": target, "account": account})


def _account(target: str, account: str) -> dict[str, Any] | None:
    return db.auth_accounts().find_one({"target": target, "account": account})


def _upsert_session(target: str, account: str, *, status: str,
                    expires_at=None, state_handle: str | None = None) -> dict[str, Any]:
    now = db.utcnow()
    doc = db.auth_sessions().find_one_and_update(
        {"target": target, "account": account},
        {"$set": {"status": status, "updated_at": now, "expires_at": expires_at,
                  "storage_state_handle": state_handle,
                  "session_id": _key(target, account)},
         "$setOnInsert": {"created_at": now, "request_count": 0,
                          "last_check_at": None}},
        upsert=True, return_document=True,
    )
    return doc


def _resolve_requests(target: str, account: str, status: str, detail: dict[str, Any]) -> None:
    for req in db.auth_requests().find({"target": target, "account": account,
                                        "status": {"$in": ["pending", "in_progress",
                                                            "awaiting_otp",
                                                            "awaiting_manual"]}}):
        auth.update_request(req["request_id"], status, detail)


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    for key, value in (headers or {}).items():
        low = key.lower()
        if config.sensitive_field(low):
            out[key] = "<redacted>"
        else:
            out[key] = config.redact(str(value))[:500]
    return out


def _redact_session_material(text: str, *states: dict[str, Any]) -> str:
    """Keep echoed cookie/token values inside the Broker, even without labels."""
    values = set()
    for state in states:
        for cookie in state.get("cookies") or []:
            value = cookie.get("value")
            if isinstance(value, str) and value:
                values.add(value)
        for origin in state.get("origins") or []:
            for item in origin.get("localStorage") or []:
                value = item.get("value")
                if (config.sensitive_field(item.get("name", "")) and
                        isinstance(value, str) and value):
                    values.add(value)

    def mask(text):
        for value in sorted(values, key=len, reverse=True):
            if len(value) >= 8:
                text = text.replace(value, "<redacted>")
            else:
                # Do not replace a short cookie inside an unrelated word/ID.
                text = re.sub(r"(?<!\w)" + re.escape(value) + r"(?!\w)",
                              "<redacted>", text)
        return text

    def scrub(value):
        if isinstance(value, dict):
            return {mask(key): scrub(item) for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            return mask(value)
        return "<redacted>" if str(value) in values else value

    try:
        decoded = json.loads(text)
    except RecursionError:
        return "<redacted: deeply nested structured response>"
    except (ValueError, TypeError):
        return config.redact(mask(text))
    try:
        return config.redact(json.dumps(scrub(decoded), ensure_ascii=False))
    except RecursionError:
        return "<redacted: deeply nested structured response>"


def _safe_auth_check_url(value: str) -> str:
    """Keep endpoint provenance while dropping IDs and all query values."""
    parsed = urlsplit(str(value or ""))
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    path = unquote(parsed.path or "/")
    path = re.sub(r"(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "{email}", path)
    safe_parts = []
    for part in path.split("/"):
        if (re.fullmatch(r"(?i)[0-9a-f]{8}-[0-9a-f-]{27,}", part) or
                re.fullmatch(r"\d{3,}", part) or
                (len(part) >= 16 and re.fullmatch(r"[A-Za-z0-9_-]+", part)
                 and re.search(r"\d", part))):
            part = "{id}"
        safe_parts.append(part)
    safe_path = "/".join(safe_parts)
    names = []
    for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
        key = re.sub(r"[^A-Za-z0-9_-]", "_", key)[:80] or "{key}"
        names.append(key)
    safe_query = "&".join(f"{key}=<redacted>" for key in sorted(set(names))[:40])
    return urlunsplit((parsed.scheme.lower(), host, safe_path, safe_query, ""))


def _host_check_access_class(status: int | None, reason: str | None,
                             headers: dict[str, str], body: str) -> str:
    """Separate session evidence from endpoint denial and explicit WAF signals."""
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    text = (body or "").lower()
    if status == 429:
        return "RATE_LIMITED"
    if reason and reason.startswith("login_redirect"):
        return "AUTH_REDIRECT"
    if reason and reason.startswith("authorization_error"):
        return "AUTHORIZATION_DENIED"
    if status == 401 or (reason and reason.startswith("auth_error")):
        return "AUTH_REQUIRED"
    if status == 403:
        explicit_waf = (
            lower.get("cf-mitigated", "").lower() == "challenge" or
            (any(key.startswith("x-akamai-") for key in lower) and
             any(marker in text for marker in ("access denied", "edgesuite", "reference #"))) or
            ("akamai" in text and
             any(marker in text for marker in ("access denied", "edgesuite", "reference #"))) or
            "edgesuite" in text or "reference #" in text
        )
        return "TARGET_WAF_BLOCK" if explicit_waf else "ACCESS_DENIED_UNCLASSIFIED"
    if reason and reason.startswith("session_expired"):
        return "SESSION_EXPIRED"
    if reason and reason.startswith("no_cookies_for_host"):
        return "SESSION_SCOPE_MISMATCH"
    if reason and reason.startswith("session_state_missing"):
        return "SESSION_STATE_MISSING"
    if status is not None and status >= 500:
        return "TARGET_ERROR"
    if reason is None:
        return "ENDPOINT_ACCEPTED"
    if status is None:
        return "NETWORK_ERROR"
    return "AUTH_STATE_UNKNOWN"


def _resource_task_endpoint_matches(task_endpoint: str, request_template: str) -> bool:
    """Require the Broker URL to preserve the Candidate's exact path/query."""
    candidate = str(task_endpoint or "")
    if "://" not in candidate:
        candidate = "https://www.dell.com" + (
            candidate if candidate.startswith("/") else "/" + candidate)
    expected = urlsplit(candidate)
    requested = urlsplit(request_template)
    if (expected.scheme.lower() != "https" or
            (expected.hostname or "").lower() != "www.dell.com" or
            expected.port is not None or expected.username or expected.password or
            expected.fragment or requested.scheme.lower() != "https" or
            (requested.hostname or "").lower() != "www.dell.com" or
            requested.port is not None or requested.username or requested.password or
            requested.fragment):
        return False

    def normalize_path(value: str) -> str:
        decoded = unquote(value or "/")
        return re.sub(r"\{(?:id|resource_id)\}", "{resource_id}",
                      decoded, flags=re.I)

    def normalize_query(value: str) -> list[tuple[str, str]]:
        return sorted((key, re.sub(r"\{(?:id|resource_id)\}", "{resource_id}",
                                   val, flags=re.I))
                      for key, val in parse_qsl(value, keep_blank_values=True))

    candidate_path = normalize_path(expected.path)
    request_path = normalize_path(requested.path)
    return (candidate_path == request_path and
            candidate_path.count("{resource_id}") +
            "&".join(value for _, value in normalize_query(expected.query)).count(
                "{resource_id}") == 1 and
            normalize_query(expected.query) == normalize_query(requested.query))


def _host_allowed(url: str, account: dict[str, Any]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    allowed = [h.lower() for h in (account.get("allowed_hosts") or [])]
    if not allowed:
        target = (account.get("target") or "").lower()
        if target and (host == target or host.endswith("." + target)):
            allowed = [target]
    def matches(value: str) -> bool:
        exact = value.startswith("=")
        value = value.lstrip("=*.").lstrip(".")
        return host == value if exact else (host == value or host.endswith("." + value))
    if not any(matches(a) for a in allowed):
        return False
    if account.get("allow_private_hosts"):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
    return True


def _safe_url(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    host = parsed.hostname or ""
    if parsed.port:
        host += f":{parsed.port}"
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


def _write_evidence(session_key: str, text: str) -> str:
    config.ensure_dirs()
    directory = config.REPORTS / "evidence" / session_key
    directory.mkdir(parents=True, exist_ok=True)
    name = f"{db.utcnow():%Y%m%dT%H%M%S}-{secrets.token_hex(3)}.txt"
    path = directory / name
    path.write_text(config.redact(text), encoding="utf-8")
    path.chmod(0o640)
    try:
        import grp
        os.chown(path, 0, grp.getgrnam("openbot").gr_gid)
    except Exception:
        pass
    return str(path)


def _totp(seed: str, digits: int = 6, period: int = 30) -> str:
    key = base64.b32decode(seed.upper().replace(" ", ""))
    counter = int(time.time() // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def _request_context(state: dict[str, Any], headers: dict[str, str] | None = None):
    raise RuntimeError('unguarded_authenticated_transport_disabled; use_watch_guard')


def _dispose_request_context(pw, ctx) -> None:
    """Stop the driver even when disposing its request context fails."""
    try:
        ctx.dispose()
    except Exception:
        pass
    finally:
        try:
            pw.stop()
        except Exception:
            pass


# --- models ----------------------------------------------------------------

class AccountIn(BaseModel):
    target: str = Field(min_length=3, max_length=200)
    account: str = Field(min_length=1, max_length=80)
    username: str = Field(min_length=1, max_length=300)
    password: str = Field(min_length=1, max_length=500)
    login_url: str
    username_selector: str = 'input[type="email"], input[name="username"], #username'
    password_selector: str = 'input[type="password"], #password'
    submit_selector: str = 'button[type="submit"], input[type="submit"]'
    otp_selector: str = 'input[name*="otp" i], input[name*="code" i], input[autocomplete="one-time-code"]'
    otp_submit_selector: str = 'button[type="submit"], input[type="submit"]'
    success_url_contains: str = ""
    success_selector: str = ""
    logged_out_url_contains: str = "/login"
    check_url: str = ""
    # Do not assume an OTP factor. The observed page must request one, and
    # only an explicitly configured source may answer it.
    otp_mode: str = "none"
    otp_source: str = ""
    gmail_mailbox_id: str = "primary"
    # Zero disables artificial per-account quota enforcement. Positive values
    # are honored only when the corresponding explicit flag is set.
    max_attempts_per_15m: int = 0
    max_attempts_per_15m_explicit: bool = False
    max_attempts_per_day: int = 0
    max_attempts_per_day_explicit: bool = False
    totp_seed: str = ""
    gmail_allowlist: list[str] = Field(default_factory=list)
    gmail_subject_hints: list[str] = Field(default_factory=lambda: ["code", "verification", "OTP"])
    allowed_hosts: list[str] = Field(default_factory=list)
    allow_private_hosts: bool = False
    dispatch_enabled: bool = True
    browser_profile_id: str = ""
    identity_marker: str = ""
    # Optional GET-only authenticated URL used to prove the account identity.
    # It must be same-origin (or CORS-readable) and never a form endpoint.
    identity_check_url: str = ""
    # "consumer" or "premier" enables the read-only redirect-flow preflight.
    # Empty/"auto" leaves the flow unchecked for targets without a known split.
    login_flow: str = ""
    # "openbot" (default) or the optional standalone "playwright_dell" backend.
    login_backend: str = ""
    # "fresh" matches the proven Hermes temporary context; "persistent" is
    # optional and must not be used for a fresh Dell login.
    playwright_profile_mode: str = "fresh"
    # Optional per-account Playwright profile directory (persistent mode only).
    playwright_profile_dir: str = ""
    ttl_hours: int = SESSION_TTL_HOURS


class LoginIn(BaseModel):
    target: str
    account: str
    request_id: str | None = None
    login_url: str | None = None


class AttemptIn(BaseModel):
    target: str
    account: str
    login_url: str | None = None
    task_id: str | None = None


class StateIn(BaseModel):
    state: str
    evidence: str = ""
    trusted_device: str = ""


class ApplicationIn(BaseModel):
    cookie_names: list[str] = Field(default_factory=list, max_length=8)


class AbortIn(BaseModel):
    reason: str = "aborted by agent"


class PlaywrightContinueIn(BaseModel):
    """No secret is accepted here; the owner answer is stored server-side."""
    captcha_solution: str = ""


class PlaywrightAnswerIn(BaseModel):
    """Owner-only CAPTCHA answer. Never returned to the agent or logs."""
    answer: str = Field(min_length=1, max_length=120)


class MailboxAssignIn(BaseModel):
    mailbox_id: str = Field(min_length=2, max_length=40)


class AdminSecretIn(BaseModel):
    request_id: str
    agent_id: str
    target: str
    account: str
    method: str = "password"
    secret: str | None = None
    decision: str = "submit"


class VerifyHostIn(BaseModel):
    host: str
    program: str = ""
    account: str = ""
    url: str = ""
    force: bool = False
    task_id: str = ''
    agent_id: str = ''
    delivery_id: str = ''
    approval_sha256: str = ''


class RequestIn(BaseModel):
    target: str
    account: str
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    follow_redirects: bool = False
    max_bytes: int = 60_000
    resource_ref: str | None = None
    resource_owner_account: str | None = None
    task_id: str | None = None
    agent_id: str = ''
    delivery_id: str = ''
    approval_sha256: str = ''


class CheckerBaselineIn(BaseModel):
    task_id: str = Field(min_length=1, max_length=80)
    agent_id: str = Field(min_length=1, max_length=100)

    class Config:
        extra = "forbid"


class OtpIn(BaseModel):
    target: str
    account: str
    attempt_id: str
    code: str = Field(min_length=4, max_length=10)


class BrowserIn(BaseModel):
    target: str
    account: str
    url: str
    wait_ms: int = 1500
    script: str | None = None
    max_html: int = 120_000
    capture_network: bool = True
    task_id: str = ''
    agent_id: str = ''
    delivery_id: str = ''


class ImportIn(BaseModel):
    target: str
    account: str
    storage_state: dict[str, Any]
    ttl_hours: int = SESSION_TTL_HOURS


# --- endpoints -------------------------------------------------------------

@APP.get("/health")
def health():
    boxes = gmail_otp.list_public()
    return {"status": "ok", "time": db.iso(), "gmail": gmail_otp.configured(),
            "capabilities": {"dell_profile_identity_v1": True, "dell_recovery_v1": True,
                             "task_bound_authenticated_http": guard.AUTH_REQUEST_VERSION,
                             "authenticated_browser_enabled": False,
                             "dell_profile_identity_v2": True, "dell_identity_operations_v1": True,
                             "dell_inline_profile_identity_v3": True, "dell_identity_lifecycle_v2": True,
                             "dell_state_writeback_v1": dell_playwright.STATE_WRITEBACK_VERSION,
                             "dell_authenticated_resource_evidence_v1": dell_playwright.RESOURCE_EVIDENCE_VERSION,
                             "dell_resource_ref_execution_v1": False,
                             "persistent_dell_agent_routes_enabled": False,
                             "checker_baseline_v1": "checker-baseline-v1",
                             "broker_login_error_classification_v1": LOGIN_ERROR_CLASSIFICATION_VERSION,
                             "authentication_without_ui_identity_v1": True},
            "gmail_mailboxes": {"total": len(boxes),
                                "active": sum(1 for b in boxes if b.get("status") == "active")},
            "cdp": cdp.cdp_available(),
            "sessions": db.auth_sessions().estimated_document_count(),
            "login_attempts": db.db()["login_attempts"].estimated_document_count()}


@APP.get("/v1/accounts")
def list_accounts(_: str = Depends(admin_auth)):
    rows = db.auth_accounts().find({}, {"_id": 0, "username": 0})
    return {"accounts": [{**row, "has_password": True} for row in rows]}


@APP.post("/v1/accounts")
def save_account(payload: AccountIn, authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    target = payload.target.strip().lower()
    account = payload.account.strip()
    program = db.resolve_watch_program(target) or ""
    if program:
        duplicate_origin = next(
            (row.get("target") for row in auth.accounts_for_program(program)
             if row.get("account") == account and row.get("target") != target),
            None)
        if duplicate_origin:
            raise HTTPException(
                status_code=409,
                detail=(f"account {account} already belongs to authentication origin "
                        f"{duplicate_origin}; do not create a subdomain copy"))
    account_id = _key(target, account)
    login_flow = (payload.login_flow or "").strip().lower()
    if login_flow in {"auto"}:
        login_flow = ""
    if login_flow not in {"", "consumer", "premier"}:
        raise HTTPException(status_code=400,
                            detail="login_flow must be consumer, premier or empty")
    login_backend = (payload.login_backend or "openbot").strip().lower()
    if login_backend in {"", "agent"}:
        login_backend = "openbot"
    if login_backend not in {"openbot", "playwright_dell"}:
        raise HTTPException(status_code=400,
                            detail="login_backend must be openbot or playwright_dell")
    profile_mode = (payload.playwright_profile_mode or "fresh").strip().lower()
    if profile_mode not in {"fresh", "persistent"}:
        raise HTTPException(status_code=400,
                            detail="playwright_profile_mode must be fresh or persistent")
    source = payload.otp_source or payload.otp_mode or "none"
    mailbox_id = (payload.gmail_mailbox_id or "primary").strip().lower()
    if source == "gmail" and not gmail_otp.get_mailbox(mailbox_id):
        raise HTTPException(status_code=400,
                            detail=f"gmail mailbox '{mailbox_id}' is not configured")
    now = db.utcnow()
    vault.put(f"account-{account_id}", {
        "password": payload.password,
        "totp_seed": payload.totp_seed,
    })
    doc = payload.model_dump(exclude={"password", "totp_seed"})
    doc.update({
        "account_id": account_id,
        "login_flow": login_flow,
        "login_backend": login_backend,
        "playwright_profile_mode": profile_mode,
        "target": target,
        "account": account,
        "gmail_allowlist": [a.lower() for a in payload.gmail_allowlist],
        "gmail_mailbox_id": mailbox_id,
        "has_totp": bool(payload.totp_seed),
        "secret_handle": f"account-{account_id}",
        # Only an explicitly supplied value is an owner override.  The default
        # 15 is still written so every account has a concrete value.
        "max_attempts_per_day_explicit": (
            "max_attempts_per_day" in payload.model_fields_set),
        "created_at": now,
        "updated_at": now,
    })
    db.auth_accounts().update_one({"target": target, "account": account},
                                  {"$set": doc}, upsert=True)
    return {"ok": True, "account_id": account_id,
            "target": target, "account": account}


@APP.delete("/v1/accounts/{target}/{account}")
def delete_account(target: str, account: str, authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    doc = _account(target, account)
    if not doc:
        raise HTTPException(status_code=404, detail="not found")
    vault.delete(doc["secret_handle"])
    vault.delete(f"state-{_key(target, account)}")
    db.auth_accounts().delete_one({"target": target, "account": account})
    db.auth_sessions().delete_one({"target": target, "account": account})
    return {"ok": True}


@APP.post("/v1/accounts/{target}/{account}/mailbox")
def assign_mailbox(target: str, account: str, payload: MailboxAssignIn,
                   authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    doc = _account(target, account)
    if not doc:
        raise HTTPException(status_code=404, detail="account not configured")
    mailbox_id = payload.mailbox_id.strip().lower()
    if not gmail_otp.get_mailbox(mailbox_id):
        raise HTTPException(status_code=400,
                            detail=f"gmail mailbox '{mailbox_id}' is not configured")
    db.auth_accounts().update_one(
        {"target": target, "account": account},
        {"$set": {"gmail_mailbox_id": mailbox_id, "updated_at": db.utcnow()}},
    )
    return {"ok": True, "target": target, "account": account,
            "gmail_mailbox_id": mailbox_id}


@APP.get("/v1/sessions")
def list_sessions(_: str = Depends(admin_auth)):
    return {"sessions": auth.sessions()}


@APP.get("/v1/sessions/{target}/{account}")
def session_detail(target: str, account: str, _: str = Depends(admin_auth)):
    doc = _session(target, account)
    if not doc:
        raise HTTPException(status_code=404, detail="not found")
    doc.pop("_id", None)
    doc.pop("storage_state_handle", None)
    return doc


@APP.post("/v1/login/start")
def login_start(payload: LoginIn, authorization: str = Header(default="")):
    """Owner-only entry point: queue an approved agent-driven login."""
    if not _is_admin(authorization):
        raise _authorization_refusal_http_exception(
            PermissionError("owner/admin authorization gate refused the request"))
    try:
        attempt = login.start(target=payload.target, account=payload.account,
                              requested_by="owner", login_url=payload.login_url,
                              approved=True)
    except login.LoginRefused as exc:
        raise _login_refusal_http_exception(exc)
    if attempt.get("backend") == "playwright_dell":
        return {"ok": True, "status": "playwright_ready", **attempt,
                "note": "WATCH_AUTH_SESSION owns this task. The agent must use "
                        "`bb login playwright-open/continue`; the Broker owns "
                        "the Playwright browser."}
    return {"ok": True, "status": "agent_required", **attempt,
            "note": "WATCH_AUTH_SESSION will drive the OpenBot browser; "
                    "the Coordinator dispatches the queued task."}


@APP.post("/v1/login/attempts")
def create_attempt(payload: AttemptIn, _: str = Depends(agent_auth)):
    try:
        return login.start(target=payload.target, account=payload.account,
                           requested_by="agent", task_id=payload.task_id,
                           login_url=payload.login_url)
    except login.LoginRefused as exc:
        raise _login_refusal_http_exception(exc)


@APP.get("/v1/login/attempts")
def list_attempts(_: str = Depends(agent_auth)):
    return {"attempts": login.list_attempts()}


@APP.get("/v1/login/admission/{target}/{account}")
def login_admission(target: str, account: str, _: str = Depends(agent_auth)):
    """Read-only admission decision; never starts or consumes a login attempt."""
    try:
        result = login.admission(target, account)
    except login.LoginRefused as exc:
        return {"allowed": False, "code": exc.code, "reason": str(exc),
                "next_attempt_at": db.iso(exc.next_attempt_at)
                if exc.next_attempt_at else None,
                "permanent": exc.permanent}
    result["next_attempt_at"] = (db.iso(result["next_attempt_at"])
                                 if result.get("next_attempt_at") else None)
    result.pop("doc", None)
    return result


@APP.post("/v1/login/by-task/{task_id}/start")
def mark_login_started(task_id: str, _: str = Depends(agent_auth)):
    return login.mark_started_for_task(task_id) or {"ok": True, "already": True}


@APP.get("/v1/login/attempts/{attempt_id}")
def show_attempt(attempt_id: str, _: str = Depends(agent_auth)):
    try:
        return login.show(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@APP.get("/v1/login/attempts/{attempt_id}/identity")
def attempt_identity(attempt_id: str, _: str = Depends(agent_auth)):
    try:
        return login.identity(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@APP.get("/v1/login/attempts/{attempt_id}/diagnose")
def diagnose_attempt(attempt_id: str, _: str = Depends(agent_auth)):
    try:
        return login.diagnose(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@APP.post("/v1/login/attempts/{attempt_id}/state")
def set_attempt_state(attempt_id: str, payload: StateIn, _: str = Depends(agent_auth)):
    try:
        return login.update_state(attempt_id, payload.state, payload.evidence,
                                  trusted_device=payload.trusted_device)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post("/v1/login/attempts/{attempt_id}/dispatch")
def dispatch_attempt(attempt_id: str, _: str = Depends(agent_auth)):
    try:
        return login.dispatch_attempt(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post("/v1/login/attempts/{attempt_id}/commit")
def commit_attempt(attempt_id: str, _: str = Depends(agent_auth)):
    try:
        return login.commit(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post("/v1/login/attempts/{attempt_id}/finalize")
def finalize_attempt(attempt_id: str, _: str = Depends(agent_auth)):
    """Idempotent Broker-side post-login finalization (normally automatic)."""
    try:
        return login.finalize_attempt(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post('/v1/login/attempts/{attempt_id}/application')
def observe_application(attempt_id: str, payload: ApplicationIn, _: str = Depends(agent_auth)):
    try:
        return login.observe_application(attempt_id, payload.cookie_names)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post('/v1/login/attempts/{attempt_id}/portal')
def observe_portal(attempt_id: str, payload: ApplicationIn, _: str = Depends(agent_auth)):
    try:
        return login.observe_portal(attempt_id, payload.cookie_names)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post("/v1/login/expire")
def expire_login_attempts(_: str = Depends(admin_auth)):
    """Run the Broker's own expiry path (also closes Playwright contexts)."""
    return {"expired": login.expire_stale()}


@APP.post("/v1/login/recover")
def recover_login_queue(_: str = Depends(agent_auth)):
    return {"stuck": login.recover_stuck(), "promoted": login.promote_next(),
            "attempts": login.list_attempts(50)}


@APP.post("/v1/login/cleanup-test")
def cleanup_test_attempts(_: str = Depends(agent_auth)):
    return login.cleanup_test()


@APP.post("/v1/login/attempts/{attempt_id}/abort")
def abort_attempt(attempt_id: str, payload: AbortIn, _: str = Depends(agent_auth)):
    return login.abort(attempt_id, payload.reason)


def _playwright_attempt(attempt_id: str) -> dict[str, Any]:
    doc = login.get(attempt_id)
    if not doc:
        raise HTTPException(status_code=404, detail="unknown login attempt")
    if (doc.get("backend") or "openbot") != "playwright_dell":
        raise HTTPException(status_code=409,
                            detail="attempt is not using the Playwright Dell backend")
    # Owner-authorized six-account acceptance re-enabled the Dell login
    # control plane.  It remains bound to this attempt/account and only the
    # configured Dell origin; hunting traffic still has to pass the task-bound
    # authenticated request path below.
    return doc


def _captcha_take(attempt_id: str) -> str:
    with _captcha_lock:
        entry = _captcha_inbox.pop(attempt_id, None)
        return str((entry or {}).get("answer") or "")


def _captcha_clear(attempt_id: str) -> None:
    with _captcha_lock:
        _captcha_inbox.pop(attempt_id, None)


def _task_status(task_id: str | None) -> str:
    if not task_id:
        return ""
    return str((tasks.get(task_id) or {}).get("status") or "")


@APP.post("/v1/login/playwright/{attempt_id}/open")
def playwright_open(attempt_id: str, _: str = Depends(agent_auth)):
    """Agent tool: open the Dell page through the Broker's Playwright backend."""
    doc = _playwright_attempt(attempt_id)
    if doc.get("state") in login.TERMINAL or (doc.get("state") in login.REVIEW_STATES and doc.get("recovery_checkpoint")):
        raise HTTPException(status_code=409, detail="existing_attempt_requires_identity_verification; do not reopen login")
    try:
        login.update_state(attempt_id, "PAGE_LOADING",
                           "Playwright is opening the Dell consumer page")
    except login.LoginRefused:
        pass
    try:
        result = dell_playwright.backend().open_login(
            doc["target"], doc["account"], attempt_id)
    except dell_playwright.DellPlaywrightError as exc:
        try:
            login.update_state(attempt_id, "LOGIN_FAILED",
                               f"playwright open failed: {exc}")
        except login.LoginRefused:
            pass
        dell_playwright.close_if_started(doc["target"], doc["account"])
        raise HTTPException(status_code=502, detail=str(exc))
    except Exception as exc:
        try:
            login.update_state(attempt_id, "LOGIN_FAILED",
                               f"playwright open failed: {type(exc).__name__}")
        except login.LoginRefused:
            pass
        dell_playwright.close_if_started(doc["target"], doc["account"])
        raise HTTPException(status_code=502,
                            detail=f"playwright_open_failed: {type(exc).__name__}")
    stage = str(result.get("stage") or "")
    if stage in {"blocked_access", "rate_limited"}:
        diagnostic = result.get("target_response") or {}
        if result.get("http_status") in {403, 429}:
            result["error_code"] = "TARGET_ACCESS_DENIED"
            reason = (f"TARGET_ACCESS_DENIED: HTTP {result.get('http_status')}; "
                      f"navigation_stage={diagnostic.get('navigation_stage') or 'login_navigation'}; "
                      f"redirect={diagnostic.get('redirect_classification') or 'unclassified'}; "
                      f"challenge={diagnostic.get('challenge_classification') or 'unclassified'}; "
                      f"retry_after_seconds={diagnostic.get('retry_after_seconds') or 0}")
        elif stage == "rate_limited":
            result["error_code"] = "TARGET_RATE_LIMIT_SIGNAL"
            reason = ("TARGET_RATE_LIMIT_SIGNAL: navigation status not captured; "
                      f"retry_after_seconds={result.get('retry_after_seconds') or 0}")
        else:
            result["error_code"] = "TARGET_DENIED_MARKER"
            reason = ("TARGET_DENIED_MARKER: Access Denied page marker observed; "
                      "HTTP status was not captured")
        try:
            login.update_state(attempt_id, "LOGIN_FAILED", reason,
                               actor="authentication-broker")
        except login.LoginRefused:
            pass
        dell_playwright.close_if_started(doc["target"], doc["account"])
        result.update({"stage": stage, "state": "LOGIN_FAILED",
                       "task_status": _task_status(doc.get("task_id")),
                       "reason": reason, "quota_consumed": False})
        return result
    if stage == "authenticated":
        # A persistent profile may already be signed in.  Verify identity and
        # commit from the same live context; never re-submit a credential.
        result = dell_playwright.backend().verify_and_commit(
            doc["target"], doc["account"], attempt_id)
        result.update({"attempt_id": attempt_id, "task_id": doc.get("task_id"),
                       "task_status": _task_status(doc.get("task_id"))})
        return result
    if stage == "otp_required":
        try:
            login.update_state(attempt_id, "OTP_REQUIRED", "MFA page observed")
        except login.LoginRefused:
            pass
        result.update({"attempt_id": attempt_id, "task_id": doc.get("task_id"),
                       "task_status": _task_status(doc.get("task_id"))})
        return result
    if stage in {"captcha_required", "login_flow_mismatch",
                 "unknown_page_state", "browser_error"}:
        image = str(result.get("captcha_image_path") or "")
        captcha_url = (f"/v1/login/playwright/{attempt_id}/captcha"
                       if image else "")
        if stage == "unknown_page_state":
            login.mark_unknown_page_state(
                attempt_id, f"unknown_page_state; http={result.get('http_status')}; "
                            f"title={result.get('title') or ''}")
        else:
            login.mark_waiting_for_human(
                attempt_id, f"{stage}; http={result.get('http_status')}; "
                            f"title={result.get('title') or ''}",
                image_path=image, captcha_url=captcha_url)
        result.update({"stage": "waiting_for_human", "cause": stage,
                       "attempt_id": attempt_id,
                       "task_id": doc.get("task_id"),
                       "task_status": "waiting_for_human",
                       "captcha_url": captcha_url})
        return result
    if stage == "email_required" and result.get("email_field"):
        login.update_state(attempt_id, "USERNAME_REQUIRED",
                           "email field visible and enabled")
    elif stage == "password_required" and result.get("password_field"):
        login.update_state(attempt_id, "PASSWORD_REQUIRED",
                           "password field visible and enabled")
    result.update({"attempt_id": attempt_id, "task_id": doc.get("task_id"),
                   "task_status": _task_status(doc.get("task_id"))})
    return result


@APP.post("/v1/login/playwright/{attempt_id}/continue")
def playwright_continue(attempt_id: str, payload: PlaywrightContinueIn,
                        _: str = Depends(agent_auth)):
    """Agent tool: continue the same attempt; owner answer stays server-side."""
    doc = _playwright_attempt(attempt_id)
    operation = dell_playwright.backend().identity_operation_status(doc["target"], doc["account"], attempt_id)
    if doc.get("state") == "IDENTITY_UNCONFIRMED" or operation.get("status") in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="identity_verification_pending; no credential or OTP replay")
    answer = _captcha_take(attempt_id)
    try:
        result = dell_playwright.backend().continue_login(
            doc["target"], doc["account"], attempt_id, answer)
    except dell_playwright.DellPlaywrightError as exc:
        try:
            login.update_state(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                               f"playwright continue failed: {exc}")
        except login.LoginRefused:
            pass
        raise HTTPException(status_code=502, detail=str(exc))
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:
        try:
            login.update_state(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                               f"playwright continue failed: {type(exc).__name__}")
        except login.LoginRefused:
            pass
        raise HTTPException(status_code=502,
                            detail=f"playwright_continue_failed: {type(exc).__name__}")
    stage = str(result.get("stage") or "")
    if stage in {"blocked_access", "rate_limited"}:
        if stage == "rate_limited":
            reason = ("RATE_LIMITED: HTTP 429 "
                      f"retry_after_seconds={result.get('retry_after_seconds') or 0}")
        else:
            reason = (f"BLOCKED_ACCESS: HTTP {result.get('http_status')} "
                      f"{result.get('title') or 'Access Denied'}")
        try:
            login.update_state(attempt_id, "LOGIN_FAILED", reason)
        except login.LoginRefused:
            pass
        dell_playwright.close_if_started(doc["target"], doc["account"])
        result.update({"stage": stage, "state": "LOGIN_FAILED",
                       "task_status": _task_status(doc.get("task_id")),
                       "reason": reason, "quota_consumed": False})
        return result
    if stage == "context_lost":
        try:
            login.update_state(attempt_id, "LOGIN_FAILED",
                               "browser context lost before identity verification")
        except login.LoginRefused:
            pass
        dell_playwright.close_if_started(doc["target"], doc["account"])
        result.update({"state": "LOGIN_FAILED",
                       "task_status": _task_status(doc.get("task_id")),
                       "quota_consumed": False})
        return result
    if stage in {"identity_unconfirmed", "identity_mismatch", "identity_stage_failed",
                 "identity_not_confirmed", "session_not_authenticated", "identity_operation_error"}:
        # The page may be authenticated, but the full account marker was not
        # proven.  Keep the live context and lock for a read-only probe.
        status = str(result.get("identity_status") or
                     ("mismatch" if stage == "identity_mismatch"
                      else "unconfirmed"))
        login.mark_identity_unconfirmed(
            attempt_id,
            f"{stage}; title={result.get('title') or ''}; "
            f"url={result.get('url') or ''}",
            status)
        result.update({"stage": stage, "cause": stage,
                       "attempt_id": attempt_id, "task_id": doc.get("task_id"),
                       "task_status": _task_status(doc.get("task_id")),
                       "identity_status": status})
        return result
    if stage in {"unknown_page_state", "state_mismatch",
                 "password_already_submitted"}:
        login.mark_unknown_page_state(
            attempt_id,
            f"{stage}; title={result.get('title') or ''}; "
            f"url={result.get('url') or ''}; "
            f"observed={result.get('observed_state')}; "
            f"stored={result.get('stored_state')}")
        result.update({"stage": "waiting_for_human", "cause": stage,
                       "attempt_id": attempt_id, "task_id": doc.get("task_id"),
                       "task_status": "waiting_for_human"})
        return result
    if stage in {"captcha_or_email_failed", "premier_store_selector_error",
                 "captcha_required"}:
        image = str(result.get("captcha_image_path") or "")
        if not image:
            image = dell_playwright.backend().captcha_path(
                doc["target"], doc["account"])
        captcha_url = (f"/v1/login/playwright/{attempt_id}/captcha"
                       if image else "")
        login.mark_waiting_for_human(
            attempt_id, f"{stage}; title={result.get('title') or ''}",
            image_path=image, captcha_url=captcha_url)
        result.update({"stage": "waiting_for_human", "cause": stage,
                       "attempt_id": attempt_id, "task_id": doc.get("task_id"),
                       "task_status": "waiting_for_human",
                       "captcha_url": captcha_url})
        return result
    result.update({"attempt_id": attempt_id, "task_id": doc.get("task_id"),
                   "task_status": _task_status(doc.get("task_id"))})
    return result


@APP.post("/v1/login/playwright/{attempt_id}/answer")
def playwright_answer(attempt_id: str, payload: PlaywrightAnswerIn,
                      _: str = Depends(admin_auth)):
    """Owner-only CAPTCHA answer; stored in Broker memory, never returned."""
    doc = _playwright_attempt(attempt_id)
    if doc.get("state") != "HUMAN_INTERACTION_REQUIRED":
        raise HTTPException(status_code=409,
                            detail="attempt is not waiting for a human answer")
    with _captcha_lock:
        _captcha_inbox[attempt_id] = {
            "answer": payload.answer.strip(),
            "at": db.utcnow(),
        }
    try:
        resumed = login.resume_playwright(attempt_id)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    for req in db.auth_requests().find({
            "task_id": doc.get("task_id"), "status": "awaiting_manual"}):
        auth.update_request(req["request_id"], "in_progress",
                            {"attempt_id": attempt_id,
                             "owner_answer_at": db.utcnow()})
    return {"ok": True, "attempt_id": attempt_id,
            "task_id": resumed.get("task_id"),
            "delivery_id": resumed.get("delivery_id")}


@APP.post("/v1/login/playwright/{attempt_id}/retry-otp")
def playwright_retry_otp(attempt_id: str, _: str = Depends(agent_auth)):
    """Agent tool: retry the OTP from the same account mailbox; no code returned."""
    doc = _playwright_attempt(attempt_id)
    operation = dell_playwright.backend().identity_operation_status(doc["target"], doc["account"], attempt_id)
    if doc.get("state") == "IDENTITY_UNCONFIRMED" or operation.get("status") in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="identity verification unresolved; OTP retry prohibited")
    try:
        return dell_playwright.backend().retry_otp(
            doc["target"], doc["account"], attempt_id)
    except dell_playwright.DellPlaywrightError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502,
                            detail=f"playwright_otp_failed: {type(exc).__name__}")


@APP.get("/v1/login/playwright/{attempt_id}")
def playwright_status(attempt_id: str, _: str = Depends(any_auth)):
    doc = _playwright_attempt(attempt_id)
    try:
        result = dell_playwright.backend().status(doc["target"], doc["account"])
    except Exception as exc:
        raise HTTPException(status_code=502,
                            detail=f"playwright_status_failed: {type(exc).__name__}")
    result["attempt"] = login.show(attempt_id)
    result["task_status"] = _task_status(doc.get("task_id"))
    result["captcha_url"] = (f"/v1/login/playwright/{attempt_id}/captcha"
                             if result.get("captcha_image_path") else "")
    return result


@APP.get("/v1/login/playwright/{attempt_id}/inspect")
def playwright_inspect(attempt_id: str, _: str = Depends(agent_auth)):
    """Read-only live-context inspection: URL, DOM state, forms, identity.

    It never types, clicks, submits, navigates, closes the context or writes a
    cookie.  Use it before every continue when the stored state looks stale.
    """
    doc = _playwright_attempt(attempt_id)
    try:
        result = dell_playwright.backend().inspect_current(
            doc["target"], doc["account"], attempt_id=attempt_id, probe=True)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"playwright_inspect_failed: {type(exc).__name__}")
    result["attempt"] = login.show(attempt_id)
    result["quota"] = (result.get("attempt") or {}).get("quota")
    result["task_id"] = doc.get("task_id")
    result["task_status"] = _task_status(doc.get("task_id"))
    return result


@APP.post("/v1/login/playwright/{attempt_id}/verify-identity")
def playwright_verify_identity(attempt_id: str, _: str = Depends(agent_auth)):
    """Prove identity from the live page/GET probe and commit only if proven."""
    doc = _playwright_attempt(attempt_id)
    try:
        result = dell_playwright.backend().verify_and_commit(
            doc["target"], doc["account"], attempt_id)
    except Exception as exc:
        from .dell_identity import sanitized_traceback
        import logging
        logging.getLogger(__name__).error("identity handler failure attempt=%s\n%s", attempt_id, sanitized_traceback())
        raise HTTPException(status_code=500, detail={"stage": "broker_identity_handler",
                            "error_kind": type(exc).__name__, "context_preserved": True})
    result.update({"attempt_id": attempt_id, "task_id": doc.get("task_id"),
                   "task_status": _task_status(doc.get("task_id"))})
    return result


@APP.get("/v1/login/playwright/{attempt_id}/identity-operation")
def playwright_identity_operation(attempt_id: str, _: str = Depends(agent_auth)):
    doc = _playwright_attempt(attempt_id)
    return dell_playwright.backend().identity_operation_status(doc["target"], doc["account"], attempt_id)


@APP.post("/v1/login/playwright/{attempt_id}/checkpoint")
def playwright_checkpoint(attempt_id: str, _: str = Depends(agent_auth)):
    from . import dell_recovery
    doc = _playwright_attempt(attempt_id)
    try:
        return dell_playwright.backend().checkpoint(doc["target"], doc["account"], attempt_id)
    except dell_recovery.RecoveryRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.post("/v1/login/playwright/{attempt_id}/recover")
def playwright_recover(attempt_id: str, _: str = Depends(agent_auth)):
    from . import dell_recovery
    doc = _playwright_attempt(attempt_id)
    try:
        return dell_playwright.backend().recover(doc["target"], doc["account"], attempt_id)
    except dell_recovery.RecoveryRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.get("/v1/login/quota/{target}/{account}")
def login_quota(target: str, account: str, _: str = Depends(agent_auth)):
    """Read-only daily/window quota, independent of admission/locks."""
    try:
        identity = login._identity(target, account)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return {
        "target": identity["origin"],
        "account": identity["account"],
        "quota": login._quota_snapshot(identity["origin"], identity["account"]),
    }


class InteractiveLoginIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=80)
    message_id: str = Field(min_length=1, max_length=160)
    target: str = Field(min_length=1, max_length=253)
    account: str = Field(min_length=1, max_length=120)
    role: str = ""


@APP.get("/v1/interactive/accounts/{target}/{account}")
def interactive_account_status(target: str, account: str, _: str = Depends(agent_auth)):
    from . import interactive
    try:
        return interactive.account_status(target, account)
    except interactive.Refused as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@APP.post("/v1/interactive/login")
def interactive_login(payload: InteractiveLoginIn, _: str = Depends(agent_auth)):
    from . import interactive
    try:
        return interactive.approved_login(payload.agent_id, payload.message_id,
                                          payload.target, payload.account)
    except interactive.Refused as exc:
        raise _authorization_refusal_http_exception(exc)
    except login.LoginRefused as exc:
        raise _login_refusal_http_exception(exc)


@APP.get("/v1/login/playwright/{attempt_id}/captcha")
def playwright_captcha(attempt_id: str, _: str = Depends(admin_auth)):
    doc = _playwright_attempt(attempt_id)
    path = dell_playwright.backend().captcha_path(doc["target"], doc["account"])
    if not path or not Path(path).is_file():
        raise HTTPException(status_code=404, detail="no CAPTCHA image is available")
    return FileResponse(path, media_type="image/png", filename="dell-captcha.png")


@APP.post("/v1/login/playwright/{attempt_id}/abort")
def playwright_abort(attempt_id: str, payload: AbortIn,
                     _: str = Depends(any_auth)):
    doc = _playwright_attempt(attempt_id)
    _captcha_clear(attempt_id)
    dell_playwright.close_if_started(doc["target"], doc["account"])
    return login.abort(attempt_id, payload.reason)


@APP.post("/v1/login/playwright/{target}/{account}/reset-lock")
def playwright_reset_lock(target: str, account: str, payload: AbortIn,
                          authorization: str = Header(default="")):
    """Authenticated, idempotent stale-lock repair after owner review."""
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="owner/admin authorization is required to reset a login lock")
    try:
        return login.reset_lock(target, account, payload.reason)
    except login.LoginRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@APP.get("/v1/openbot/status")
def openbot_status(_: str = Depends(admin_auth)):
    tabs = []
    pending = []
    error = None
    try:
        tabs = cdp.tabs()
        pending = cdp.pending_takeovers()
    except Exception as exc:
        error = type(exc).__name__
    return {"cdp_available": cdp.cdp_available(), "tabs": tabs,
            "pending_secrets": pending, "error": error}


@APP.post("/v1/openbot/poll")
def openbot_poll(_: str = Depends(agent_auth)):
    return login.watch_once()


@APP.post("/v1/openbot/respond-secret")
def admin_respond_secret(payload: AdminSecretIn, authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    attempt = login.get_for_account(payload.target, payload.account)
    if not attempt:
        raise HTTPException(status_code=409, detail="no active login attempt for this account")
    if payload.decision == "submit":
        secret = payload.secret
        if not secret:
            raise HTTPException(status_code=400, detail="secret is required")
    else:
        secret = ""
    try:
        result = cdp.respond_secret(payload.request_id, payload.agent_id, secret,
                                    decision=payload.decision)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=type(exc).__name__)
    db.db()["login_secret_events"].insert_one({
        "request_id": payload.request_id, "attempt_id": attempt["attempt_id"],
        "method": payload.method, "source": "admin", "result": payload.decision,
        "at": db.utcnow()})
    return result


@APP.post("/v1/login/interactive")
def login_interactive(payload: LoginIn, _: str = Depends(admin_auth)):
    req = auth.create_request(task_id=payload.request_id, target=payload.target,
                              account=payload.account,
                              reason="interactive login required", requested_by="broker")
    auth.update_request(req["request_id"], "awaiting_manual",
                        {"note": "owner action required"})
    notify.queue(kind="interactive_login", title="Interactive login required",
                 body=f"Open a session for {payload.target} ({payload.account}) with "
                      "`sudo bb-auth login --interactive` and import the cookies.",
                 ref={"request_id": req["request_id"]})
    return {"ok": False, "status": "awaiting_manual", "request_id": req["request_id"],
            "reason": "no automated login path for this account"}


@APP.get("/v1/otp/attempts")
def otp_attempts(authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    with _otp_lock:
        return {"attempts": [{"attempt_id": key, "target": val["target"],
                              "account": val["account"], "waiting_for_code": not val.get("code")}
                             for key, val in _otp_inbox.items()]}


@APP.post("/v1/otp/submit")
def submit_otp(payload: OtpIn, authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    with _otp_lock:
        entry = _otp_inbox.get(payload.attempt_id)
        if not entry:
            raise HTTPException(status_code=409, detail="no login attempt is waiting for a code")
        if entry["target"] != payload.target or entry["account"] != payload.account:
            raise HTTPException(status_code=409, detail="attempt does not match")
        entry["code"] = payload.code.strip()
        entry["submitted_at"] = time.time()
    return {"ok": True, "attempt_id": payload.attempt_id}


@APP.post("/v1/sessions/import")
def import_session(payload: ImportIn, authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    from . import auth_material
    if payload.target == auth_material.DIGICERT_ORIGIN:
        raise HTTPException(status_code=403, detail='AUTH_APPLICATION_NATIVE_CAPTURE_REQUIRED')
    account = _account(payload.target, payload.account)
    if not account:
        raise HTTPException(status_code=404, detail="account not configured")
    key = _key(payload.target, payload.account)
    vault.put_state(key, payload.storage_state)
    expires = db.utcnow() + timedelta(hours=payload.ttl_hours)
    _upsert_session(payload.target, payload.account, status="active",
                    expires_at=expires, state_handle=key)
    _resolve_requests(payload.target, payload.account, "completed",
                      {"source": "manual_import"})
    resumed = tasks.resume_after_auth(payload.target, payload.account)
    return {"ok": True, "session_id": key, "expires_at": db.iso(expires),
            "tasks_resumed": resumed}


@APP.post("/v1/sessions/{target}/{account}/invalidate")
def invalidate(target: str, account: str, authorization: str = Header(default="")):
    if not _is_admin(authorization):
        raise HTTPException(status_code=403, detail="admin token required")
    doc = _session(target, account)
    if not doc:
        raise HTTPException(status_code=404, detail="not found")
    auth.mark_expired(doc["session_id"])
    return {"ok": True}


@APP.post("/v1/sessions/{target}/{account}/check")
def check(target: str, account: str, _: str = Depends(agent_auth)):
    return _check_session(target, account)


@APP.get("/v1/auth/contexts")
def auth_contexts(program: str | None = None, _: str = Depends(agent_auth)):
    return {"contexts": auth.program_contexts(program)}


@APP.post("/v1/hosts/verify")
def verify_host(payload: VerifyHostIn, _: str = Depends(agent_auth)):
    return _verify_host_session(payload)


@APP.post("/v1/checker-baseline")
def checker_baseline_request(payload: CheckerBaselineIn, _: str = Depends(agent_auth)):
    """One task-bound anonymous baseline; callers supply no HTTP request material."""
    from . import checker_baseline, coverage, http_policy, intel
    task = None

    def deferred(gate):
        if task:
            tasks.defer_checker(task, payload.agent_id, gate)
        return {"ok": False, "result": "NOT_SENT", "deferred": True,
                "task_id": payload.task_id, **gate}

    def admission():
        try:
            return checker_baseline.readiness(task, agent_id=payload.agent_id)
        except Exception:
            return {"ready": False, "reason": "checker_readiness_unavailable",
                    "blockers": ["checker_readiness_unavailable"], "request_count": 0}

    # Share the existing dispatch lock, including the final admission and
    # reservation. A crashed reservation is intentionally never retried.
    lock = db.acquire_lock("dispatch", 60)
    if not lock:
        task = db.tasks().find_one({"task_id": payload.task_id}) or {}
        return deferred({"ready": False, "reason": "dispatcher_busy",
                         "blockers": ["dispatcher_busy"], "request_count": 0})
    try:
        task = db.tasks().find_one({"task_id": payload.task_id}) or {}
        gate = admission()
        if not gate["ready"]:
            return deferred(gate)
        try:
            _write_evidence(payload.task_id,
                            f"TASK_ID: {payload.task_id}\nBASELINE_ADMISSION: evidence destination writable; no request sent\n")
        except OSError:
            return deferred({"ready": False, "reason": "evidence_destination_unavailable",
                             "blockers": ["evidence_destination_unavailable"], "request_count": 0})
        # Resolve only the frozen public origin, and reject private addresses.
        try:
            addresses = socket.getaddrinfo(checker_baseline.HOST, 443)
            if not addresses or any(not ipaddress.ip_address(row[4][0]).is_global
                                    for row in addresses):
                return deferred({"ready": False, "reason": "non_public_target_address",
                                 "blockers": ["non_public_target_address"], "request_count": 0})
        except (OSError, ValueError):
            return deferred({"ready": False, "reason": "target_resolution_unavailable",
                             "blockers": ["target_resolution_unavailable"], "request_count": 0})
        metadata = task["metadata"]["checker_baseline"]
        try:
            body = checker_baseline.request_body(metadata)
        except ValueError:
            return deferred({"ready": False, "reason": "checker_baseline_request_body_invalid",
                             "blockers": ["checker_baseline_request_body_invalid"], "request_count": 0})
        # DNS and source loading may take time. Recheck every live gate before
        # committing the one durable attempt and its request budget together.
        gate = admission()
        if not gate["ready"]:
            return deferred(gate)
        attempt_id = secrets.token_hex(16)
        reservation = {"attempt_id": attempt_id, "state": "reserved",
                       "reserved_at": db.utcnow(), "agent_id": payload.agent_id,
                       "version": checker_baseline.VERSION, "request_count": 1,
                       "request_body_sha256": hashlib.sha256(body.encode()).hexdigest()}
        counter_fields = ("budget.requests_used", "request_count", "metadata.target_requests_sent")
        query = {"task_id": payload.task_id, "status": {"$in": ["assigned", "running"]},
                 "agent_id": payload.agent_id, "metadata.checker_baseline": metadata,
                 "checker_baseline_attempt": {"$exists": False},
                 "budget.max_requests": {"$gte": 1}, "deadline": {"$gt": db.utcnow()},
                 "$and": [{"$or": [{key: {"$exists": False}}, {key: 0}]}
                           for key in counter_fields]}
        reserved = db.tasks().find_one_and_update(
            query, {"$set": {"checker_baseline_attempt": reservation},
                    "$inc": {key: 1 for key in counter_fields}}, return_document=True)
        if not reserved:
            return deferred({"ready": False, "reason": "checker_baseline_reservation_refused",
                             "blockers": ["checker_baseline_reservation_refused"], "request_count": 0})
        # A concurrent block writer does not use the dispatch lock. If it
        # appeared since admission, undo only this provably unsent reservation.
        cooldown = coverage.host_blocked(task["program_name"], checker_baseline.HOST)
        if cooldown:
            db.tasks().update_one(
                {"task_id": payload.task_id, "checker_baseline_attempt.attempt_id": attempt_id,
                 "checker_baseline_attempt.state": "reserved"},
                {"$unset": {"checker_baseline_attempt": ""},
                 "$inc": {key: -1 for key in counter_fields}})
            return deferred({"ready": False, "reason": "active_host_cooldown",
                             "blockers": ["active_host_cooldown"],
                             "retry_at": cooldown.get("until"), "request_count": 0})
        try:
            result = http_policy.observe(
                checker_baseline.URL, method="POST", body=body,
                content_type=checker_baseline.CONTENT_TYPE,
                profile=config.get("BUGHUNT_HTTP_UA_PROFILE"), compare=False,
                max_requests=1, capture_excerpt=True, anonymous=True,
                allowed=lambda host: host == checker_baseline.HOST and
                auth.host_in_program_scope(task["program_name"], host))
        except Exception as exc:
            # Delivery might have occurred before an unexpected failure. Keep
            # the reservation and conservative request accounting; never retry.
            result = {"exchanges": [], "attempts": [], "request_count": 1,
                      "comparison_performed": False, "stop_reason": "TOOL_ERROR",
                      "error": type(exc).__name__}
        # Keep only bounded, redacted response material; cookies never leave
        # the fresh transport context and no account/session API is involved.
        for row in result.get("exchanges") or []:
            row["headers"] = _redact_headers(row.get("headers") or {})
            for key in ("response_body", "body_excerpt", "title"):
                value = config.redact(str(row.get(key) or ""))
                value = re.sub(r'(?i)("(?:[^" ]*(?:token|password|secret|session|cookie|api_key)[^" ]*)"\s*:\s*)"[^"\n]*"',
                               r'\1"<redacted>"', value)
                value = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "<email>", value)
                row[key] = value[:16000 if key == "response_body" else 500]
        last = (result.get("exchanges") or [{}])[-1]
        diagnosis = last.get("diagnosis") or {}
        status = last.get("status")
        conclusion = ("BLOCKED_AUTH" if diagnosis.get("kind") == "AUTH_DENIED" else
                      diagnosis.get("kind") if diagnosis.get("stop") else
                      "TOOL_ERROR" if last.get("error") or result.get("error") else
                      "ENDPOINT_NOT_FOUND" if status in (404, 410) else
                      "INCONCLUSIVE")
        text = (f"OBSERVATION_ROLE: baseline\nTASK_ID: {payload.task_id}\n"
                f"ACCOUNT_ROLE: anonymous\nATTEMPT_ID: {attempt_id}\n"
                f"REQUEST_CONTENT_TYPE: {checker_baseline.CONTENT_TYPE}\n"
                f"REQUEST_SOURCE: {json.dumps(metadata['request_provenance'], sort_keys=True)}\n" +
                http_policy.evidence_text(result))
        if result.get("error"):
            text += f"ERROR: {result['error']}\n"
        try:
            evidence = _write_evidence(payload.task_id, text)
        except OSError as exc:
            # Transport already ran. This durable marker cannot be released,
            # even though no request/response artifact could be committed.
            db.tasks().update_one(
                {"task_id": payload.task_id, "checker_baseline_attempt.attempt_id": attempt_id},
                {"$set": {"checker_baseline_attempt.state": "evidence_failed",
                          "checker_baseline_attempt.outcome": "TOOL_ERROR",
                          "checker_baseline_attempt.error": type(exc).__name__}})
            failed_details = {"conclusion": "TOOL_ERROR", "stop_reason": "evidence_write_failed_after_transport",
                "observed_behavior": "Baseline delivery attempted; response evidence could not be persisted; no retry permitted",
                "test_coverage": "One baseline attempt only; no security probe or negative coverage",
                "confidence": 0.0, "requests": result["request_count"]}
            tasks.complete(payload.task_id, status="failed", summary=failed_details["observed_behavior"],
                           confidence=0.0, evidence=[], details=failed_details, agent_id=payload.agent_id)
            return {"ok": False, "task_id": payload.task_id, "result": "TOOL_ERROR",
                    "reason": "evidence_write_failed_after_transport", "request_count": result["request_count"],
                    "attempt_id": attempt_id}
        telemetry_fields = {"url", "method", "profile", "user_agent", "transport", "at", "status",
                            "body_sha256", "elapsed_ms", "diagnosis", "error", "response_body_complete"}
        db.db()["http_observations"].insert_one({
            "at": db.utcnow(), "program": task["program_name"], "host": checker_baseline.HOST,
            "evidence_path": evidence, "role": "baseline", "task_id": payload.task_id,
            "request_attempts": result["request_count"],
            "responses_received": sum(bool(row.get("status")) for row in result.get("exchanges") or []),
            "comparison_performed": False, "stop_reason": result.get("stop_reason") or "",
            "exchanges": [{**{key: value for key, value in row.items() if key in telemetry_fields},
                           "request_body_sha256": hashlib.sha256(body.encode()).hexdigest()}
                          for row in result.get("exchanges") or []]})
        if status:
            record = intel.record_http_observation(
                task["program_name"], checker_baseline.HOST, checker_baseline.URL,
                method="POST", status=status, final_status=status, final_url=checker_baseline.URL,
                content_type=next((value for key, value in (last.get("headers") or {}).items()
                                   if key.lower() == "content-type"), ""),
                title=last.get("title") or "", evidence_path=evidence,
                endpoint_valid=bool(200 <= status < 300 and not diagnosis.get("stop")),
                waf_blocked=conclusion == "BLOCKED_WAF", body=body,
                request_content_type=checker_baseline.CONTENT_TYPE,
                response_body=last.get("response_body") or last.get("body_excerpt") or "",
                role="baseline", task_id=payload.task_id, blocking=diagnosis)
            processing_observed = bool(200 <= status < 300 and not diagnosis.get("stop") and
                any(item.get("name") == "host" and item.get("location") == "body"
                    for item in intel.observed_network_inputs(record)))
            record["checker_processing_observed"] = processing_observed
            if not processing_observed:
                record.update(semantic_oracle=False, semantic_oracle_evidence=[evidence],
                              semantic_oracle_reason="Public checker processing not observed in this baseline")
                record["input_processing_evidence"] = []
                record["observed_network_inputs"] = []
            intel.upsert(record)
            if processing_observed:
                conclusion = "DISCOVERY_COMPLETE"
        if conclusion in {"BLOCKED_WAF", "RATE_LIMITED", "ACCESS_DENIED_UNCLASSIFIED"}:
            retry_after = next((str(value) for key, value in (last.get("headers") or {}).items()
                                if key.lower() == "retry-after"), "")
            try:
                retry_seconds = max(0, int(retry_after))
            except ValueError:
                try:
                    from email.utils import parsedate_to_datetime
                    retry_seconds = max(0, int((parsedate_to_datetime(retry_after) -
                                                db.utcnow()).total_seconds()))
                except (ValueError, TypeError, OverflowError):
                    retry_seconds = 0
            coverage.record(task, tested=False, outcome={
                "BLOCKED_WAF": "waf_block", "RATE_LIMITED": "rate_limited",
                "ACCESS_DENIED_UNCLASSIFIED": "access_denied"}[conclusion],
                retry_after_seconds=retry_seconds)
        observed = (f"Anonymous baseline returned HTTP {status}; classification {conclusion}. "
                    "No security probe, callback or authorization comparison was sent."
                    if status else "Anonymous baseline transport failed; delivery is uncertain and no retry is permitted.")
        details = {"baseline_request": f"POST {checker_baseline.URL}\n{body}",
                   "test_request": "No security probe sent; baseline replay only",
                   "actual_response": f"HTTP {status}" if status else "No HTTP response captured",
                   "expected_behavior": "Observe the legitimate public checker baseline without security mutations",
                   "observed_behavior": observed, "test_coverage": "Single anonymous baseline only; no vulnerability-class negative coverage",
                   "conclusion": conclusion, "stop_reason": result.get("stop_reason") or conclusion,
                   "confidence": 1.0, "requests": result["request_count"],
                   "security_probe_requests": 0, "callback_requests": 0}
        db.tasks().update_one(
            {"task_id": payload.task_id, "checker_baseline_attempt.attempt_id": attempt_id},
            {"$set": {"checker_baseline_attempt.state": "finished",
                      "checker_baseline_attempt.finished_at": db.utcnow(),
                      "checker_baseline_attempt.outcome": conclusion,
                      "checker_baseline_attempt.evidence_path": evidence}})
        outcome = tasks.complete(payload.task_id, status="completed", summary=observed,
                                 confidence=1.0, evidence=[evidence], details=details,
                                 agent_id=payload.agent_id)
        return {"ok": True, "task_id": payload.task_id, "result": conclusion,
                "status": (outcome or {}).get("status"), "http_status": status,
                "request_count": result["request_count"], "evidence_path": evidence,
                "attempt_id": attempt_id, "comparison_performed": False}
    finally:
        db.release_lock("dispatch", lock)


def _auth_binding(payload: RequestIn, origin: str, account: str, url: str, method: str) -> dict:
    spec = {key: getattr(payload,key) for key in ('task_id','agent_id','delivery_id','target',
            'account','url','method','headers','body','max_bytes','follow_redirects')}
    return {'task_id': payload.task_id or '', 'agent_id': payload.agent_id,
            'delivery_id': payload.delivery_id, 'origin': origin, 'account': account,
            'url': url, 'method': method,'request_spec':spec,
            'request_digest':payload.approval_sha256}


def _guarded_exchange(binding: dict, **kwargs) -> dict:
    try:
        return guard.broker_exchange(binding, **kwargs)
    except guard.AdmissionDenied as error:
        raise HTTPException(status_code=error.status, detail=error.code) from None


def _session_cookie_jar(state: dict):
    from . import auth_material
    return auth_material.cookie_jar(state)


def _cookie_state(jar, original: dict) -> dict:
    return {**original, 'cookies': [
        {'name': item.name, 'value': item.value, 'domain': item.domain,
         'path': item.path, 'secure': item.secure, 'httpOnly': ('HttpOnly' in item._rest and item._rest.get('HttpOnly') is not False),
         'expires': item.expires if item.expires is not None else -1,
         'sameSite': 'Lax'} for item in jar]}


@APP.post('/v1/request')
def authenticated_request(payload: RequestIn, _: str = Depends(agent_auth)):
    """Use stored sessions only after native Task binding and per-request Guard admission."""
    if not payload.task_id or not payload.agent_id or not payload.delivery_id:
        raise HTTPException(status_code=403, detail='task_agent_and_delivery_required')
    identity = auth.resolve_identity(payload.target, payload.account)
    if not identity or payload.target != identity['origin'] or payload.account != identity['account']:
        raise HTTPException(status_code=403, detail='canonical_session_origin_and_account_required')
    origin, account_name, program = identity['origin'], identity['account'], identity['program']
    if payload.resource_ref:
        raise HTTPException(status_code=403, detail='resource_reference_transport_not_task_metered; route_disabled')
    method = payload.method.upper()
    binding = _auth_binding(payload, origin, account_name, payload.url, method)
    checked = _guarded_exchange(binding, check_only=True)
    if checked.get('program') != program:
        raise HTTPException(status_code=403, detail='task_program_mismatch')
    lock = _locks.setdefault('auth:' + _key(origin,account_name),threading.Lock())
    if not _auth_transport_slots.acquire(blocking=False):
        raise HTTPException(status_code=409,detail='authenticated_transport_capacity_busy; no_request_sent')
    if not lock.acquire(blocking=False):
        _auth_transport_slots.release()
        raise HTTPException(status_code=409,detail='authenticated_session_busy; no_request_sent')
    try:
        return _execute_authenticated_request(payload,identity,checked)
    finally:
        lock.release()
        _auth_transport_slots.release()


def _execute_dell_authenticated_request(payload: RequestIn, identity: dict,
                                        checked: dict) -> dict:
    """Task-bound GET/HEAD delivered through the account's live Dell context.

    Dell authenticates the browser context (Akamai/device cookies plus the DI
    session), so a cookie-only socket call is not equivalent.  The ordinary
    task binding and per-request Guard admission run first; the Broker then
    performs exactly one fetch in the same account/profile context, with
    redirects disabled.  No other account, profile or origin is reachable.
    """
    origin, account_name, program = (identity['origin'], identity['account'],
                                     identity['program'])
    method = payload.method.upper()
    if method not in {'GET', 'HEAD'}:
        raise HTTPException(status_code=403, detail='dell_request_method_not_admitted')
    account = _account(origin, account_name) or identity['doc']
    if account.get('login_backend') != 'playwright_dell':
        raise HTTPException(status_code=409, detail='not_a_dell_playwright_account')
    host = (urlsplit(payload.url).hostname or '').lower()
    if host != 'www.dell.com' or not auth.host_in_program_scope(program, host):
        raise HTTPException(status_code=403,
                            detail='dell_request_outside_approved_origin')
    session = _session(origin, account_name) or {}
    expiry = session.get('expires_at')
    if (session.get('status') != 'active' or not isinstance(expiry, datetime) or
            expiry.replace(tzinfo=None) <= db.utcnow().replace(tzinfo=None)):
        raise HTTPException(status_code=409, detail='session_expired_or_inactive')
    if not auth.session_active(origin, account_name):
        raise HTTPException(status_code=409, detail='session_material_not_usable')
    try:
        result = dell_playwright.backend().request(
            origin, account_name, method, payload.url, payload.headers,
            payload.body, payload.max_bytes)
    except dell_playwright.DellPlaywrightError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    status = int(result.get('status') or 0)
    body = str(result.get('body') or '')
    final_url = str(result.get('url') or payload.url)
    safe_url = _safe_url(final_url)
    response_headers = {name: config.redact(str(value))
                        for name, value in (result.get('headers') or {}).items()
                        if name.lower() not in {'set-cookie', 'cookie',
                                                'authorization'}}
    auth_error = (status in {401, 403} or
                  '/di/idp/' in safe_url or
                  any(marker in body.lower() for marker in
                      ('sign in to your account', 'please sign in',
                       'unauthorized', 'access denied')))
    evidence = _write_evidence(payload.task_id,
        f'TASK: {payload.task_id}\nAGENT: {payload.agent_id}\nROLE: {checked["role"]}\n'
        f'{method} {safe_url}\nstatus: {status}\n'
        f'guard_admission: {json.dumps(checked, sort_keys=True)}\n'
        f'transport: broker-dell-browser-context\n'
        f'context_reused: {bool(result.get("context_reused"))}\n'
        f'navigation_used: {bool(result.get("navigation_used"))}\n'
        f'headers: {json.dumps(response_headers, sort_keys=True)}\n\n'
        f'{config.redact(body)[:max(1000, min(payload.max_bytes, MAX_BODY))]}')
    from . import auth_material
    stored = vault.get_state(session.get('storage_state_handle') or
                             _key(origin, account_name))
    material_update = None
    if stored:
        material = session.get('auth_material') or {}
        material_update = auth_material.assess(
            stored, str(material.get('scope_url') or payload.url),
            origin=origin, account=account_name,
            application=bool(material.get('application')),
            portal=bool(material.get('portal')),
            required_names=(
                [name for name in (material.get('cookie_names') or ())
                 if not auth_material.auxiliary(name)]
                if origin == auth_material.DIGICERT_ORIGIN else
                ['di_dwa'] if origin == 'www.dell.com' else
                ['meinwien_session'] if origin == 'mein.wien.gv.at' else []),
            now=db.utcnow())
    db.auth_sessions().update_one(
        {'target': origin, 'account': account_name},
        {'$set': {'last_used_at': db.utcnow(),
                  **({'auth_material': material_update} if material_update else {})},
         '$inc': {'request_count': 1}})
    resource_evidence = dict(result.get('resource_evidence') or {})
    resource_refs = [str(ref) for ref in (resource_evidence.get('resource_refs') or [])
                     if str(ref).startswith('rid_')]
    if evidence and resource_refs:
        try:
            # Provenance: link the pseudonymous resource rows to this exact
            # evidence file.  The rows never contain raw identifiers.
            db.db()['resource_evidence'].update_many(
                {'resource_ref': {'$in': resource_refs},
                 'target': origin, 'account': account_name},
                {'$set': {'evidence_path': evidence}})
        except Exception:
            pass
    # The generic authenticated path records a bounded discovery response in
    # Target Intel.  The Dell browser-context path returned before that block,
    # so fresh Dell application evidence never reached the Prioritizer.  Keep
    # the same contract here: only an explicit discovery Task, one real
    # method/path, the actual status/content type/body and the evidence path.
    task_doc = tasks.get(payload.task_id) or {}
    if (method in {'GET', 'HEAD'} and status and
            (task_doc.get('metadata') or {}).get('discovery_observation')):
        try:
            from . import intel as _intel
            content_type = next(
                (str(value) for name, value in response_headers.items()
                 if str(name).lower() == 'content-type'), '')
            _intel.record_http_observation(
                program, host, payload.url, method=method, status=status,
                final_status=status, final_url=safe_url,
                content_type=content_type, response_body=body,
                evidence_path=evidence, role='discovery',
                task_id=payload.task_id, source='http.observe',
                authentication_required=True,
                endpoint_valid=200 <= status < 300,
                waf_blocked=bool(status == 403 and
                                 'access denied' in body.lower()))
        except Exception as exc:
            db.event(payload.task_id, 'discovery_record_failed',
                     {'error': type(exc).__name__}, actor='authentication-broker')
    return {'status': status, 'final_url': safe_url, 'headers': response_headers,
            'body': config.redact(body)[:max(1000, min(payload.max_bytes, MAX_BODY))],
            'truncated': bool(result.get('length', 0) > len(body)),
            'evidence_path': evidence,
            'resource_evidence': resource_evidence,
            'session_valid': not auth_error,
            'credential_validity': 'unknown' if auth_error else None,
            'guard_admission': checked,
            'guard_request_ids': [],
            'request_count': 1,
            'task_id': payload.task_id, 'agent_id': payload.agent_id,
            'agent_role': checked['role'],
            'auth_context': {'program': program, 'origin': origin,
                             'account': account_name, 'host': host},
            'transport': 'watch-guard/admitted-browser-context',
            'context_reused': bool(result.get('context_reused')),
            'state_persisted': bool(result.get('state_persisted'))}


def _execute_authenticated_request(payload: RequestIn, identity: dict, checked: dict):
    origin, account_name, program = identity['origin'], identity['account'], identity['program']
    method = payload.method.upper()
    account = _account(origin, account_name) or identity['doc']
    if account.get('login_backend') == 'playwright_dell':
        return _execute_dell_authenticated_request(payload, identity, checked)
    for name in payload.headers:
        if config.sensitive_field(name) or name.lower() in {'host', 'proxy-connection', 'connection', 'content-length', 'transfer-encoding'} or name.lower().startswith('x-watch-'):
            raise HTTPException(status_code=403, detail='caller_auth_or_transport_headers_forbidden')
    host = (urlsplit(payload.url).hostname or '').lower()
    if not auth.host_in_program_scope(program, host) or (account.get('allowed_hosts') and not _host_allowed(payload.url, account)):
        raise HTTPException(status_code=403, detail='account_or_program_host_scope_denied')
    session = _session(origin, account_name) or {}
    expiry = session.get('expires_at')
    if session.get('status') != 'active' or not isinstance(expiry, datetime) or expiry.replace(tzinfo=None) <= db.utcnow().replace(tzinfo=None):
        raise HTTPException(status_code=409, detail='session_expired_or_inactive')
    from . import session_refresh
    if session.get('renewal', {}).get('enabled'):
        renewal_result = session_refresh.renew(origin, account_name)
        if not renewal_result.get('ok'):
            raise HTTPException(status_code=409, detail=renewal_result['reason'])
        session = _session(origin, account_name) or {}
    state = vault.get_state(session.get('storage_state_handle') or _key(origin, account_name))
    if not state:
        raise HTTPException(status_code=409, detail='encrypted_session_state_missing')
    from . import auth_material
    jar = _session_cookie_jar(state)
    current, admissions = payload.url, []
    body = payload.body.encode() if payload.body is not None else None
    refreshed_state = state
    material_update = None
    from urllib.request import Request as CookieRequest
    from urllib.parse import urljoin
    from email.message import Message
    from types import SimpleNamespace
    for hop in range(6):
        host = (urlsplit(current).hostname or '').lower()
        if (not auth.host_in_program_scope(program, host) or
                (account.get('allowed_hosts') and not _host_allowed(current, account))):
            raise HTTPException(status_code=403, detail='redirect_or_request_outside_account_scope')
        material = session.get('auth_material') or {}
        application = bool(material.get('application') and material.get('host') == host)
        portal = bool(material.get('portal') and material.get('host') == host)
        anchor = (['di_dwa'] if origin == 'www.dell.com' else
                  ['meinwien_session'] if origin == 'mein.wien.gv.at' else
                  [name for name in material.get('cookie_names', ())
                   if not auth_material.auxiliary(name)])
        assessed = auth_material.assess(_cookie_state(jar, state), current,
            origin=origin, account=account_name, application=application, portal=portal,
            required_names=anchor if material.get('host') == host else (),
            now=db.utcnow())
        if not assessed['usable']:
            raise HTTPException(status_code=409, detail=assessed['reason'])
        if (origin == auth_material.DIGICERT_ORIGIN and host != origin and
                (not application or host not in session.get('captured_auth_hosts', []))):
            raise HTTPException(status_code=403, detail='AUTH_APPLICATION_HOST_NOT_APPROVED')
        if not auth.cookies_for_host(_cookie_state(jar, state), host):
            raise HTTPException(status_code=403, detail='no_session_cookie_for_host')
        cookie_request = CookieRequest(current)
        jar.add_cookie_header(cookie_request)
        cookie_header = cookie_request.get_header('Cookie')
        if not cookie_header:
            raise HTTPException(status_code=403, detail='no_eligible_session_cookie_for_url')
        headers = {**payload.headers, 'Cookie': cookie_header,
                   'User-Agent': config.get('BUGHUNT_BROWSER_USER_AGENT')}
        hop_binding = {**_auth_binding(payload, origin, account_name, current, method), 'hop':hop}
        result = _guarded_exchange(hop_binding,
                                   headers=headers, body=body)
        admissions.append(result['request_id'])
        status = int(result['status'])
        response_headers = Message()
        for name, value in result['headers']:
            response_headers.add_header(name, value)
        jar.extract_cookies(SimpleNamespace(info=lambda: response_headers), cookie_request)
        refreshed_state = _cookie_state(jar, state)
        # Only the login origin and explicitly captured exact application host
        # may rotate their legitimately received cookies in this session.
        if host == origin or host.endswith('.' + origin) or (
                application and host in session.get('captured_auth_hosts', [])):
            vault.put_state(session.get('storage_state_handle') or _key(origin, account_name), refreshed_state)
            material_update = auth_material.assess(refreshed_state,
                material.get('scope_url') or current, origin=origin, account=account_name,
                application=bool(material.get('application')),
                portal=bool(material.get('portal')),
                required_names=material.get('cookie_names', ()), now=db.utcnow())
        location = response_headers.get('Location')
        if payload.follow_redirects and status in {301,302,303,307,308} and location:
            if hop == 5:
                raise HTTPException(status_code=403, detail='authenticated_redirect_limit; no_fallback')
            current = urljoin(current, location)
            if status == 303 or (status in {301,302} and method == 'POST'):
                method, body = 'GET', None
            # The next hop rechecks the Task method, endpoint, host, session and budget.
            continue
        raw = base64.b64decode(result['body_b64'], validate=True)
        text = raw[:max(1000,min(payload.max_bytes,MAX_BODY))].decode('utf-8','replace')
        safe_text = _redact_session_material(text, state, refreshed_state)
        safe_url = _redact_session_material(current, state, refreshed_state)
        safe_headers = {name: _redact_session_material(value,state,refreshed_state)
                        for name,value in _redact_headers(dict(response_headers.items())).items()}
        evidence = _write_evidence(payload.task_id,
            f'TASK: {payload.task_id}\nAGENT: {payload.agent_id}\nROLE: {checked["role"]}\n'
            f'{method} {safe_url}\nstatus: {status}\n'
            f'guard_requests: {json.dumps(admissions)}\nheaders: {json.dumps(safe_headers)}\n\n{safe_text}')
        logged_out = bool(account.get('logged_out_url_contains')) and account['logged_out_url_contains'] in current
        auth_error = any(marker in text.lower() for marker in
            ('user_not_valid','authorization_error','not authenticated','login required','sign in to your account'))
        db.auth_sessions().update_one({'target':origin,'account':account_name},
            {'$set':{'last_used_at':db.utcnow(),
                     **({'auth_material': material_update} if material_update else {})},
             '$inc':{'request_count':len(admissions)}})
        # A bounded authenticated discovery Task is evidence acquisition, not
        # a vulnerability test.  Persist its real first-party response so the
        # next Scheduler cycle can form a testable hypothesis instead of
        # re-observing a 401 forever.
        task_doc = tasks.get(payload.task_id) or {}
        if (method in {'GET', 'HEAD'} and status and
                (task_doc.get('metadata') or {}).get('discovery_observation')):
            try:
                from . import intel as _intel
                content_type = ''
                for name, value in (result.get('headers') or []):
                    if str(name).lower() == 'content-type':
                        content_type = str(value)
                        break
                _intel.record_http_observation(
                    program, host, payload.url, method=method, status=status,
                    content_type=content_type, response_body=text,
                    evidence_path=evidence, role='discovery',
                    task_id=payload.task_id, source='http.observe',
                    authentication_required=True)
            except Exception as exc:
                db.event(payload.task_id, 'discovery_record_failed',
                         {'error': type(exc).__name__}, actor='authentication-broker')
        return {'status':status,'final_url':safe_url,'headers':safe_headers,'body':safe_text,
                'truncated':len(raw)>len(text),'evidence_path':evidence,
                'session_valid':not logged_out and not auth_error and status not in {401,403},
                'credential_validity':'unknown' if auth_error or status in {401,403} else None,
                'guard_request_ids':admissions,'request_count':len(admissions),
                'task_id':payload.task_id,'agent_id':payload.agent_id,'agent_role':checked['role'],
                'auth_context':{'program':program,'origin':origin,'account':account_name,'host':host},
                'transport':'watch-guard/authenticated-http'}
    raise HTTPException(status_code=403, detail='authenticated_redirect_limit; no_fallback')


@APP.post('/v1/browser')
def browser_render(payload: BrowserIn, _: str = Depends(agent_auth)):
    # Native navigation can emit arbitrary subrequests/service-worker traffic.
    # Do not load a session or launch a context until every request can be metered.
    raise HTTPException(status_code=403,
        detail='authenticated_browser_not_task_metered; use_task_bound_auth_request')


def _check_session(target: str, account: str) -> dict[str, Any]:
    doc = _session(target, account)
    if not doc:
        return {"active": False, "reason": "no session"}
    from . import auth_material
    renewal_state = (doc.get('renewal') or {}).get('status')
    if doc.get('status') in {'auth_required', 'blocked_by_policy'} or renewal_state in {
            'failed', 'auth_required', 'blocked_by_policy'}:
        return {'active': False, 'reason': (doc.get('renewal') or {}).get('last_reason') or
                ('auth_required' if renewal_state == 'auth_required' else 'blocked_by_policy'),
                'network_request_performed': False}
    if target == auth_material.DIGICERT_ORIGIN:
        state = vault.get_state(doc.get('storage_state_handle') or _key(target, account))
        if not state:
            return {'active': False, 'reason': 'encrypted_session_state_missing',
                    'network_request_performed': False}
        material = doc.get('auth_material') or {}
        assessed = auth_material.assess(state,
            material.get('scope_url') or f'https://{target}/',
            origin=target, account=account,
            application=bool(material.get('application')),
            portal=bool(material.get('portal')),
            required_names=material.get('cookie_names', ())
            if (material.get('application') or material.get('portal')) else (),
            now=db.utcnow())
        reason = assessed['reason'] or auth_material.metadata_reason(doc, target, account, db.utcnow())
        if not reason and not auth.session_active(target, account):
            reason = 'session_expired_or_inactive'
        return {'active': not bool(reason), 'reason': reason or 'offline_auth_material_fresh',
                'auth_material': assessed, 'application_access_verified': False,
                'network_request_performed': False}
    acc = _account(target, account) or {}
    check_url = acc.get("check_url")
    if not check_url:
        # Mongo returns naive datetimes; db.utcnow() is timezone-aware. Mixing
        # them raised TypeError and made /check answer 500 for every TTL-only
        # session, which the monitor then treated as expired.
        expires = doc.get("expires_at")
        now = db.utcnow().replace(tzinfo=None)
        active = doc.get("status") == "active" and (
            not expires or expires.replace(tzinfo=None) > now)
        return {"active": active, "reason": "ttl only"}
    return {'active': False, 'reason': 'task_bound_network_verification_required',
            'network_request_performed': False}


def _verify_host_session(payload: VerifyHostIn) -> dict[str, Any]:
    """A protected-resource check is itself a charged, running Task request."""
    identity = auth.resolve_identity(payload.host, payload.account or None)
    base = {'host':payload.host,'program':payload.program,'usable':False,
            'network_request_performed':False}
    if not identity:
        return {**base,'reason':'no_configured_identity'}
    base.update({'origin':identity['origin'],'account':identity['account']})
    if not payload.task_id or not payload.agent_id or not payload.delivery_id:
        return {**base,'reason':'task_binding_required'}
    url = payload.url or f'https://{payload.host}/'
    if (urlsplit(url).hostname or '').lower() != payload.host.lower() or (payload.program and payload.program != identity['program']):
        raise HTTPException(status_code=403, detail='host_verification_scope_mismatch')
    result = authenticated_request(RequestIn(target=identity['origin'],account=identity['account'],
        url=url,task_id=payload.task_id,agent_id=payload.agent_id,delivery_id=payload.delivery_id,
        approval_sha256=payload.approval_sha256), 'internal')
    status, body = int(result['status']), str(result['body']).lower()
    is_login = any(marker in body for marker in ('user_not_valid','authorization_error','not authenticated','sign in to your account','login required'))
    protected = urlsplit(url).path not in ('','/') and not any(marker in body for marker in ('<html','<!doctype'))
    usable = 200 <= status < 300 and not is_login and protected and bool(result['session_valid'])
    return {**base,'usable':usable,'reason':None if usable else 'protected_resource_not_verified',
            'status':status,'network_request_performed':True,
            'evidence_path':result['evidence_path'],'guard_request_ids':result['guard_request_ids'],
            'task_id':payload.task_id}


# --- login watcher ---------------------------------------------------------

_watch_stop = threading.Event()


def _watch_loop() -> None:
    """Answer secure cards for active attempts. No browser is launched here."""
    import logging

    log = logging.getLogger("bughunt.login")
    while not _watch_stop.is_set():
        if os.environ.get("BUGHUNT_LOGIN_WATCH", "1") != "1":
            _watch_stop.wait(5)
            continue
        try:
            result = login.watch_once()
            if result.get("handled"):
                log.info("secure login handoff: %s", result)
        except Exception as exc:
            log.warning("login watcher error: %s", type(exc).__name__)
        _watch_stop.wait(1.5)


def _dell_maintain_once() -> None:
    """Keep the two Dell browser contexts' first-party session material fresh.

    A Dell session is browser-bound.  The live signed-in SPA rotates its
    `di_te_sid` cookie; a periodic read-only profile load lets that legitimate
    first-party mechanism run and then re-encrypts the rotated state.  This is
    maintenance, not a hunting request, and it never submits a credential.
    """
    now = db.utcnow()
    from . import auth_material
    for session in db.auth_sessions().find(
            {'target': 'www.dell.com', 'status': 'active',
             'source': 'playwright_dell'}):
        account = session['account']
        renewal = dict(session.get('renewal') or {})
        # Do not use updated_at: readiness re-assessment legitimately touches it.
        last = renewal.get('last_attempt_at') or session.get('created_at')
        if isinstance(last, datetime):
            last = last.replace(tzinfo=None)
            interval = max(300, config.get_int(
                "BUGHUNT_DELL_MAINTENANCE_SECONDS", 1800))
            if (now.replace(tzinfo=None) - last).total_seconds() < interval:
                continue
        lock = _locks.setdefault('auth:' + _key('www.dell.com', account),
                                 threading.Lock())
        if not _auth_transport_slots.acquire(blocking=False):
            continue
        if not lock.acquire(blocking=False):
            _auth_transport_slots.release()
            continue
        try:
            result = dell_playwright.backend().maintain('www.dell.com', account)
            update = {'renewal': {**renewal, 'enabled': True,
                'mechanism': 'dell-di-live-context-v1',
                'last_attempt_at': now,
                'last_http_status': result.get('http_status'),
                'browser_profile_id': session.get('browser_profile_id')}}
            if result.get('ok'):
                update['renewal'].update({
                    'generation': int(renewal.get('generation') or 0) + 1,
                    'status': 'ready', 'last_reason': None,
                    'last_success_at': now,
                    'di_te_sid_expires': result.get('di_te_sid_expires'),
                    'transient_failures': 0})
                update['last_used_at'] = now
                stored = vault.get_state(session.get('storage_state_handle') or
                                         _key('www.dell.com', account))
                if stored:
                    assessment = auth_material.assess(
                        stored, 'https://www.dell.com/myaccount/en-us',
                        origin='www.dell.com', account=account,
                        required_names=['di_dwa'], now=now)
                    if assessment.get('usable'):
                        update['auth_material'] = assessment
            else:
                failures = int(renewal.get('transient_failures') or 0) + 1
                update['renewal'].update({
                    'status': 'temporarily_unavailable',
                    'transient_failures': failures,
                    'last_reason': result.get('reason') or result.get('stage'),
                    'next_attempt_at': now + timedelta(
                        seconds=min(300, 15 * (2 ** min(failures - 1, 4))))})
            db.auth_sessions().update_one({'_id': session['_id']},
                                          {'$set': update})
        finally:
            lock.release()
            _auth_transport_slots.release()
            # The maintenance pass already persisted the rotated state.  Close
            # the account's Chromium context so two idle Dell profiles do not
            # pin ~1 GB of Broker RSS between 30-minute maintenance passes.
            try:
                active = db.db()['login_attempts'].find_one({
                    'target': 'www.dell.com', 'account': account,
                    'state': {'$nin': list(login.TERMINAL)}})
                if not active:
                    dell_playwright.close_if_started('www.dell.com', account)
            except Exception:
                pass


def _refresh_watch_loop() -> None:
    """Renew existing sessions independently of slow native browser/login work."""
    import logging
    from . import session_refresh
    log = logging.getLogger("bughunt.session_refresh")
    while not _watch_stop.is_set():
        try:
            for session in db.auth_sessions().find({'target': session_refresh.ORIGIN,
                    'status': 'active', 'renewal.enabled': True}):
                account = session['account']
                refresh_lock = _locks.setdefault('auth:' + _key(session_refresh.ORIGIN, account), threading.Lock())
                if not _auth_transport_slots.acquire(blocking=False):
                    break
                if not refresh_lock.acquire(blocking=False):
                    _auth_transport_slots.release()
                    continue
                try:
                    session_refresh.renew(session_refresh.ORIGIN, account)
                finally:
                    refresh_lock.release()
                    _auth_transport_slots.release()
        except Exception as exc:
            log.warning("session renewal watcher error: %s", type(exc).__name__)
        try:
            _dell_maintain_once()
        except Exception as exc:
            log.warning("dell maintenance watcher error: %s", type(exc).__name__)
        _watch_stop.wait(1.5)


@APP.on_event("startup")
def _start_login_watcher() -> None:
    try:
        db.ensure_indexes()
        gmail_otp.ensure_default_mailbox()
        # Remove unpinned credential-count quotas while preserving an explicit
        # operator policy. Credentials remain counted for audit/lockout logic.
        login.migrate_login_quota_defaults()
        login.release_stale_locks()
    except Exception:
        pass
    _watch_stop.clear()
    threading.Thread(target=_watch_loop, name="bughunt-login-watch",
                     daemon=True).start()
    threading.Thread(target=_refresh_watch_loop, name="bughunt-refresh-watch",
                     daemon=True).start()


@APP.on_event("shutdown")
def _stop_login_watcher() -> None:
    _watch_stop.set()
