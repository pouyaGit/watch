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

from . import auth, cdp, config, db, dell_playwright, gmail_otp, login, notify, tasks, vault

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
        if low in {"set-cookie", "cookie", "authorization", "proxy-authorization",
                   "x-csrf-token", "x-xsrf-token"}:
            out[key] = "<redacted>"
        else:
            out[key] = config.redact(str(value))[:500]
    return out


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


def _write_evidence(session_key: str, text: str) -> str:
    config.ensure_dirs()
    directory = config.REPORTS / "evidence" / session_key
    directory.mkdir(parents=True, exist_ok=True)
    name = f"{db.utcnow():%Y%m%dT%H%M%S}-{secrets.token_hex(3)}.txt"
    path = directory / name
    path.write_text(text, encoding="utf-8")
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
    from playwright.sync_api import sync_playwright

    pw = sync_playwright().start()
    try:
        ctx = pw.request.new_context(
            storage_state=state,
            extra_http_headers=headers or {},
            ignore_https_errors=False,
            user_agent=("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"),
        )
    except BaseException:
        # No context was returned to the caller, so its finally cannot stop
        # this driver. Preserve the original creation error.
        try:
            pw.stop()
        except Exception:
            pass
        raise
    return pw, ctx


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


class RequestIn(BaseModel):
    target: str
    account: str
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    follow_redirects: bool = True
    max_bytes: int = 60_000
    resource_ref: str | None = None
    resource_owner_account: str | None = None
    task_id: str | None = None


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
                             "dell_profile_identity_v2": True, "dell_identity_operations_v1": True,
                             "dell_inline_profile_identity_v3": True, "dell_identity_lifecycle_v2": True,
                             "dell_state_writeback_v1": dell_playwright.STATE_WRITEBACK_VERSION,
                             "dell_authenticated_resource_evidence_v1": dell_playwright.RESOURCE_EVIDENCE_VERSION,
                             "dell_resource_ref_execution_v1": RESOURCE_REF_EXECUTION_VERSION,
                             "broker_login_error_classification_v1": LOGIN_ERROR_CLASSIFICATION_VERSION},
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
                          _: str = Depends(admin_auth)):
    """Authenticated, idempotent stale-lock repair after owner review."""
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


@APP.post("/v1/request")
def authenticated_request(payload: RequestIn, _: str = Depends(agent_auth)):
    identity = auth.resolve_identity(payload.target, payload.account)
    if not identity:
        raise HTTPException(status_code=404,
                            detail="account is not configured for this host or program")
    account = _account(identity["origin"], identity["account"]) or identity["doc"]
    origin = identity["origin"]
    account_name = identity["account"]
    program = identity["program"]
    host = (urlparse(payload.url).hostname or "").lower()
    if program:
        if not auth.host_in_program_scope(program, host):
            raise HTTPException(status_code=403,
                                detail="host is outside the program scope for this identity")
        if account.get("allowed_hosts") and not _host_allowed(payload.url, account):
            raise HTTPException(status_code=403,
                                detail="host is outside the account scope")
        if not account.get("allow_private_hosts"):
            try:
                for info in socket.getaddrinfo(host, None):
                    ip = ipaddress.ip_address(info[4][0])
                    if (ip.is_private or ip.is_loopback or ip.is_link_local
                            or ip.is_reserved):
                        raise HTTPException(status_code=403,
                                            detail="host resolves to a private address")
            except OSError:
                raise HTTPException(status_code=403, detail="host does not resolve")
    elif not _host_allowed(payload.url, account):
        raise HTTPException(status_code=403, detail="host is outside the account scope")
    session = _session(origin, account_name)
    if not session or session.get("status") != "active":
        raise HTTPException(status_code=409, detail="session is not active; request authentication")
    key = _key(origin, account_name)
    state = vault.get_state(key)
    if not state:
        raise HTTPException(status_code=409, detail="encrypted session state is missing")
    if not auth.cookies_for_host(state, host):
        raise HTTPException(status_code=403,
                            detail="no stored cookie is scoped to this host")
    method = payload.method.upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        raise HTTPException(status_code=400, detail="method not allowed")
    request_url = payload.url
    resource_probe: dict[str, Any] | None = None
    if payload.resource_ref:
        # Resource aliases are accepted only for a live scheduler task and a
        # read-only, same-host comparison between two verified principals.
        owner_account_name = str(payload.resource_owner_account or "").strip()
        if (origin != "www.dell.com" or host != "www.dell.com" or
                method != "GET" or payload.body is not None or payload.headers or
                not payload.task_id or not owner_account_name or
                owner_account_name == account_name or
                payload.url.count("{resource_id}") != 1):
            raise HTTPException(status_code=403,
                                detail="resource_ref requires an authorized Dell GET task")
        template_parts = urlsplit(payload.url)
        if (template_parts.scheme != "https" or template_parts.hostname != "www.dell.com" or
                template_parts.port is not None or template_parts.username or
                template_parts.password or template_parts.fragment):
            raise HTTPException(status_code=403,
                                detail="resource_ref URL is outside the Dell origin")
        task = db.tasks().find_one({"task_id": payload.task_id}) or {}
        allowed_roles = {"WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC"}
        role = str(task.get("agent_role") or "").upper()
        task_intel = task.get("target_intel") if isinstance(task.get("target_intel"), dict) else {}
        task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        candidate_id = (task.get("candidate_id") or task_intel.get("candidate_id") or
                        task_metadata.get("candidate_id"))
        if (task.get("status") != "running" or role not in allowed_roles or
                task.get("target") != origin or not task.get("quality_gate_passed") or
                not task.get("auth_required") or
                task.get("auth_account") != account_name or
                task.get("owner_account") != owner_account_name or not candidate_id):
            raise HTTPException(status_code=403,
                                detail="resource_ref task is not an active gated comparison")
        intel_id = str(task_intel.get("intel_id") or "")
        intel_doc = db.target_intel().find_one({"intel_id": intel_id}) if intel_id else None
        candidate_state = ((intel_doc or {}).get("candidate_states") or {}).get(
            str(candidate_id))
        if (not candidate_state or candidate_state.get("status") != "task_created" or
                candidate_state.get("task_id") != payload.task_id):
            raise HTTPException(status_code=403,
                                detail="resource_ref task is not linked to a persisted Candidate")
        from . import hypotheses
        if not hypotheses.is_dispatchable(task):
            raise HTTPException(status_code=403,
                                detail="resource_ref task hypothesis is not dispatchable")
        task_endpoint = str(task.get("endpoint") or "")
        if not _resource_task_endpoint_matches(task_endpoint, payload.url):
            raise HTTPException(status_code=403,
                                detail="resource_ref endpoint does not match the active task")

        owner_doc = _account(origin, owner_account_name)
        owner_session = _session(origin, owner_account_name)
        owner_state = vault.get_state(_key(origin, owner_account_name))
        now_naive = db.utcnow().replace(tzinfo=None)
        def verified_live_session(doc: dict[str, Any] | None,
                                  session_doc: dict[str, Any] | None) -> bool:
            if not doc or not session_doc or session_doc.get("status") != "active" or not session_doc.get("identity_verified"):
                return False
            expiry = session_doc.get("expires_at")
            if expiry and expiry.replace(tzinfo=None) <= now_naive:
                return False
            if set(doc.get("allowed_hosts") or []) != {"=www.dell.com"}:
                return False
            return True

        if (not verified_live_session(account, session) or
                account.get("login_backend") != "playwright_dell" or
                not verified_live_session(owner_doc, owner_session) or
                not owner_doc or owner_doc.get("login_backend") != "playwright_dell" or
                not owner_state or not auth.cookies_for_host(owner_state, host) or
                not str(owner_doc.get("identity_marker") or "").strip() or
                str(owner_doc.get("identity_marker") or "").strip().lower() ==
                str(account.get("identity_marker") or "").strip().lower()):
            raise HTTPException(status_code=409,
                                detail="both independent Dell sessions must be identity-verified")
        for scoped_account in (account_name, owner_account_name):
            scoped_lock = db.auth_login_locks().find_one(
                {"target": origin, "account": scoped_account}) or {}
            if scoped_lock.get("active_attempt_id"):
                raise HTTPException(status_code=409,
                                    detail="resource comparison blocked by an active login attempt")
        owner_key = _key(origin, owner_account_name)
        stored_resource = vault.resolve_resource_identifier(
            owner_key, payload.resource_ref)
        if not stored_resource:
            raise HTTPException(status_code=404,
                                detail="resource_ref is not present in the owner account Vault")
        metadata = stored_resource.get("metadata") or {}
        try:
            observed_at = datetime.fromisoformat(str(metadata.get("observed_at") or ""))
            if observed_at.tzinfo:
                observed_at = observed_at.replace(tzinfo=None)
        except ValueError:
            observed_at = None
        if observed_at is None or (now_naive - observed_at) > timedelta(hours=24):
            raise HTTPException(status_code=409,
                                detail="resource_ref evidence is missing or older than 24 hours")
        expected_principal_ref = vault.principal_ref(
            origin, owner_account_name, str(owner_doc.get("identity_marker") or ""))
        if (metadata.get("principal_ref") != expected_principal_ref or
                metadata.get("ownership_status") !=
                "explicit_owner_reference_matches_principal_response" or
                not metadata.get("owner_field_path") or
                not metadata.get("principal_field_path")):
            raise HTTPException(status_code=403,
                                detail="resource ownership was not explicitly correlated")
        raw_identifier = str(stored_resource.get("identifier") or "")
        if not raw_identifier:
            raise HTTPException(status_code=404, detail="resource_ref has no stored identifier")
        request_url = payload.url.replace(
            "{resource_id}", quote(raw_identifier, safe=""), 1)
        resource_probe = {
            "resource_ref": payload.resource_ref,
            "resource_owner_account": owner_account_name,
            "resource_kind": str(stored_resource.get("kind") or ""),
            "raw_identifier": raw_identifier,
            "task_id": payload.task_id,
            "candidate_id": candidate_id,
            "principal_ref": expected_principal_ref,
            "executor_principal_ref": vault.principal_ref(
                origin, account_name, str(account.get("identity_marker") or "")),
        }
    if account.get("login_backend") == "playwright_dell":
        started = time.time()
        try:
            rendered = dell_playwright.backend().request(
                origin, account_name, method, request_url,
                headers=payload.headers, body=payload.body,
                max_bytes=min(payload.max_bytes, MAX_BODY))
        except dell_playwright.DellPlaywrightError as exc:
            return JSONResponse(status_code=502,
                                content={"error": f"Playwright request failed: {exc}"})
        except Exception as exc:
            return JSONResponse(
                status_code=502,
                content={"error": f"Playwright request failed: {type(exc).__name__}"})
        status = int(rendered.get("status") or 0)
        final_url = str(rendered.get("url") or "")
        text = str(rendered.get("body") or "")[: min(payload.max_bytes, MAX_BODY)]
        headers = _redact_headers(rendered.get("headers") or {})
        if resource_probe:
            raw_identifier = resource_probe.pop("raw_identifier")
            encoded_identifier = quote(raw_identifier, safe="")
            safe_final = final_url.replace(encoded_identifier, "{resource_id}")
            safe_final = safe_final.replace(raw_identifier, "{resource_id}")
            final_parts = urlsplit(safe_final)
            safe_path = "/".join(
                "{resource_id}" if unquote(segment) == raw_identifier else segment
                for segment in final_parts.path.split("/"))
            final_ref = dell_playwright.DellPlaywrightBackend._api_reference(
                f"{final_parts.scheme}://{final_parts.netloc}{safe_path}")
            request_ref = dell_playwright.DellPlaywrightBackend._api_reference(
                payload.url)
            if final_parts.hostname == "www.dell.com":
                safe_final_display = (
                    f"https://www.dell.com{(final_ref or {}).get('path', '/')}")
            elif final_parts.hostname:
                safe_final_display = f"redirect-host:{final_parts.hostname}"
            else:
                safe_final_display = ""
            content_type = str(headers.get("content-type") or "")[:120]
            response_shape: Any = "unavailable"
            identifier_value_present = False
            try:
                response_json = json.loads(text)
                response_shape = dell_playwright.DellPlaywrightBackend._json_shape(
                    response_json)
                # This is a correlation hint only. It does not establish that
                # the returned object is owned by, or exposed to, either user.
                identifier_value_present = raw_identifier in json.dumps(
                    response_json, ensure_ascii=False)
            except Exception:
                response_shape = {"type": "text" if text else "empty"}
            evidence_payload = {
                "task_id": resource_probe.get("task_id"),
                "candidate_id": resource_probe.get("candidate_id"),
                "owner_account": resource_probe.get("resource_owner_account"),
                "executor_account": account_name,
                "resource_ref": resource_probe.get("resource_ref"),
                "principal_ref": resource_probe.get("principal_ref"),
                "executor_principal_ref": resource_probe.get("executor_principal_ref"),
                "observed_at": db.iso(),
                "method": method,
                "endpoint_path": (request_ref or {}).get("path", "/"),
                "query_names": sorted({k[:100] for k, _ in
                                        parse_qsl(template_parts.query,
                                                  keep_blank_values=True)})[:40],
                "status": status,
                "final_url": safe_final_display,
                "content_type": content_type,
                "response_shape": response_shape,
                "identifier_value_present": identifier_value_present,
                "outcome": "OBSERVED_ONLY_REQUIRES_VALIDATION",
            }
            evidence = _write_evidence(
                key, "RESOURCE_REFERENCE_REQUEST\n" +
                json.dumps(evidence_payload, ensure_ascii=False) + "\n")
            db.auth_sessions().update_one(
                {"target": origin, "account": account_name},
                {"$set": {"last_used_at": db.utcnow()},
                 "$inc": {"request_count": 1}})
            return {
                "status": status,
                "final_url": safe_final_display,
                "headers": ({"content-type": content_type} if content_type else {}),
                "body": "[resource response values omitted; response shape recorded]",
                "evidence_path": evidence,
                "session_valid": None,
                "auth_observation": "resource_response_observed",
                "resource_result": {
                    "task_id": resource_probe.get("task_id"),
                    "candidate_id": resource_probe.get("candidate_id"),
                    "owner_account": resource_probe.get("resource_owner_account"),
                    "executor_account": account_name,
                    "resource_ref": resource_probe.get("resource_ref"),
                    "resource_kind": resource_probe.get("resource_kind"),
                    "principal_ref": resource_probe.get("principal_ref"),
                    "executor_principal_ref": resource_probe.get("executor_principal_ref"),
                    "observed_at": evidence_payload["observed_at"],
                    "identifier_value_present": identifier_value_present,
                    "outcome": "OBSERVED_ONLY_REQUIRES_VALIDATION",
                },
                "auth_context": {"origin": origin, "account": account_name,
                                 "host": host},
                "browser": "Playwright-Dell",
            }
        expected_marker = str(account.get("identity_marker") or "").strip().lower()
        identity_match = bool(expected_marker and expected_marker in
                              {value.lower() for value in re.findall(
                                  r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                                  text)})
        logged_out = bool(account.get("logged_out_url_contains")) and \
            account["logged_out_url_contains"] in (final_url or "")
        auth_rejected = status in (401, 403)
        if logged_out:
            auth_observation, session_valid = "login_redirect", False
        elif auth_rejected:
            # A target 401/403 proves this request was not accepted. It does
            # not prove the password is invalid or that the session should be
            # invalidated; endpoint policy and WAF controls can also reject it.
            auth_observation, session_valid = "target_rejected_or_blocked", False
        elif 200 <= status < 300 and identity_match:
            auth_observation, session_valid = "identity_verified", True
        else:
            auth_observation, session_valid = "unconfirmed", None
        if logged_out and (host == origin or host.endswith("." + origin)):
            auth.mark_expired(key)
        profile_endpoint = (host == "www.dell.com" and
                            "/account-settings/profile" in
                            urlparse(payload.url).path.lower())
        safe_text = ("[profile payload omitted; identity match recorded separately]"
                     if profile_endpoint else
                     re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                            "<email>", config.redact(text)))
        evidence = _write_evidence(
            key,
            f"REQUEST: {method} {payload.url}\nSTATUS: {status}\nFINAL_URL: {final_url}\n"
            f"headers: {json.dumps(headers, ensure_ascii=False)}\n"
            f"duration_ms: {int((time.time()-started)*1000)}\n"
            f"backend: playwright_dell\nauth_observation: {auth_observation}\n"
            f"identity_match: {str(identity_match).lower()}\n"
            f"state_persist_attempted: {str(rendered.get('state_persist_attempted', False)).lower()}\n"
            f"state_persisted: {str(rendered.get('state_persisted', False)).lower()}\n"
            f"state_persist_error: {rendered.get('state_persist_error') or ''}\n\n{safe_text}",
        )
        db.auth_sessions().update_one(
            {"target": origin, "account": account_name},
            {"$set": {"last_used_at": db.utcnow()},
             "$inc": {"request_count": 1}})
        return {
            "status": status,
            "final_url": final_url,
            "headers": headers,
            "body": safe_text,
            "truncated": bool(rendered.get("length", 0)) and \
                int(rendered.get("length", 0)) > len(text),
            "evidence_path": evidence,
            "session_valid": session_valid,
            "auth_observation": auth_observation,
            "identity_match": identity_match,
            "credential_validity": "unknown" if auth_rejected else None,
            "state_persist_attempted": rendered.get("state_persist_attempted", False),
            "state_persisted": rendered.get("state_persisted", False),
            "state_persist_error": rendered.get("state_persist_error"),
            "auth_context": {"program": program, "origin": origin,
                             "account": account_name, "host": host},
            "browser": "Playwright-Dell",
        }
    pw, ctx = _request_context(state, payload.headers)
    started = time.time()
    try:
        response = ctx.fetch(
            payload.url,
            method=method,
            data=payload.body,
            fail_on_status_code=False,
            max_redirects=5 if payload.follow_redirects else 0,
            timeout=45000,
        )
        raw = response.body()
        text = raw[: max(1000, min(payload.max_bytes, MAX_BODY))].decode("utf-8", "replace")
        headers = _redact_headers(dict(response.headers))
        final_url = response.url
        status = response.status
        # Only the origin that owns the credentials may refresh the stored
        # state.  A sibling host must never be able to clear or replace the
        # cookies of the authentication origin.
        if host == origin or host.endswith("." + origin):
            vault.put_state(key, ctx.storage_state())
    except Exception as exc:
        return JSONResponse(status_code=502, content={"error": f"request failed: {type(exc).__name__}"})
    finally:
        _dispose_request_context(pw, ctx)

    evidence = _write_evidence(
        key,
        f"{method} {payload.url}\nstatus: {status}\nfinal: {final_url}\n"
        f"headers: {json.dumps(headers, ensure_ascii=False)}\n"
        f"duration_ms: {int((time.time()-started)*1000)}\n\n{config.redact(text)}",
    )
    logged_out = bool(account.get("logged_out_url_contains")) and \
        account["logged_out_url_contains"] in (final_url or "")
    low_body = text.lower()
    auth_rejected = status in (401, 403) and any(
        marker in low_body for marker in
        ("no authentication data", "authorization_error", "not authenticated",
         "login required", "sign in to your account"))
    if logged_out and (host == origin or host.endswith("." + origin)):
        auth.mark_expired(key)
    db.auth_sessions().update_one({"target": origin, "account": account_name},
                                  {"$set": {"last_used_at": db.utcnow()},
                                   "$inc": {"request_count": 1}})
    return {
        "status": status,
        "final_url": final_url,
        "headers": headers,
        "body": config.redact(text),
        "truncated": len(raw) > len(text),
        "evidence_path": evidence,
        "session_valid": not logged_out and not auth_rejected,
        "auth_context": {"program": program, "origin": origin,
                         "account": account_name, "host": host},
    }


@APP.post("/v1/browser")
def browser_render(payload: BrowserIn, _: str = Depends(agent_auth)):
    """Render in OpenBot's live browser and retain XHR/fetch evidence."""
    identity = auth.resolve_identity(payload.target, payload.account)
    if not identity:
        raise HTTPException(status_code=404,
                            detail="account is not configured for this host or program")
    account = _account(identity["origin"], identity["account"]) or identity["doc"]
    origin = identity["origin"]
    account_name = identity["account"]
    program = identity["program"]
    host = (urlparse(payload.url).hostname or "").lower()
    if program:
        if not auth.host_in_program_scope(program, host):
            raise HTTPException(status_code=403,
                                detail="host is outside the program scope for this identity")
        if account.get("allowed_hosts") and not _host_allowed(payload.url, account):
            raise HTTPException(status_code=403,
                                detail="host is outside the account scope")
    elif not _host_allowed(payload.url, account):
        raise HTTPException(status_code=403, detail="host is outside the account scope")
    session = _session(origin, account_name)
    if not session or session.get("status") != "active":
        raise HTTPException(status_code=409, detail="session is not active")
    key = _key(origin, account_name)
    state = vault.get_state(key)
    if not state:
        raise HTTPException(status_code=409, detail="session state is missing")
    if not auth.cookies_for_host(state, host):
        raise HTTPException(status_code=403,
                            detail="no stored cookie is scoped to this host")
    if account.get("login_backend") == "playwright_dell":
        if payload.script:
            raise HTTPException(status_code=400,
                                detail="custom scripts are disabled for Dell sessions")
        try:
            rendered = dell_playwright.backend().browser_surface(
                origin, account_name, payload.url, wait_ms=payload.wait_ms)
        except dell_playwright.DellPlaywrightError as exc:
            raise HTTPException(status_code=503,
                                detail=f"Dell browser unavailable: {exc}")
        except Exception as exc:
            raise HTTPException(status_code=503,
                                detail=f"Dell browser unavailable: {type(exc).__name__}")
        lines = [
            f"BROWSER_SURFACE {payload.url}",
            f"final: {rendered.get('final_url')}",
            f"status: {rendered.get('status')}",
            f"identity_match: {str(rendered.get('identity_match')).lower()}",
            f"auth_observation: {rendered.get('auth_observation')}",
            f"state_persist_attempted: {str(rendered.get('state_persist_attempted', False)).lower()}",
            f"state_persisted: {str(rendered.get('state_persisted', False)).lower()}",
            f"state_persist_error: {rendered.get('state_persist_error') or ''}",
            f"resource_evidence: {json.dumps(rendered.get('resource_evidence') or {}, ensure_ascii=False)}",
        ]
        for index, item in enumerate(rendered.get("requests") or [], 1):
            lines.append(f"API_REQUEST {index} {item.get('method')} {item.get('path')} "
                         f"query_names={item.get('query_names')} "
                         f"content_type={item.get('content_type')} "
                         f"observed_at={item.get('observed_at')}")
        for index, item in enumerate(rendered.get("responses") or [], 1):
            lines.append(f"API_RESPONSE {index} status={item.get('status')} "
                         f"{item.get('method')} {item.get('path')} "
                         f"query_names={item.get('query_names')} "
                         f"content_type={item.get('content_type')} "
                         f"observed_at={item.get('observed_at')} "
                         f"shape={json.dumps(item.get('response_shape'), ensure_ascii=False)} "
                         f"resource_refs={json.dumps(item.get('resource_refs') or [], ensure_ascii=False)}")
        evidence = _write_evidence(key, "\n".join(lines) + "\n")
        return {
            "final_url": rendered.get("final_url"),
            "title": rendered.get("title"),
            "status": rendered.get("status"),
            "identity_match": rendered.get("identity_match"),
            "authenticated": rendered.get("authenticated"),
            "auth_observation": rendered.get("auth_observation"),
            "state_persist_attempted": rendered.get("state_persist_attempted", False),
            "state_persisted": rendered.get("state_persisted", False),
            "state_persist_error": rendered.get("state_persist_error"),
            "resource_evidence": rendered.get("resource_evidence"),
            "blocked": rendered.get("blocked"),
            "error": rendered.get("error"),
            "requests": rendered.get("requests"),
            "responses": rendered.get("responses"),
            "request_count": rendered.get("request_count", 0),
            "api_request_count": rendered.get("api_request_count", 0),
            "evidence_path": evidence,
            "auth_context": {"program": program, "origin": origin,
                             "account": account_name, "host": host},
            "browser": "Playwright-Dell",
        }
    cookie_names = set(auth.cookies_for_host(state, host))
    safe_state = {
        "cookies": [cookie for cookie in (state.get("cookies") or [])
                    if cookie.get("name") in cookie_names and (
                        host == str(cookie.get("domain") or "").lstrip(".").lower()
                        or host.endswith("." + str(cookie.get("domain") or "").lstrip(".").lower())
                    )],
        "origins": [],
    }
    try:
        rendered = cdp.browser_surface(
            safe_state, payload.url, wait_ms=payload.wait_ms,
            script=payload.script, max_html=payload.max_html)
    except Exception as exc:
        raise HTTPException(status_code=503,
                            detail=f"OpenBot browser unavailable: {type(exc).__name__}")
    network_lines = []
    for index, request in enumerate(rendered.get("requests") or [], 1):
        network_lines.append(
            f"REQUEST {index} {request.get('method')} {request.get('url')} "
            f"type={request.get('resource_type')} api={request.get('api')}")
    for index, response in enumerate(rendered.get("responses") or [], 1):
        network_lines.append(
            f"RESPONSE {index} status: {response.get('status')} "
            f"{response.get('method')} "
            f"{response.get('url')} type={response.get('resource_type')} "
            f"content-type={response.get('content_type')}")
    evidence = _write_evidence(
        key,
        f"BROWSER_SURFACE {payload.url}\nfinal: {rendered.get('final_url')}\n"
        f"title: {rendered.get('title')}\naccount: {account_name}\n"
        f"request_count: {rendered.get('request_count', 0)}\n"
        f"api_request_count: {rendered.get('api_request_count', 0)}\n"
        + "\n".join(network_lines) + "\n"
        f"console: {json.dumps(rendered.get('console') or [], ensure_ascii=False)}\n"
        f"dialogs: {json.dumps(rendered.get('dialogs') or [], ensure_ascii=False)}\n\n"
        f"{rendered.get('html') or ''}")
    rendered["evidence_path"] = evidence
    rendered["auth_context"] = {"program": program, "origin": origin,
                                "account": account_name, "host": host}
    rendered["browser"] = "OpenBot-CDP"
    return rendered


def _check_session(target: str, account: str) -> dict[str, Any]:
    doc = _session(target, account)
    if not doc:
        return {"active": False, "reason": "no session"}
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
    try:
        result = authenticated_request(RequestIn(target=target, account=account,
                                                 url=check_url, max_bytes=20000), "internal")
    except HTTPException as exc:
        return {"active": False, "reason": exc.detail}
    if acc.get("login_backend") == "playwright_dell":
        verified = result.get("session_valid") is True
        if verified:
            db.auth_sessions().update_one(
                {"target": target, "account": account},
                {"$set": {"last_check_at": db.utcnow()}})
            return {"active": True, "status": result.get("status"),
                    "reason": "identity verified by authenticated response",
                    "auth_observation": result.get("auth_observation")}
        db.auth_sessions().update_one(
            {"target": target, "account": account},
            {"$set": {"last_check_at": db.utcnow()}})
        # Keep the committed session metadata intact. A target rejection or a
        # response without identity proof is an operational usability result,
        # not proof that the stored password is invalid.
        return {"active": False,
                "status": result.get("status"),
                "metadata_status": doc.get("status"),
                "reason": result.get("auth_observation") or "unconfirmed",
                "credential_validity": result.get("credential_validity", "unknown")}
    body = (result.get("body") or "").lower()
    login_marker = (acc.get("logged_out_url_contains") or "/login").lower()
    expired = (login_marker and login_marker in (result.get("final_url") or "").lower()) or \
        any(word in body for word in ("sign in", "log in", "login required"))
    db.auth_sessions().update_one({"target": target, "account": account},
                                  {"$set": {"last_check_at": db.utcnow()}})
    if expired:
        auth.mark_expired(doc["session_id"])
        return {"active": False, "reason": "login page detected"}
    return {"active": True, "status": result.get("status")}


def _verify_host_session(payload: VerifyHostIn) -> dict[str, Any]:
    """Prove whether a stored program session authenticates one host.

    The check is deliberately read-only: it never saves the response state, so
    a sibling application cannot clear the authentication origin's cookies.  It
    requires an active session, a cookie whose Domain covers the host, and a
    successful GET that is not an auth error or a login redirect.
    """
    host = (payload.host or "").strip().lower()
    program = payload.program or db.resolve_watch_program(host) or ""
    identity = auth.resolve_identity(host, payload.account or None)
    base = {"host": host, "program": program}
    if not identity:
        return {**base, "usable": False, "reason": "no_configured_identity"}
    origin, account_name = identity["origin"], identity["account"]
    base.update({"origin": origin, "account": account_name})
    if program and not auth.host_in_program_scope(program, host):
        return {**base, "usable": False, "reason": "host_outside_program_scope"}
    if not program and host != origin and not host.endswith("." + origin):
        return {**base, "usable": False, "reason": "host_outside_program_scope"}
    account = _account(origin, account_name) or identity.get("doc") or {}
    if account.get("allowed_hosts") and not _host_allowed(
            payload.url or f"https://{host}/", account):
        return {**base, "usable": False, "reason": "host_outside_account_scope"}

    session = _session(origin, account_name)
    if not session or session.get("status") != "active":
        return {**base, "usable": False, "reason": "session_expired",
                "access_class": "SESSION_EXPIRED", "cache_status": "miss"}
    expires = session.get("expires_at")
    now_naive = db.utcnow().replace(tzinfo=None)
    if expires and expires.replace(tzinfo=None) < now_naive:
        return {**base, "usable": False, "reason": "session_expired",
                "access_class": "SESSION_EXPIRED", "cache_status": "miss"}

    key = _key(origin, account_name)
    state = vault.get_state(key)
    if not state:
        return {**base, "usable": False, "reason": "session_state_missing",
                "access_class": "SESSION_STATE_MISSING", "cache_status": "miss"}
    cookies = auth.cookies_for_host(state, host)
    if not cookies:
        return {**base, "usable": False, "reason": "no_cookies_for_host",
                "access_class": "SESSION_SCOPE_MISMATCH", "cookies_matched": 0,
                "cache_status": "miss"}

    probe = payload.url or f"https://{host}/"
    probe_fingerprint = vault.fingerprint(
        origin, account_name, "host-check-url", probe)
    session_generation = json.dumps({
        "session_id": session.get("session_id"),
        "status": session.get("status"),
        "identity_verified": bool(session.get("identity_verified")),
        "created_at": str(session.get("created_at") or ""),
        "updated_at": str(session.get("updated_at") or ""),
        "expires_at": str(session.get("expires_at") or ""),
    }, sort_keys=True, separators=(",", ":"))
    session_fingerprint = vault.fingerprint(
        origin, account_name, "host-check-session", session_generation)
    ttl = config.get_int("BUGHUNT_HOST_CHECK_MINUTES", 15)
    cached = db.auth_host_checks().find_one(
        {"host": host, "origin": origin, "account": account_name})
    if (cached and not payload.force and ttl > 0
            and cached.get("session_id") == session.get("session_id")
            and cached.get("probe_fingerprint") == probe_fingerprint
            and cached.get("session_fingerprint") == session_fingerprint
            and cached.get("checked_at")
            and (now_naive - cached["checked_at"]).total_seconds() < ttl * 60):
        result = dict(cached.get("result") or {})
        result["cached"] = True
        result["cache_status"] = "hit"
        return result

    pw, ctx = _request_context(state, {})
    status = None
    final_url = ""
    body = ""
    content_type = ""
    response_headers: dict[str, str] = {}
    try:
        response = ctx.fetch(probe, method="GET", fail_on_status_code=False,
                             max_redirects=5, timeout=45000)
        status = response.status
        final_url = response.url
        response_headers = {str(k).lower(): str(v)
                            for k, v in dict(response.headers or {}).items()}
        content_type = (response_headers.get("content-type") or "").lower()
        body = response.body()[:20000].decode("utf-8", "replace")
    except Exception as exc:
        return {**base, "usable": False,
                "reason": f"request_failed: {type(exc).__name__}",
                "access_class": "NETWORK_ERROR", "cache_status": "miss",
                "probe": _safe_auth_check_url(probe),
                "probe_fingerprint": probe_fingerprint}
    finally:
        _dispose_request_context(pw, ctx)

    reason = None
    path = (urlparse(final_url).path or "").lower()
    if any(marker in path for marker in ("/login", "/imauth", "/signin", "/sign-in")):
        reason = f"login_redirect: {_safe_auth_check_url(final_url)}"
    else:
        low = body.lower()
        if "authorization_error" in low:
            reason = f"authorization_error_{status}"
        elif ("no authentication data" in low
                or "not authenticated" in low or "login required" in low
                or "sign in to your account" in low):
            reason = f"auth_error_{status}"
        elif status in (401, 403):
            reason = f"http_{status}"
        elif status is None or status >= 400:
            reason = f"http_{status}"
        elif not payload.url and "text/html" in content_type:
            # A 200 HTML shell proves nothing: many apps serve the login shell
            # to unauthenticated clients and redirect in JavaScript.  Only an
            # explicit probe URL (an API/authenticated page) is decisive.
            reason = "inconclusive_html_probe"

    access_class = _host_check_access_class(status, reason, response_headers, body)
    safe_headers = {
        name: config.redact(value)[:200]
        for name, value in response_headers.items()
        if name in {"content-type", "server", "via", "retry-after",
                    "x-akamai-request-id", "x-akamai-error",
                    "x-akamai-transformed", "cf-mitigated",
                    "www-authenticate"}
    }
    safe_probe = _safe_auth_check_url(probe)
    safe_final_url = _safe_auth_check_url(final_url)
    retry_after = dell_playwright._retry_after_seconds(
        response_headers.get("retry-after"))
    result = {
        **base, "usable": reason is None, "reason": reason or "ok",
        "status": status, "final_url": safe_final_url, "probe": safe_probe,
        "probe_fingerprint": probe_fingerprint,
        "access_class": access_class, "cache_status": "miss",
        "response_headers": safe_headers,
        "retry_after_seconds": retry_after,
        "content_type": content_type, "cookies_matched": len(cookies),
        "session_id": session.get("session_id"),
        "evidence_path": _write_evidence(
            key, f"VERIFY {safe_probe}\nstatus: {status}\nfinal: {safe_final_url}\n"
                 f"access_class: {access_class}\n"
                 f"retry_after_seconds: {retry_after}\n"
                 f"response_headers: {json.dumps(safe_headers, ensure_ascii=False)}\n"
                 f"cookies_matched: {len(cookies)}\nreason: {reason or 'ok'}\n"),
        "checked_at": db.iso(),
    }
    db.auth_host_checks().update_one(
        {"host": host, "origin": origin, "account": account_name},
        {"$set": {"session_id": session.get("session_id"),
                  "probe_fingerprint": probe_fingerprint,
                  "session_fingerprint": session_fingerprint,
                  "checked_at": now_naive,
                  "result": result, "program": program}},
        upsert=True)
    return result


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
    threading.Thread(target=_watch_loop, name="bughunt-login-watch",
                     daemon=True).start()


@APP.on_event("shutdown")
def _stop_login_watcher() -> None:
    _watch_stop.set()
