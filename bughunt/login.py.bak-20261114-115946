"""Agent-driven login: state machine, attempt limits and secure secret handoff.

The agent drives the OpenBot browser (open, snapshot, type, click, submit_secret).
This module never chooses a selector.  It only:

* tracks the login attempt and its observed state,
* matches OpenBot's pending secure secret request to the attempt,
* supplies the password, Gmail OTP, fixture OTP or TOTP to OpenBot's secure card,
* exports the authenticated cookies/state into the broker's encrypted session,
* resumes the tasks that were waiting for that target/account.

The password/OTP is passed only to `cdp.respond_secret()`, which talks to the
renderer IPC.  It is never written to Mongo, a log or an API response.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from . import auth, cdp, config, db, gmail_otp, notify, tasks, testmode, totp, vault

TERMINAL = {"AUTHENTICATED", "LOGIN_FAILED"}
STATES = ("QUEUED", "PAGE_LOADING", "USERNAME_REQUIRED", "PASSWORD_REQUIRED",
          "OTP_REQUIRED", "HUMAN_INTERACTION_REQUIRED", "IDENTITY_UNCONFIRMED",
          "UNKNOWN_PAGE_STATE", "AUTHENTICATED", "LOGIN_FAILED")

# Review states keep the live browser context and the account lock.  They never
# resubmit a credential and never commit a session; an owner/agent may run a
# read-only inspection or explicitly abort them.
REVIEW_STATES = {"HUMAN_INTERACTION_REQUIRED", "IDENTITY_UNCONFIRMED",
                 "UNKNOWN_PAGE_STATE"}

ALLOWED = {
    "QUEUED": {"QUEUED", "PAGE_LOADING", "USERNAME_REQUIRED", "PASSWORD_REQUIRED",
               "OTP_REQUIRED", "AUTHENTICATED", "LOGIN_FAILED",
               "HUMAN_INTERACTION_REQUIRED", "IDENTITY_UNCONFIRMED",
               "UNKNOWN_PAGE_STATE"},
    "PAGE_LOADING": {"USERNAME_REQUIRED", "PASSWORD_REQUIRED", "OTP_REQUIRED",
                     "AUTHENTICATED", "LOGIN_FAILED", "HUMAN_INTERACTION_REQUIRED",
                     "IDENTITY_UNCONFIRMED", "UNKNOWN_PAGE_STATE"},
    "USERNAME_REQUIRED": {"USERNAME_REQUIRED", "PASSWORD_REQUIRED", "OTP_REQUIRED",
                          "AUTHENTICATED", "LOGIN_FAILED",
                          "HUMAN_INTERACTION_REQUIRED", "IDENTITY_UNCONFIRMED",
                          "UNKNOWN_PAGE_STATE"},
    "PASSWORD_REQUIRED": {"PASSWORD_REQUIRED", "OTP_REQUIRED", "AUTHENTICATED",
                          "LOGIN_FAILED", "HUMAN_INTERACTION_REQUIRED",
                          "IDENTITY_UNCONFIRMED", "UNKNOWN_PAGE_STATE"},
    "OTP_REQUIRED": {"OTP_REQUIRED", "AUTHENTICATED", "LOGIN_FAILED",
                     "HUMAN_INTERACTION_REQUIRED", "IDENTITY_UNCONFIRMED",
                     "UNKNOWN_PAGE_STATE"},
    "HUMAN_INTERACTION_REQUIRED": {"HUMAN_INTERACTION_REQUIRED", "AUTHENTICATED",
                                   "LOGIN_FAILED", "USERNAME_REQUIRED",
                                   "IDENTITY_UNCONFIRMED", "UNKNOWN_PAGE_STATE"},
    "IDENTITY_UNCONFIRMED": {"IDENTITY_UNCONFIRMED", "AUTHENTICATED",
                             "LOGIN_FAILED", "HUMAN_INTERACTION_REQUIRED",
                             "UNKNOWN_PAGE_STATE"},
    "UNKNOWN_PAGE_STATE": {"UNKNOWN_PAGE_STATE", "AUTHENTICATED",
                           "LOGIN_FAILED", "HUMAN_INTERACTION_REQUIRED",
                           "IDENTITY_UNCONFIRMED"},
    "AUTHENTICATED": {"AUTHENTICATED"},
    "LOGIN_FAILED": {"LOGIN_FAILED"},
}

MAX_STEPS = 12
ATTEMPT_TTL_MINUTES = 25
HUMAN_WAIT_MINUTES = 120
DELL_MAX_ATTEMPT_MINUTES = 120
IDENTITY_LEASE_SECONDS = 120
# Zero disables an artificial credential-count quota. Credential submissions
# are still counted for audit and real lockout/cooldown policy remains active.
DEFAULT_DAILY_LIMIT = 0
DEFAULT_WINDOW_LIMIT = 0
DAILY_WINDOW_HOURS = 24
_watch_lock = threading.Lock()
_dispatch_lock = threading.Lock()


class FinalizationPending(RuntimeError):
    """Broker finalization is not ready yet; not a credential failure."""


class LoginRefused(Exception):
    def __init__(self, message: str, retry_after: int = 0, *, code: str = "",
                 next_attempt_at=None, permanent: bool = False,
                 http_status: int | None = None,
                 evidence: dict[str, Any] | None = None):
        super().__init__(message)
        self.retry_after = retry_after
        self.code = code or message.split(":", 1)[0].strip().lower().replace(" ", "_")
        self.next_attempt_at = next_attempt_at
        self.permanent = permanent
        self.http_status = http_status
        self.evidence = evidence or {}


def dell_hard_deadline(doc: dict, now=None):
    """One absolute bound, never a sliding extension of a Dell login."""
    now = now or db.utcnow()
    base = doc.get("created_at") or doc.get("started_at") or now
    cap = base + timedelta(minutes=DELL_MAX_ATTEMPT_MINUTES)
    bound = doc.get("hard_expires_at") or cap
    return min(bound, cap, key=lambda t: t.replace(tzinfo=None))


def _attempt_expiry(doc: dict, now, minutes: int):
    candidate = now + timedelta(minutes=minutes)
    if doc.get("backend") == "playwright_dell":
        return min(candidate, dell_hard_deadline(doc, now), key=lambda t: t.replace(tzinfo=None))
    return candidate


def identity_lease_active(doc: dict, now=None) -> bool:
    now = (now or db.utcnow()).replace(tzinfo=None)
    operation = doc.get("identity_operation") or {}
    lease = operation.get("lease_until")
    return bool(operation.get("status") == "running" and lease and
                min(lease, dell_hard_deadline(doc), key=lambda t: t.replace(tzinfo=None)).replace(tzinfo=None) > now)


def begin_identity_verification(attempt_id: str, correlation_id: str) -> dict:
    doc = get(attempt_id)
    now = db.utcnow()
    if not doc or doc.get("state") in TERMINAL or not doc.get("expires_at") or doc["expires_at"].replace(tzinfo=None) <= now.replace(tzinfo=None):
        raise LoginRefused("identity_operation_attempt_not_active")
    if identity_lease_active(doc, now):
        raise LoginRefused("identity_operation_already_running")
    hard = dell_hard_deadline(doc, now)
    lease = now + timedelta(seconds=IDENTITY_LEASE_SECONDS)
    if hard.replace(tzinfo=None) < lease.replace(tzinfo=None):
        raise LoginRefused("identity_operation_insufficient_time")
    expires = min(max(doc["expires_at"], lease, key=lambda t: t.replace(tzinfo=None)), hard,
                  key=lambda t: t.replace(tzinfo=None))
    updated = db.db()["login_attempts"].find_one_and_update(
        {"attempt_id": attempt_id, "state": {"$nin": list(TERMINAL)},
         "expires_at": doc["expires_at"], "$or": [
             {"identity_operation.status": {"$ne": "running"}},
             {"identity_operation.lease_until": {"$lte": now}},
             {"identity_operation.lease_until": {"$exists": False}}]},
        {"$set": {"expires_at": expires, "hard_expires_at": hard,
                  "identity_operation": {"correlation_id": correlation_id, "status": "running",
                                         "stage": "starting", "lease_until": lease}}},
        return_document=ReturnDocument.AFTER)
    if not updated:
        raise LoginRefused("identity_operation_state_changed")
    return updated


def _id() -> str:
    return f"LA-{db.utcnow():%Y%m%d}-{secrets.token_hex(3)}"


def _account(target: str, account: str) -> dict[str, Any] | None:
    return db.auth_accounts().find_one({"target": target, "account": account})


def _origin(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise LoginRefused("login_url must be HTTPS for the secure handoff")
    return f"{parsed.scheme}://{parsed.netloc}"


def _host(url: str) -> str:
    value = url if "://" in (url or "") else f"//{url}"
    return (urlparse(value).hostname or "").lower()


def _safe_evidence(text: str) -> str:
    return config.redact(text or "")[:1200]


def _naive(value):
    return value.replace(tzinfo=None) if value and getattr(value, "tzinfo", None) else value


def _host_under(host: str, origin: str) -> bool:
    host = (host or "").lower().rstrip(".")
    origin = (origin or "").lower().rstrip(".")
    return bool(host and origin and (host == origin or host.endswith("." + origin)))


def _safe_flow_url(url: str) -> str:
    """Keep origin/path diagnostics; discard query, fragment and userinfo."""
    try:
        parsed = urlsplit(str(url or ""))
        if not parsed.scheme or not parsed.hostname:
            return ""
        host = parsed.hostname.lower()
        if parsed.port:
            host += f":{parsed.port}"
        path = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                      "<email>", parsed.path or "/")[:240]
        return urlunsplit((parsed.scheme, host, path, "", ""))
    except (TypeError, ValueError):
        return ""


def _safe_flow_headers(headers: Any, base_url: str = "") -> dict[str, str]:
    """Allow only response metadata that cannot carry cookies or credentials."""
    allowed = {"content-type", "server", "via", "retry-after",
               "x-akamai-request-id", "x-akamai-error",
               "x-akamai-transformed"}
    out: dict[str, str] = {}
    try:
        items = headers.items()
    except Exception:
        return out
    for name, value in items:
        key = str(name).lower().strip()
        if key in allowed:
            out[key] = re.sub(r"[\r\n]", " ", str(value))[:200]
        elif key == "location":
            out["location"] = _safe_flow_url(urljoin(
                base_url or "https://www.dell.com/", str(value)))
    return out


def _flow_retry_after(value: str | None) -> int | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return max(0, int(text))
    except ValueError:
        try:
            when = parsedate_to_datetime(text)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            return max(0, int((when - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return None


def _flow_challenge_classification(status: int | None,
                                   headers: dict[str, str],
                                   body: str) -> str:
    header_text = " ".join(f"{k}={v}" for k, v in headers.items()).lower()
    low = (body or "").lower()
    if "akamai" in header_text or "akamai" in low or "akamai ghost" in low:
        return "akamai_marker_observed"
    if "access denied" in low or "request unsuccessful" in low:
        return "access_denied_marker_observed"
    if status == 403:
        return "http_403_unclassified"
    if status == 429:
        return "http_429_unclassified"
    return "no_challenge_marker"


class _FlowRedirects(urllib.request.HTTPRedirectHandler):
    """Record the unauthenticated redirect chain without following credentials."""

    def __init__(self) -> None:
        self.chain: list[str] = []
        self.events: list[dict[str, Any]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        self.chain.append(str(newurl))
        self.events.append({"status": int(code),
                            "from": _safe_flow_url(req.full_url),
                            "to": _safe_flow_url(newurl)})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _flow_path(url: str) -> str:
    parsed = urlparse(url)
    return (parsed.path or "/")[:160]


def _flow_preflight(url: str, acc: dict[str, Any]) -> dict[str, Any]:
    """Read-only check that the login URL enters the expected site flow.

    A consumer Dell account must not be sent to the Premier business flow: the
    Premier store selector answers a StepUp/unauthorized session with the
    generic "Please check your login credentials" page, which looks like a bad
    password.  The check reads the unauthenticated redirect chain only; it never
    types, submits or consumes a credential.  Network failures are reported as
    unchecked rather than treated as a credential failure.
    """
    flow = str(acc.get("login_flow") or "").strip().lower()
    if flow not in {"consumer", "premier"}:
        return {"checked": False, "flow": flow or "auto"}
    handler = _FlowRedirects()
    opener = urllib.request.build_opener(handler)
    request = urllib.request.Request(
        url, method="GET",
        headers={"User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) "
                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/131.0 Safari/537.36")},
    )
    response_headers: Any = {}
    error_body = ""
    try:
        with opener.open(request, timeout=10) as response:
            final_url = response.geturl()
            status = response.status
            response_headers = response.headers
    except urllib.error.HTTPError as exc:
        final_url = exc.geturl()
        status = exc.code
        response_headers = exc.headers or {}
        try:
            # Inspect only enough bytes to classify known markers. Never persist
            # or return response text from this independent flow preflight.
            error_body = exc.read(12_000).decode("utf-8", "replace")
        except Exception:
            error_body = ""
    except Exception as exc:
        return {"checked": False, "source": "urllib_flow_preflight",
                "authoritative_for_browser": False, "flow": flow,
                "error": type(exc).__name__}
    chain = [url, *handler.chain]
    if final_url and final_url not in chain:
        chain.append(final_url)
    premier = any("/premier" in item.lower() for item in chain)
    consumer = any("/myaccount" in item.lower() for item in chain)
    safe_headers = _safe_flow_headers(response_headers, final_url)
    hosts = {(urlsplit(item).hostname or "").lower()
             for item in [url, *handler.chain, final_url]}
    idp_redirect = any(
        "/di/" in urlsplit(item).path.lower() or
        "/dci/" in urlsplit(item).path.lower()
        for item in [url, *handler.chain, final_url]
    )
    redirect_classification = (
        "cross_origin_redirect" if len(hosts) > 1 else
        "dell_identity_provider_redirect" if idp_redirect else
        "same_origin_redirect" if handler.events else "no_redirect")
    challenge = _flow_challenge_classification(status, safe_headers, error_body)
    target_access = status in {403, 429}
    detail = {"checked": True, "source": "urllib_flow_preflight",
              "authoritative_for_browser": False,
              "blocking": False, "flow": flow, "status": status,
              "classification": "TARGET_ACCESS_DENIED" if target_access else "FLOW_PREFLIGHT_OBSERVED",
              "navigation_stage": "unauthenticated_flow_preflight",
              "final_url": _safe_flow_url(final_url),
              "chain": [_flow_path(item) for item in chain[-8:]],
              "redirect_chain": handler.events[-8:],
              "redirect_classification": redirect_classification,
              "response_headers": safe_headers,
              "retry_after_seconds": _flow_retry_after(safe_headers.get("retry-after")),
              "challenge_classification": challenge,
              "premier_redirect": premier, "consumer_redirect": consumer}
    if flow == "consumer" and premier:
        raise LoginRefused(
            "login_flow_mismatch: consumer account entered the Dell Premier "
            "flow; the Premier store selector reports a generic credential "
            "error even when the IdP accepted the password. Use the Dell My "
            "Account URL, not /account or /premier.",
            code="login_flow_mismatch", permanent=True,
            http_status=status, evidence=detail)
    if flow == "premier" and consumer:
        raise LoginRefused(
            "login_flow_mismatch: Premier account entered the Dell consumer "
            "My Account flow",
            code="login_flow_mismatch", permanent=True,
            http_status=status, evidence=detail)
    return detail


def _blocked_account(target: str, account: str, program: str) -> bool:
    """Explicit operational hold; it is removed only by configuration review."""
    raw = config.get("BUGHUNT_LOGIN_AUTOMATION_BLOCKED_ACCOUNTS", "")
    wanted = {(part.split(":", 1)[0].strip().lower(),
               part.split(":", 1)[1].strip())
              for part in raw.split(",") if ":" in part}
    return ((program.lower(), account) in wanted or
            ((target or "").lower(), account) in wanted)


def _identity(target: str, account: str) -> dict[str, Any]:
    requested_host = _host(target)
    identity = auth.resolve_identity(requested_host, account)
    if not identity:
        raise LoginRefused("no_configured_identity", code="no_configured_identity",
                           permanent=True)
    origin = _host(identity.get("origin") or "") or (identity.get("origin") or "").lower()
    if requested_host != origin and not _host_under(requested_host, origin):
        raise LoginRefused(
            f"authorization_error: {requested_host} has independent login origin {origin}",
            code="authorization_error", permanent=True)
    canonical = _account(origin, identity["account"]) or identity.get("doc") or {}
    if not canonical:
        raise LoginRefused("no_configured_identity", code="no_configured_identity",
                           permanent=True)
    return {"requested_target": requested_host, "origin": origin,
            "account": identity["account"], "program": identity.get("program") or
            db.resolve_watch_program(origin) or "", "doc": canonical}


def _attempt_times(target: str, account: str, now) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    attempts = db.db()["login_attempts"]
    daily = list(attempts.find({"target": target, "account": account,
                                "created_at": {"$gte": now - timedelta(hours=24)}}))
    recent = [row for row in daily
              if _naive(row.get("created_at")) and
              _naive(row["created_at"]) >= _naive(now - timedelta(minutes=15))]
    return daily, recent


def _daily_limit(acc: dict[str, Any]) -> int:
    """Return a configured daily cap, or zero when the cap is disabled."""
    default = max(0, config.get_int("BUGHUNT_LOGIN_MAX_DAILY_ATTEMPTS",
                                    DEFAULT_DAILY_LIMIT))
    if not acc.get("max_attempts_per_day_explicit"):
        return default
    try:
        return max(0, int(acc.get("max_attempts_per_day", default)))
    except (TypeError, ValueError):
        return default


def _window_limit(acc: dict[str, Any]) -> int:
    default = max(0, config.get_int("BUGHUNT_LOGIN_MAX_ATTEMPTS_PER_15M",
                                    DEFAULT_WINDOW_LIMIT))
    if not acc.get("max_attempts_per_15m_explicit"):
        return default
    try:
        return max(0, int(acc.get("max_attempts_per_15m", default)))
    except (TypeError, ValueError):
        return default


def _attempt_consumes_quota(row: dict[str, Any]) -> bool:
    """True only when a credential was actually submitted for this attempt.

    HTTP 403, browser launch/context failures, flow mismatches and pages that
    never reached a password field must not consume the password-attempt quota.
    New attempts write ``quota_consumed`` explicitly; legacy rows are inferred
    from their state, secret events and error class.
    """
    if row.get("quota_consumed") is True:
        return True
    if row.get("quota_consumed") is False:
        return False
    if int(row.get("credential_events") or row.get("secret_events") or 0) > 0:
        return True
    history_states = {str(item.get("state") or "")
                      for item in (row.get("history") or [])
                      if isinstance(item, dict)}
    if history_states & {"PASSWORD_REQUIRED", "OTP_REQUIRED", "AUTHENTICATED"}:
        return True
    state = str(row.get("state") or "")
    if state in {"PASSWORD_REQUIRED", "OTP_REQUIRED", "AUTHENTICATED"}:
        return True
    low = str(row.get("last_error") or "").lower()
    history_text = " ".join(
        str(item.get("evidence") or "") for item in (row.get("history") or [])
        if isinstance(item, dict)).lower()
    haystack = f"{low} {history_text}"
    if any(marker in haystack for marker in (
            "blocked_access", "access denied", "browser_error",
            "browser_launch_failed", "browser_context", "context_lost",
            "low-memory", "low_memory", "cdp unavailable", "cdp_unavailable",
            "openbot_browser.open refused", "0 tabs", "browser unavailable",
            "مرورگر", "صفحه لود", "flow_mismatch", "unknown_page_state",
            "email_submit_failed", "captcha_or_email_failed", "state_mismatch")):
        return False
    # A LOGIN_FAILED row with no explicit flag and no pre-credential marker is
    # treated as a real credential failure for backward compatibility.
    return state in {"LOGIN_FAILED", "HUMAN_INTERACTION_REQUIRED"}


def _quota_snapshot(target: str, account: str, *, now=None) -> dict[str, Any]:
    """Read-only daily/window quota view for CLI, API and admission."""
    now = now or db.utcnow()
    acc = _account(target, account) or {}
    daily, recent = _attempt_times(target, account, now)
    counted = [row for row in daily if _attempt_consumes_quota(row)]
    recent_counted = [row for row in recent if _attempt_consumes_quota(row)]
    limit = _daily_limit(acc)
    window_limit = _window_limit(acc)
    reset_at = None
    if counted:
        first = min((_naive(row.get("created_at")) for row in counted
                     if row.get("created_at")), default=None)
        if first:
            reset_at = first + timedelta(hours=DAILY_WINDOW_HOURS)
    counted_ids = [row.get("attempt_id") for row in counted
                   if row.get("attempt_id")][:30]
    excluded_ids = [row.get("attempt_id") for row in daily
                    if not _attempt_consumes_quota(row)
                    and row.get("attempt_id")][:30]
    credential_events = 0
    if counted_ids:
        try:
            credential_events = db.db()["login_secret_events"].count_documents({
                "attempt_id": {"$in": counted_ids},
                "result": "submitted",
            })
        except Exception:
            credential_events = 0
    return {
        "daily_limit": limit,
        "daily_used": len(counted),
        "daily_remaining": max(0, limit - len(counted)) if limit else None,
        "reset_at": db.iso(reset_at) if reset_at else None,
        "window_hours": DAILY_WINDOW_HOURS,
        "window_limit": window_limit,
        "window_used": len(recent_counted),
        "window_remaining": max(0, window_limit - len(recent_counted)) if window_limit else None,
        "attempts_in_window": len(daily),
        "excluded_pre_credential": len(daily) - len(counted),
        "counted_attempt_ids": counted_ids,
        "excluded_attempt_ids": excluded_ids,
        "credential_events": credential_events,
    }


def migrate_login_quota_defaults(daily_default: int | None = None,
                                 window_default: int | None = None) -> dict[str, Any]:
    """Apply configured quota defaults without changing explicitly pinned accounts."""
    daily_default = max(0, int(config.get_int(
        "BUGHUNT_LOGIN_MAX_DAILY_ATTEMPTS", DEFAULT_DAILY_LIMIT)
        if daily_default is None else daily_default))
    window_default = max(0, int(config.get_int(
        "BUGHUNT_LOGIN_MAX_ATTEMPTS_PER_15M", DEFAULT_WINDOW_LIMIT)
        if window_default is None else window_default))
    now = db.utcnow()
    accounts = db.auth_accounts()
    daily_query = {"max_attempts_per_day_explicit": {"$ne": True},
                   "max_attempts_per_day": {"$ne": daily_default}}
    window_query = {"max_attempts_per_15m_explicit": {"$ne": True},
                    "max_attempts_per_15m": {"$ne": window_default}}
    changed = []
    for row in accounts.find({"$or": [daily_query, window_query]}, {
            "target": 1, "account": 1, "max_attempts_per_day": 1,
            "max_attempts_per_15m": 1}):
        changed.append({"target": row.get("target"), "account": row.get("account"),
                        "daily_old": row.get("max_attempts_per_day"),
                        "window_old": row.get("max_attempts_per_15m")})
    daily_updated = accounts.update_many(
        daily_query,
        {"$set": {"max_attempts_per_day": daily_default,
                  "daily_limit_migrated_at": now, "updated_at": now}},
    )
    window_updated = accounts.update_many(
        window_query,
        {"$set": {"max_attempts_per_15m": window_default,
                  "window_limit_migrated_at": now, "updated_at": now}},
    )
    return {"daily_default": daily_default,
            "daily_accounts_updated": daily_updated.modified_count,
            "window_default": window_default,
            "window_accounts_updated": window_updated.modified_count,
            "accounts_with_unpinned_quota_updates": changed}


def migrate_legacy_daily_limit(default: int | None = None) -> dict[str, Any]:
    """Backward-compatible entry point for deployment scripts."""
    return migrate_login_quota_defaults(daily_default=default)


def record_credential_event(attempt_id: str, method: str,
                            source: str = "playwright_dell") -> None:
    """Audit one real credential submission and mark the quota as consumed."""
    now = db.utcnow()
    request_id = f"credential-{attempt_id}-{method}-{secrets.token_hex(4)}"
    try:
        db.db()["login_secret_events"].insert_one({
            "request_id": request_id, "attempt_id": attempt_id,
            "method": method, "source": source, "result": "submitted",
            "at": now,
        })
    except DuplicateKeyError:
        pass
    update: dict[str, Any] = {
        "quota_consumed": True,
        "last_credential_at": now,
        "updated_at": now,
    }
    if method == "password":
        update["password_submitted_at"] = now
    elif method == "otp":
        update["otp_submitted_at"] = now
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": update,
         "$inc": {"credential_events": 1,
                  f"{method}_submit_count": 1}},
    )


def record_observation(attempt_id: str, observed: dict[str, Any],
                       stored_state: str | None = None) -> None:
    """Persist redacted page-state metadata; never a cookie or secret."""
    now = db.utcnow()
    identity = observed.get("identity") or {}
    raw_target = observed.get("target_response") or {}
    target_response = None
    if isinstance(raw_target, dict):
        target_response = {
            key: raw_target[key] for key in (
                "classification", "source", "status", "navigation_stage",
                "final_url", "redirect_classification", "retry_after_seconds",
                "challenge_classification", "observed_at")
            if key in raw_target
        }
        safe_headers = raw_target.get("response_headers") or {}
        if isinstance(safe_headers, dict):
            allowed_headers = {"content-type", "server", "via", "retry-after",
                               "x-akamai-request-id", "x-akamai-error",
                               "x-akamai-transformed", "location"}
            target_response["response_headers"] = {
                str(key).lower(): config.redact(str(value))[:200]
                for key, value in safe_headers.items()
                if str(key).lower() in allowed_headers
            }
        chain = raw_target.get("redirect_chain") or []
        if isinstance(chain, list):
            target_response["redirect_chain"] = [
                {key: row.get(key) for key in ("status", "url", "redirect_to")
                 if key in row}
                for row in chain[-12:] if isinstance(row, dict)
            ]
    raw_events = observed.get("target_access_events") or []
    safe_events = []
    if isinstance(raw_events, list):
        allowed_headers = {"content-type", "server", "via", "retry-after",
                           "x-akamai-request-id", "x-akamai-error",
                           "x-akamai-transformed", "location"}
        for row in raw_events[-12:]:
            if not isinstance(row, dict):
                continue
            event = {key: row.get(key) for key in (
                "status", "url", "method", "resource_type",
                "main_frame_navigation", "navigation_stage") if key in row}
            headers = row.get("headers") or {}
            if isinstance(headers, dict):
                event["response_headers"] = {
                    str(key).lower(): config.redact(str(value))[:200]
                    for key, value in headers.items()
                    if str(key).lower() in allowed_headers
                }
            safe_events.append(event)
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": {
            "observed_state": observed.get("observed_state"),
            "identity_status": observed.get("identity_status") or "unknown",
            "last_inspect": {
                "at": db.iso(now),
                "url": observed.get("url"),
                "title": observed.get("title"),
                "stage": observed.get("stage"),
                "stored_state": stored_state,
                "state_match": observed.get("state_match"),
                "identity_status": observed.get("identity_status"),
                "marker_in_body": bool(identity.get("marker_in_body")),
                "other_email_present": bool(identity.get("other_email_present")),
                "probe_confirmed": bool((observed.get("probe") or {}).get("confirmed")),
                "target_response": target_response,
                "target_access_events": safe_events,
            },
            "updated_at": now,
        }},
    )


def _record_admission_lock(identity: dict[str, Any], result: dict[str, Any], now) -> None:
    if result.get("code") not in {"automation_suppressed", "daily_limit", "window_limit"}:
        return
    db.auth_login_locks().update_one(
        {"target": identity["origin"], "account": identity["account"]},
        {"$set": {"state": "BLOCKED" if result.get("permanent") else "COOLDOWN",
                  "permanent": bool(result.get("permanent")),
                  "lock_code": result.get("code"),
                  "last_reason": _safe_evidence(result.get("reason") or ""),
                  "next_attempt_at": result.get("next_attempt_at"),
                  "updated_at": now}},
        upsert=True)


def admission(target: str, account: str, *, now=None,
              exclude_attempt_id: str | None = None) -> dict[str, Any]:
    """Pure admission/read path used by the scheduler before any login task."""
    now = now or db.utcnow()
    identity = _identity(target, account)
    origin = identity["origin"]
    account_name = identity["account"]
    acc = identity["doc"]
    quota = _quota_snapshot(origin, account_name, now=now)
    if auth.session_active(origin, account_name):
        return {**identity, "allowed": False, "code": "session_already_active",
                "reason": "session_already_active", "permanent": True,
                "quota": quota}
    if _blocked_account(origin, account_name, identity["program"]):
        result = {**identity, "allowed": False, "code": "automation_suppressed",
                  "reason": "automatic login is explicitly suppressed for this account",
                  "permanent": True, "quota": quota}
        _record_admission_lock(identity, result, now)
        return result
    lock = db.auth_login_locks().find_one({"target": origin, "account": account_name}) or {}
    active_id = lock.get("active_attempt_id")
    if active_id and active_id != exclude_attempt_id:
        active = get(active_id)
        if active and active.get("state") not in TERMINAL:
            return {**identity, "allowed": False, "code": "account_login_active",
                    "reason": "another login attempt is active for this account",
                    "permanent": False, "quota": quota}
        db.auth_login_locks().update_one(
            {"target": origin, "account": account_name,
             "active_attempt_id": active_id},
            {"$set": {"active_attempt_id": None, "state": "READY",
                      "updated_at": now}}, upsert=False)
    next_at = lock.get("next_attempt_at")
    if next_at and _naive(next_at) > _naive(now):
        seconds = max(1, int((_naive(next_at) - _naive(now)).total_seconds()))
        return {**identity, "allowed": False, "code": lock.get("lock_code") or "backoff",
                "reason": lock.get("last_reason") or "login retry is cooling down",
                "retry_after": seconds, "next_attempt_at": next_at,
                "permanent": bool(lock.get("permanent")), "quota": quota}
    if lock.get("permanent"):
        return {**identity, "allowed": False, "code": lock.get("lock_code") or "login_blocked",
                "reason": lock.get("last_reason") or "login is blocked pending review",
                "next_attempt_at": next_at, "permanent": True, "quota": quota}
    if quota["daily_limit"] > 0 and quota["daily_used"] >= quota["daily_limit"]:
        daily_counted = [row for row in _attempt_times(origin, account_name, now)[0]
                         if _attempt_consumes_quota(row)]
        first = min((_naive(row.get("created_at")) for row in daily_counted
                     if row.get("created_at")),
                    default=_naive(now))
        allowed_at = first + timedelta(hours=DAILY_WINDOW_HOURS)
        result = {**identity, "allowed": False, "code": "daily_limit",
                  "reason": (f"daily login attempt limit reached "
                             f"({quota['daily_used']}/{quota['daily_limit']})"),
                  "retry_after": max(1, int((allowed_at - _naive(now)).total_seconds())),
                  "next_attempt_at": allowed_at, "permanent": False,
                  "quota": quota}
        _record_admission_lock(identity, result, now)
        return result
    if quota["window_limit"] > 0 and quota["window_used"] >= quota["window_limit"]:
        first = min((_naive(row.get("created_at")) for row in
                     [row for row in _attempt_times(origin, account_name, now)[1]
                      if _attempt_consumes_quota(row)]
                     if row.get("created_at")), default=_naive(now))
        allowed_at = first + timedelta(minutes=15)
        result = {**identity, "allowed": False, "code": "window_limit",
                  "reason": (f"15-minute login attempt limit reached "
                             f"({quota['window_used']}/{quota['window_limit']})"),
                  "retry_after": max(1, int((allowed_at - _naive(now)).total_seconds())),
                  "next_attempt_at": allowed_at, "permanent": False,
                  "quota": quota}
        _record_admission_lock(identity, result, now)
        return result
    return {**identity, "allowed": True, "next_attempt_at": None,
            "retry_after": 0, "permanent": False, "quota": quota}


def _reserve_account(origin: str, account: str, attempt_id: str, now) -> None:
    """Atomically reserve one account; concurrent scheduler calls cannot race."""
    coll = db.auth_login_locks()
    existing = coll.find_one({"target": origin, "account": account})
    if existing and existing.get("active_attempt_id"):
        active = get(existing["active_attempt_id"])
        if active and active.get("state") not in TERMINAL:
            raise LoginRefused("account_login_active", code="account_login_active")
        coll.update_one({"target": origin, "account": account,
                         "active_attempt_id": existing.get("active_attempt_id")},
                        {"$set": {"active_attempt_id": None,
                                  "state": "READY", "updated_at": now}})
    query = {"target": origin, "account": account,
             "$or": [{"active_attempt_id": None},
                      {"active_attempt_id": {"$exists": False}}]}
    updated = coll.find_one_and_update(
        query,
        {"$set": {"active_attempt_id": attempt_id, "state": "ACTIVE",
                  "updated_at": now}},
    )
    if updated:
        return
    try:
        coll.insert_one({"target": origin, "account": account,
                         "active_attempt_id": attempt_id, "state": "ACTIVE",
                         "created_at": now, "updated_at": now,
                         "permanent": False, "last_reason": None,
                         "failure_count": 0})
    except DuplicateKeyError:
        current = coll.find_one({"target": origin, "account": account}) or {}
        active = get(current.get("active_attempt_id") or "")
        if active and active.get("state") not in TERMINAL:
            raise LoginRefused("account_login_active", code="account_login_active")
        raise LoginRefused("account_login_reservation_race", code="account_login_active")


def _failure_policy(reason: str, lock: dict[str, Any]) -> dict[str, Any]:
    low = (reason or "").lower()
    # Explicit credential/MFA rejections are real login failures.  Internal
    # Broker finalization, profile, snapshot, material and retirement errors
    # are not and must never create a long login-failure cooldown.
    if any(marker in low for marker in (
            'credential_rejected', 'mfa_rejected', 'invalid credentials',
            'incorrect password', 'invalid verification code')):
        pass
    elif (low.startswith(('auth_application_', 'auth_material_', 'auth_portal_',
                          'auth_finalize_')) or
          any(marker in low for marker in (
              'native_state_retirement_unverified',
              'authentication_snapshot', 'broker_finalization'))):
        return {'code': 'operation_incomplete', 'permanent': False,
                'next': db.utcnow() + timedelta(minutes=config.get_int(
                    'BUGHUNT_LOGIN_BROWSER_BACKOFF_MINUTES', 5))}
    if "authorization_error" in low or "origin" in low and "mismatch" in low:
        return {"code": "authorization_error", "permanent": True, "next": None}
    if (low.startswith("timeout at state ") or
            "human interaction wait expired" in low or
            "task closed without a committed session" in low or
            "identity_navigation_not_active" in low or
            "identity_operation" in low or "identity verification" in low or
            any(marker in low for marker in ("playwright_timeout", "profile_navigation", "profile_spa_render",
                                             "worker_queue_timeout", "worker_operation_timeout", "broker_client_timeout")) or
            "recovery: task deadline exceeded" in low):
        return {"code": "operation_incomplete", "permanent": False,
                "next": db.utcnow() + timedelta(minutes=config.get_int(
                    "BUGHUNT_LOGIN_BROWSER_BACKOFF_MINUTES", 5))}
    if low.startswith("login attempt ") and any(marker in low for marker in (
            "before the task completed", "expired before delivery", "expired or failed before the task ended")):
        return {"code": "operation_incomplete", "permanent": False,
                "next": db.utcnow() + timedelta(minutes=config.get_int("BUGHUNT_LOGIN_BROWSER_BACKOFF_MINUTES", 5))}
    # Operational browser failures are not credential failures.  They must not
    # turn into a long account lock; a short retry delay is enough.
    if any(marker in low for marker in (
            "browser context lost", "context_lost", "browser_launch_failed",
            "browser unavailable", "cdp unavailable", "low-memory",
            "browser_context", "openbot_browser tools not available",
            "openbot_browser tools unavailable")):
        return {"code": "browser_unavailable", "permanent": False,
                "next": db.utcnow() + timedelta(minutes=config.get_int(
                    "BUGHUNT_LOGIN_BROWSER_BACKOFF_MINUTES", 5))}
    if "otp" in low and ("unconfigured" in low or "unexpected" in low):
        return {"code": "factor_mismatch", "permanent": True, "next": None}
    if "session already active" in low:
        return {"code": "session_already_active", "permanent": True, "next": None}
    if "rate_limited" in low or "http 429" in low:
        match = re.search(r"retry_after_seconds=(\d+)", low)
        remote_seconds = int(match.group(1)) if match else 0
        return {"code": "rate_limited", "permanent": False,
                "next": db.utcnow() + timedelta(seconds=max(1800, remote_seconds))}
    if "target_access_denied" in low and "http 403" in low:
        return {"code": "target_access_denied", "permanent": False,
                "next": db.utcnow() + timedelta(minutes=30)}
    if "blocked_access" in low or "access denied" in low:
        return {"code": "blocked_access", "permanent": False,
                "next": db.utcnow() + timedelta(minutes=30)}
    failures = int(lock.get("failure_count") or 0) + 1
    max_failures = config.get_int("BUGHUNT_LOGIN_MAX_RETRYABLE_FAILURES", 2)
    if failures >= max_failures:
        return {"code": "repeated_login_failure", "permanent": True, "next": None}
    return {"code": "login_failure_backoff", "permanent": False,
            "next": db.utcnow() + timedelta(
                minutes=config.get_int("BUGHUNT_LOGIN_FAILURE_BACKOFF_MINUTES", 360))}


def _release_account(attempt: dict[str, Any], reason: str, *, authenticated: bool = False) -> None:
    origin, account = attempt.get("target"), attempt.get("account")
    if not origin or not account:
        return
    now = db.utcnow()
    lock = db.auth_login_locks().find_one({"target": origin, "account": account}) or {}
    if authenticated:
        update = {"active_attempt_id": None, "state": "READY",
                  "lock_code": None,
                  "permanent": False, "next_attempt_at": None,
                  "last_reason": None, "last_failure_class": None,
                  "failure_count": 0, "updated_at": now}
    else:
        policy = _failure_policy(reason, lock)
        operational = policy["code"] in {"browser_unavailable", "operation_incomplete"}
        remote_throttle = policy["code"] == "rate_limited"
        update = {"active_attempt_id": None,
                  "state": "BLOCKED" if policy["permanent"] else "COOLDOWN",
                  "permanent": policy["permanent"],
                  "next_attempt_at": policy["next"],
                  "lock_code": policy["code"],
                  "last_failure_class": policy["code"],
                  "last_reason": _safe_evidence(reason),
                  "failure_count": int(lock.get("failure_count") or 0) +
                                  (0 if operational or remote_throttle else 1),
                  "last_failed_at": now, "updated_at": now}
        if operational:
            update["operational_failure_count"] = int(lock.get("operational_failure_count") or 0) + 1
        if remote_throttle:
            update["remote_throttle_count"] = int(lock.get("remote_throttle_count") or 0) + 1
    db.auth_login_locks().update_one(
        {"target": origin, "account": account,
         "active_attempt_id": attempt.get("attempt_id")},
        {"$set": update}, upsert=False)


def start(*, target: str, account: str, requested_by: str = "agent",
          task_id: str | None = None, login_url: str | None = None,
          approved: bool = False, backend: str | None = None,
          application_host: str | None = None) -> dict[str, Any]:
    identity = _identity(target, account)
    origin = identity["origin"]
    account_name = identity["account"]
    acc = identity["doc"]
    from . import auth_material
    if application_host:
        if (not approved or origin != auth_material.DIGICERT_ORIGIN or
                application_host != auth_material.DIGICERT_APPLICATION or
                not auth.host_in_program_scope(identity['program'], application_host)):
            raise LoginRefused('AUTH_APPLICATION_ORIGIN_NOT_APPROVED')
    backend = (backend or acc.get("login_backend") or "openbot").strip().lower()
    if backend in {"", "agent"}:
        backend = "openbot"
    if backend not in {"openbot", "playwright_dell"}:
        raise LoginRefused(f"unsupported login backend: {backend}",
                           code="unsupported_login_backend", permanent=True)
    test_mode = testmode.is_test_target(origin, acc)
    admission_result = admission(identity["requested_target"], account_name)
    if not admission_result.get("allowed") and not test_mode:
        raise LoginRefused(
            admission_result.get("reason") or admission_result.get("code") or "login refused",
            retry_after=int(admission_result.get("retry_after") or 0),
            code=admission_result.get("code") or "login_refused",
            next_attempt_at=admission_result.get("next_attempt_at"),
            permanent=bool(admission_result.get("permanent")))
    if (not test_mode and not approved
            and config.get("BUGHUNT_ALLOW_REAL_LOGIN", "0") != "1"):
        raise LoginRefused(
            "a real-target login needs owner approval: run `sudo bb-auth login "
            "--target ... --account ...`, or set BUGHUNT_ALLOW_REAL_LOGIN=1 for "
            "continuous reauthentication")
    url = login_url or acc.get("login_url") or ""
    login_url_origin = _origin(url)
    now = db.utcnow()
    login_host = _host(url)
    if _host(login_url_origin) != origin or not _host_under(login_host, origin):
        raise LoginRefused(
            f"authorization_error: login URL {login_host} is not under origin {origin}",
            code="authorization_error", permanent=True)
    flow_check = _flow_preflight(url, acc)
    if backend == "playwright_dell":
        busy = db.db()["login_attempts"].find_one({
            "backend": "playwright_dell",
            "target": origin,
            "account": account_name,
            "state": {"$nin": list(TERMINAL)},
        })
        if busy:
            raise LoginRefused("another_login_active",
                               code="account_login_active", permanent=False)
    # Use the canonical authentication origin for all session/account keys.
    # A sibling Watch host is metadata only and can never become a new login
    # origin by accident.
    source = (acc.get("otp_source") or acc.get("otp_mode") or "none").strip().lower()
    mailbox_id = None
    if source == "gmail":
        mailbox_id = (acc.get("gmail_mailbox_id") or "primary").strip()
        if not gmail_otp.get_mailbox(mailbox_id):
            raise LoginRefused(
                f"gmail mailbox '{mailbox_id}' is not configured; add it with "
                "`sudo bb-auth gmail add` and assign it to this account")

    from . import openbot

    agent = openbot.resolve("WATCH_AUTH_SESSION") or {}
    attempt = {
        "attempt_id": _id(),
        "target": origin,
        "target_origin": identity["requested_target"],
        "login_origin": origin,
        "program": identity["program"],
        "account": account_name,
        "login_url": url,
        "origin": origin,
        "backend": backend,
        "agent_id": agent.get("agent_id"),
        "agent_name": agent.get("name"),
        "requested_by": requested_by,
        "gmail_mailbox_id": mailbox_id,
        "identity_marker": (acc.get("identity_marker") or acc.get("username") or ""),
        "login_flow": acc.get("login_flow") or "",
        "flow_check": flow_check,
        "test_mode": bool(test_mode),
        "task_id": task_id,
        "state": "QUEUED",
        "queued_at": now,
        "started_at": None,
        "history": [{"state": "QUEUED", "at": now, "evidence": "attempt queued"}],
        "created_at": now,
        "updated_at": now,
        "expires_at": None,
        "step_count": 0,
        "secret_events": 0,
        "credential_events": 0,
        "quota_consumed": False,
        "identity_status": "unknown",
        "observed_state": None,
        "last_error": None,
        "completed_at": None,
    }
    if application_host:
        attempt['application_approval'] = {
            'host': application_host, 'approved_at': now, 'source': requested_by,
            'native_turn_id': openbot.active_turn_id(agent.get('agent_id') or '')}
    elif origin == auth_material.DIGICERT_ORIGIN and approved:
        # Owner approval for the account portal is recorded separately from a
        # ONE application approval.  It can only ever yield a portal session.
        # Only an owner-chat receipt is turn-bound; the owner/admin CLI path
        # has no chat turn and is bound to its recorded "owner" source.
        portal_turn = (openbot.active_turn_id(agent.get('agent_id') or '')
                       if str(requested_by).startswith('owner-chat:') else '')
        attempt['portal_approval'] = {
            'host': auth_material.DIGICERT_PORTAL, 'approved_at': now,
            'source': requested_by, 'native_turn_id': portal_turn}
    if backend == "playwright_dell":
        attempt["hard_expires_at"] = dell_hard_deadline(attempt, now)
    _reserve_account(origin, account_name, attempt["attempt_id"], now)
    try:
        db.db()["login_attempts"].insert_one(attempt)
    except Exception:
        _release_account(attempt, "login attempt could not be persisted")
        raise
    watch_program = identity["program"] or origin
    if backend == "playwright_dell":
        brief = (
            "PLAYWRIGHT LOGIN TASK. OpenBot owns this attempt; the Broker owns the "
            "Playwright browser. Do NOT open this target in the OpenBot browser.\n"
            + ("TEST MODE: never notify the owner; never request a real OTP; "
               "the broker uses the fixture source.\n" if test_mode else "")
            + f"Attempt: {attempt['attempt_id']}\n"
            f"Watch program: {watch_program}\nTarget origin: {identity['requested_target']}\n"
            f"Login origin: {origin}\nAccount: {account_name}\n"
            f"Login URL: {url}\n\n"
            "Use the existing Broker tools only:\n"
            f"  bb login playwright-open --attempt-id {attempt['attempt_id']}\n"
            f"  bb login playwright-continue --attempt-id {attempt['attempt_id']}\n"
            f"  bb login playwright-status --attempt-id {attempt['attempt_id']}\n\n"
            "The Broker launches Playwright, fills the password from Vault, reads the "
            "OTP from the account mailbox, checks the trusted-device checkbox and saves "
            "the session only after inline read-only Profile identity verification. "
            "Overview is not completion: the Broker uses the observed Profile URL in the same Context, "
            "requires the full exact email, then commits. If identity is unconfirmed or an identity "
            "operation is in progress, read identity-operation status and stop; do not repeat Login, "
            "continue, OTP, verification or restart. Preserve the Context for review. "
            "Follow /opt/watch/bug-hunters/agents/WATCH_AUTH_SESSION.md. "
            "Never ask for or print a password, CAPTCHA text, OTP, cookie "
            "or token. The CAPTCHA answer is submitted by the owner to the Broker, not "
            "through this agent.\n\n"
            "If `playwright-open` returns stage=waiting_for_human, stop and report "
            "WAITING_FOR_HUMAN with the attempt ID and CAPTCHA image path. Do not close "
            "the task and do not start another login. The Broker will send a continuation "
            "message after the owner answers, then call `playwright-continue` on the same "
            "attempt. If stage=blocked_access, report BLOCKED_ACCESS, close the task as "
            "failed and do not retry. If stage=authenticated, close this task with "
            "`bb task result <task_id> --status completed` after verifying the "
            "Broker session."
        )
    else:
        brief = (
            "AGENT-DRIVEN LOGIN TASK. Drive the OpenBot browser yourself; there are no CSS "
            "selectors in any script.\n"
            + ("TEST MODE: never notify the owner; never request a real OTP; "
               "the broker uses the fixture source.\n" if test_mode else "")
            + f"Attempt: {attempt['attempt_id']}\n"
            f"Watch program: {watch_program}\nTarget origin: {identity['requested_target']}\n"
            f"Login origin: {origin}\nAccount: {account_name}\n"
            f"Login URL: {url}\n\n"
            "This is an owner-authorized AUTH_LOGIN task. The login host can differ from the "
            "Watch program name; that is not an out-of-scope target.\n\n"
            "Follow /opt/watch/bug-hunters/agents/WATCH_AUTH_SESSION.md exactly: "
            "first invoke the native openbot.tool_search broker (OpenCode Code Mode: "
            "tools.openbot.tool_search inside execute), describe the browser schemas, "
            "and call openbot_browser.list_tabs through openbot.tool_call. Browser tools "
            "are deferred behind this broker; an outer catalog search alone cannot establish "
            "that they are unavailable. Do not launch standalone Chrome as a fallback. Then "
            "open the tab with openbot_browser, take fresh snapshots, identify the current step, "
            "type the username, click Next/Sign in, and at an observed password or factor step call "
            "openbot_browser.submit_secret WITHOUT loginId. The broker answers the secure card "
            "with the stored secret only when that factor is explicitly configured; you never see it. "
            "Do not assume OTP. Update the state with "
            "`bb login state <attempt> --state ...` as you observe each step. "
            "After the password/OTP submission, DO NOT run portal-principal, portal, "
            "application or commit commands: the Broker autonomously observes the "
            "post-login page, validates fresh session material, writes the encrypted "
            "Vault state, activates the account-bound session and retires the native "
            "tab. Poll `bb login show <attempt>` for an AUTHENTICATED state/session. "
            "Never use a CSS selector from this brief. "
            "If CAPTCHA/passkey/recovery/ambiguous step: request_takeover and stop."
        )
    if application_host:
        brief += (
            f'\nAPPLICATION CONTINUATION APPROVED: {application_host}. '
            'The Broker does not require the page to display an email or username. '
            'Inspect the visible Private CA/ONE service assignment and launch only its '
            'observed tile; do not open unrelated services or guess a callback. '
            'Stop on absent service, linking, unexpected origin or unsupported state. '
            'After the approved application page is reached, do not run application '
            'or commit commands: the Broker will capture the application session, '
            'write the encrypted Vault state and retire both approved origins. '
            'No API verification or hunting is authorized.')
    elif origin == 'accounts.digicert.com':
        brief += (
            '\nPORTAL-ONLY DIGICERT LOGIN: no application-host approval was supplied. '
            'Do not open one.digicert.com, demo.one.digicert.com, or any Private CA/ONE '
            'service. Do not treat the Private CA marketing tile as application access. '
            'Stay on accounts.digicert.com. The Broker does not require the portal to '
            'display an email, username or profile menu. After password/OTP it '
            'autonomously captures the mandatory access cookie, commits the encrypted '
            'portal-only session and retires the native tab. Do not call '
            'portal-principal, portal or commit. Never use document.cookie or guess '
            'cookie names; no API verification or hunting is authorized.')
    task, created = tasks.create(
        program=watch_program, asset=origin, endpoint=url, category="AUTH_LOGIN",
        agent_role="WATCH_AUTH_SESSION",
        title=f"Login {target} ({account})", brief=brief, priority=95,
        auth_target=origin, auth_account=account_name, created_by=requested_by,
        timeout_minutes=20, max_requests=5,
        parameter=attempt["attempt_id"], test_mode=bool(test_mode),
    )
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt["attempt_id"]},
        {"$set": {"task_id": task["task_id"], "watch_program": watch_program}},
    )
    attempt["task_id"] = task["task_id"]
    attempt["watch_program"] = watch_program
    # Native delegation: if WATCH_AUTH_SESSION has Local scripts, deliver the
    # packet immediately instead of waiting for the next Coordinator routine.
    dispatch = dispatch_attempt(attempt["attempt_id"])
    attempt = get(attempt["attempt_id"]) or attempt
    attempt["dispatch"] = dispatch
    return _public(attempt)


def _public(doc: dict[str, Any]) -> dict[str, Any]:
    lock = db.auth_login_locks().find_one(
        {"target": doc.get("target"), "account": doc.get("account")}) or {}
    return {
        "attempt_id": doc["attempt_id"],
        "test_mode": bool(doc.get("test_mode")),
        "gmail_mailbox_id": doc.get("gmail_mailbox_id"),
        "target": doc["target"],
        "target_origin": doc.get("target_origin") or doc["target"],
        "login_origin": doc.get("login_origin") or doc.get("origin"),
        "backend": doc.get("backend") or "openbot",
        "program": doc.get("program") or doc.get("watch_program"),
        "account": doc["account"],
        "login_url": doc["login_url"],
        "origin": doc["origin"],
        "state": doc["state"],
        "task_id": doc.get("task_id"),
        "watch_program": doc.get("watch_program"),
        "trusted_device": doc.get("trusted_device") or "unknown",
        "browser_profile_id": doc.get("browser_profile_id") or "",
        "playwright_profile_mode": doc.get("playwright_profile_mode") or "",
        "login_flow": doc.get("login_flow") or "",
        "flow_check": doc.get("flow_check") or {},
        "delivery_id": doc.get("delivery_id"),
        "agent_id": doc.get("agent_id"),
        "created_at": db.iso(doc["created_at"]),
        "updated_at": db.iso(doc["updated_at"]),
        "expires_at": db.iso(doc.get("expires_at")),
        "step_count": doc.get("step_count", 0),
        "last_error": doc.get("last_error"),
        "identity_status": doc.get("identity_status") or "unknown",
        "identity_source": doc.get("identity_source") or "configured_account",
        "authentication_basis": doc.get("authentication_basis"),
        "session": doc.get("session"),
        "finalization": {
            "status": ("committed" if doc.get("session") else
                       "pending" if doc.get("credential_events") else "not_started"),
            "last_at": db.iso(doc.get("finalization_last_at")) if doc.get("finalization_last_at") else None,
            "last_reason": doc.get("finalization_last_reason"),
        },
        "identity_phase": doc.get("identity_phase"),
        "identity_verification": doc.get("identity_verification"),
        "identity_evidence_path": doc.get("identity_evidence_path"),
        "identity_evidence": _safe_evidence(doc.get("identity_evidence") or ""),
        "observed_state": doc.get("observed_state"),
        "application_approval": doc.get("application_approval"),
        "application_observation": doc.get("application_observation"),
        "portal_approval": doc.get("portal_approval"),
        "portal_observation": doc.get("portal_observation"),
        "portal_diagnostic": doc.get("portal_diagnostic"),
        "portal_first_diagnostic": doc.get("portal_first_diagnostic"),
        "portal_diagnostic_history": doc.get("portal_diagnostic_history") or [],
        "portal_enforcement_blocked": bool(doc.get("portal_enforcement_blocked")),
        "portal_cleanup": doc.get("portal_cleanup"),
        "portal_workflow": doc.get("portal_workflow"),
        "portal_next_operation": _portal_next_operation(doc) if _is_portal_attempt(doc) else None,
        "last_inspect": doc.get("last_inspect") or {},
        "quota": _quota_snapshot(doc.get("target") or "", doc.get("account") or ""),
        "lock": {"state": lock.get("state"),
                 "code": lock.get("lock_code"),
                 "permanent": bool(lock.get("permanent")),
                 "next_attempt_at": db.iso(lock.get("next_attempt_at"))
                 if lock.get("next_attempt_at") else None,
                 "last_reason": lock.get("last_reason"),
                 "failure_count": lock.get("failure_count", 0)},
        "history": [
            {"state": row.get("state"), "at": db.iso(row.get("at")),
             "evidence": _safe_evidence(row.get("evidence", ""))}
            for row in (doc.get("history") or [])[-8:]
        ],
    }


def _active_started_attempt(exclude: str | None = None) -> dict[str, Any] | None:
    query: dict[str, Any] = {
        "started_at": {"$ne": None},
        "state": {"$nin": list(TERMINAL)},
    }
    if exclude:
        query["attempt_id"] = {"$ne": exclude}
    return db.db()["login_attempts"].find_one(query, sort=[("started_at", -1)])


def _can_start(agent_id: str, attempt_id: str) -> tuple[bool, str]:
    if _active_started_attempt(attempt_id):
        return False, "another_login_active"
    # Only one AUTH_LOGIN delivery may exist in OpenBot at a time.
    busy_task = db.tasks().find_one({
        "category": "AUTH_LOGIN",
        "status": {"$in": ["assigned", "running"]},
        "delivery_id": {"$ne": None},
        "task_id": {"$ne": (get(attempt_id) or {}).get("task_id")},
    })
    if busy_task:
        return False, "login_delivery_active"
    try:
        from . import openbot

        if openbot.active_deliveries(agent_id):
            return False, "agent_has_queued_delivery"
        if openbot.agent_has_active_turn(agent_id):
            return False, "agent_turn_active"
    except Exception:
        return False, "agent_state_unknown"
    return True, "ok"


def dispatch_attempt(attempt_id: str) -> dict[str, Any]:
    """Send the next login task only when the shared browser is free.

    Other attempts stay QUEUED in Mongo with no delivery and no TTL.  This is
    what makes OpenBot's mailbox queue sequential instead of batching three
    login messages into one turn.
    """
    with _dispatch_lock:
        doc = get(attempt_id)
        if not doc:
            raise LoginRefused("unknown login attempt")
        task_id = doc.get("task_id")
        if not task_id:
            return {"ok": False, "reason": "task_missing"}
        task = tasks.get(task_id)
        if not task:
            return {"ok": False, "reason": "task_missing"}
        if task.get("delivery_id") and task.get("status") in ("assigned", "running"):
            return {"ok": True, "already": True, "delivery_id": task["delivery_id"]}
        from . import openbot

        acc = _account(doc["target"], doc["account"]) or {}
        if acc.get("dispatch_enabled") is False:
            return {"ok": False, "reason": "dispatch_disabled"}
        agent = openbot.resolve("WATCH_AUTH_SESSION") or {}
        if not agent.get("agent_id") or not agent.get("allow_automation"):
            return {"ok": False, "reason": "local_scripts_off",
                    "note": "Coordinator will deliver the queued task"}
        if auth.session_active(doc["target"], doc["account"]):
            _finish(attempt_id, "LOGIN_FAILED",
                    "session already active; duplicate login skipped")
            tasks.complete(task_id, status="completed",
                           summary="session already active; duplicate login skipped",
                           confidence=1.0, agent_id="login-lifecycle")
            return {"ok": False, "reason": "session_already_active"}
        admission_result = admission(doc["target"], doc["account"],
                                     exclude_attempt_id=attempt_id)
        if not admission_result.get("allowed"):
            reason = admission_result.get("reason") or admission_result.get("code")
            _finish(attempt_id, "LOGIN_FAILED", f"admission refused: {reason}")
            return {"ok": False, "reason": admission_result.get("code"),
                    "next_attempt_at": db.iso(admission_result["next_attempt_at"])
                    if admission_result.get("next_attempt_at") else None}
        backend = doc.get("backend") or "openbot"
        # Check the shared Auth Agent before selecting a profile or closing
        # tabs. A queued login must not mutate an in-progress account's tab.
        allowed, reason = _can_start(agent["agent_id"], attempt_id)
        if not allowed:
            return {"ok": False, "reason": reason}
        if backend == "playwright_dell":
            # The Broker owns the Playwright browser.  Do not touch OpenBot's
            # tabs or profiles for this account.
            prepared = {"backend": "playwright_dell",
                        "browser": "broker-playwright"}
        else:
            level = openbot.memory_level()
            if level in ("low", "critical"):
                return {"ok": False, "reason": f"openbot_memory_{level}"}
            profile_id = str(acc.get("browser_profile_id") or "").strip()
            try:
                cdp.set_agent_browser_profile(agent["agent_id"], profile_id or None)
                prepared = cdp.prepare_login_origin(
                    doc["origin"], clear_cookies=not bool(profile_id))
                db.db()['login_attempts'].update_one({'attempt_id': attempt_id},
                    {'$set': {'browser_profile_id': profile_id,
                              'browser_profile_verified_at': db.utcnow()}})
            except Exception as exc:
                diagnostic = {'attempt_id': attempt_id, 'code': 'AUTH_PORTAL_BROWSER_PROFILE_PREPARATION_FAILED',
                              'stage': 'browser_profile_selection', 'at': db.utcnow()}
                db.db()['login_attempts'].update_one({'attempt_id': attempt_id},
                    {'$set': {'portal_diagnostic': diagnostic}})
                return {"ok": False,
                        "reason": f"browser_prepare_failed: {type(exc).__name__}"}
        allowed, reason = _can_start(agent["agent_id"], attempt_id)
        if not allowed:
            if task.get("status") == "assigned" and not task.get("delivery_id"):
                tasks.dispatch_failed(task_id, reason)
            return {"ok": False, "reason": reason}
        assigned = tasks.assign_for_dispatch(task_id, agent["agent_id"],
                                             timeout_minutes=20)
        if not assigned:
            return {"ok": False, "reason": "not_queued",
                    "status": (tasks.get(task_id) or {}).get("status")}
        packet = tasks.agent_packet(assigned, agent["agent_id"])
        sent = openbot.send_message(agent["agent_id"], packet,
                                    client_message_id=f"login:{attempt_id}")
        delivery_id = None
        for item in sent.get("deliveries") or []:
            delivery_id = item.get("id")
            break
        if not delivery_id:
            tasks.dispatch_failed(task_id, sent.get("error", "no delivery"))
            return {"ok": False, "reason": "send_failed",
                    "error": sent.get("error", "no delivery")}
        tasks.record_delivery(task_id, delivery_id, agent["agent_id"])
        now = db.utcnow()
        db.db()["login_attempts"].update_one(
            {"attempt_id": attempt_id},
            {"$set": {"state": "QUEUED", "dispatched_at": now,
                      "delivery_id": delivery_id,
                      "agent_id": agent["agent_id"],
                      "started_at": None, "expires_at": None},
             "$push": {"history": {"state": "QUEUED", "at": now,
                                    "evidence": "queued in OpenBot; TTL starts at execution"}}})
        return {"ok": True, "delivery_id": delivery_id,
                "agent_id": agent["agent_id"], "prepared": prepared}


def mark_started_for_task(task_id: str) -> dict[str, Any] | None:
    """Start the operational TTL only when the agent really begins the task."""
    doc = db.db()["login_attempts"].find_one({"task_id": task_id})
    if not doc or doc.get("started_at") or doc.get("state") in TERMINAL:
        return None
    now = db.utcnow()
    db.db()["login_attempts"].update_one(
        {"attempt_id": doc["attempt_id"], "started_at": None},
        {"$set": {"state": "PAGE_LOADING", "started_at": now,
                  "expires_at": _attempt_expiry(doc, now, ATTEMPT_TTL_MINUTES),
                  "updated_at": now},
         "$push": {"history": {"state": "PAGE_LOADING", "at": now,
                                "evidence": "agent started the task"}}})
    task = tasks.get(task_id)
    if task:
        timeout = int((task.get("budget") or {}).get("timeout_minutes") or 20)
        tasks.db.tasks().update_one(
            {"task_id": task_id},
            {"$set": {"status": "running",
                      "deadline": now + timedelta(minutes=timeout),
                      "lease_until": now + timedelta(minutes=timeout + 10),
                      "started_at": now, "updated_at": now}})
    return {"attempt_id": doc["attempt_id"], "started_at": db.iso(now),
            "expires_at": db.iso(_attempt_expiry(doc, now, ATTEMPT_TTL_MINUTES))}


def _close_finished_attempts() -> int:
    """Release an attempt whose task was closed without commit."""
    closed = 0
    for attempt in db.db()["login_attempts"].find({
            "state": {"$nin": list(TERMINAL)}, "started_at": {"$ne": None}}):
        task = tasks.get(attempt.get("task_id") or "")
        if not task or task.get("status") not in ("completed", "failed",
                                                   "timeout", "cancelled"):
            continue
        now = db.utcnow()
        history = list(attempt.get("history") or [])
        history.append({"state": "LOGIN_FAILED", "at": now,
                        "evidence": "task closed without a committed session"})
        db.db()["login_attempts"].update_one(
            {"attempt_id": attempt["attempt_id"]},
            {"$set": {"state": "LOGIN_FAILED",
                      "last_error": "task closed without a committed session",
                      "updated_at": now, "completed_at": now,
                      "history": history[-20:]}})
        # The task is closed, so the persistent per-account lock must be
        # released too.  Without this, a later controlled attempt is refused
        # with account_login_active even though this attempt is terminal.
        _release_account(attempt, "task closed without a committed session")
        db.event(attempt.get("task_id") or "", "auth_attempt_closed",
                 {"attempt_state": "LOGIN_FAILED"}, actor="login-lifecycle")
        closed += 1
    return closed


def release_stale_locks() -> int:
    """Release a per-account lock whose active attempt is already terminal.

    A task can be closed by the Coordinator after a state transition that did
    not pass through ``_finish``.  The attempt is then terminal while the lock
    still names it, which makes the next login fail with
    ``account_login_active``.  This is metadata-only repair.
    """
    released = 0
    now = db.utcnow()
    for lock in db.auth_login_locks().find({"active_attempt_id": {"$ne": None}}):
        active = get(lock.get("active_attempt_id") or "")
        if active and active.get("state") not in TERMINAL:
            continue
        db.auth_login_locks().update_one(
            {"_id": lock["_id"],
             "active_attempt_id": lock.get("active_attempt_id")},
            {"$set": {"active_attempt_id": None, "state": "READY",
                      "permanent": False, "next_attempt_at": None,
                      "last_reason": None, "last_failure_class": None,
                      "failure_count": 0, "updated_at": now}},
        )
        released += 1
    return released


def reset_lock(target: str, account: str, reason: str,
               actor: str = "owner") -> dict[str, Any]:
    """Authenticated, idempotent stale-lock repair after owner review.

    It refuses while a non-terminal attempt owns the lock; it never deletes the
    account, session, Vault item or browser profile.
    """
    now = db.utcnow()
    lock = db.auth_login_locks().find_one(
        {"target": target, "account": account}) or {}
    active_id = lock.get("active_attempt_id")
    active = get(active_id) if active_id else None
    if active and active.get("state") not in TERMINAL:
        raise LoginRefused(
            f"attempt {active_id} is still {active.get('state')}; abort it first")
    db.auth_login_locks().update_one(
        {"target": target, "account": account},
        {"$set": {"active_attempt_id": None, "state": "READY",
                  "permanent": False, "next_attempt_at": None,
                  "last_reason": _safe_evidence(reason) or "owner lock reset",
                  "lock_code": None, "last_failure_class": None,
                  "failure_count": 0, "reset_by": actor,
                  "reset_at": now, "updated_at": now}},
        upsert=True,
    )
    return {"ok": True, "target": target, "account": account,
            "state": "READY", "reason": _safe_evidence(reason)}


def recover_stuck() -> list[dict[str, Any]]:
    """Interrupt an AUTH_SESSION turn that exceeded its operational deadline."""
    from . import openbot

    now = db.utcnow()
    naive = now.replace(tzinfo=None)
    recovered = []
    for task in db.tasks().find({"category": "AUTH_LOGIN",
                                 "status": {"$in": ["assigned", "running"]},
                                 "deadline": {"$lt": now}}):
        attempt = db.db()["login_attempts"].find_one({"task_id": task["task_id"]})
        if not attempt or not attempt.get("started_at"):
            continue
        if (attempt.get("backend") == "playwright_dell" and
                (identity_lease_active(attempt, now) or
                 (attempt.get("expires_at") and attempt["expires_at"].replace(tzinfo=None) > naive))):
            # The task's old deadline is not the browser operation's lease.
            db.tasks().update_one({"task_id": task["task_id"]}, {"$set": {"deadline": attempt["expires_at"]}})
            continue
        agent = openbot.resolve("WATCH_AUTH_SESSION") or {}
        turn_id = openbot.active_turn_id(agent.get("agent_id") or "")
        interrupted = cdp.interrupt_turn(agent.get("agent_id") or "", turn_id) if turn_id else False
        _finish(attempt["attempt_id"], "LOGIN_FAILED",
                f"recovery: task deadline exceeded at state {attempt.get('state')}")
        tasks.complete(task["task_id"], status="failed",
                       summary=f"recovery: task deadline exceeded at state "
                               f"{attempt.get('state')}",
                       confidence=0.0, agent_id="recovery")
        recovered.append({"task_id": task["task_id"], "turn_id": turn_id,
                          "interrupted": interrupted})
    return recovered


def promote_next() -> dict[str, Any] | None:
    """Start one queued login when the browser and agent are free."""
    if _active_started_attempt():
        return None
    from . import openbot

    agent = openbot.resolve("WATCH_AUTH_SESSION") or {}
    agent_id = agent.get("agent_id")
    if not agent_id:
        return None
    try:
        if openbot.active_deliveries(agent_id) or openbot.agent_has_active_turn(agent_id):
            return None
    except Exception:
        return None
    rows = list(db.tasks().find({"category": "AUTH_LOGIN", "status": "queued"},
                                {"_id": 0}).sort("created_at", 1).limit(20))
    def rank(task: dict[str, Any]) -> tuple[int, Any]:
        attempt = db.db()["login_attempts"].find_one({"task_id": task["task_id"]})
        acc = _account(task.get("asset") or "", task.get("auth_account") or "") or {}
        source = (acc.get("otp_source") or acc.get("otp_mode") or "none").lower()
        return (0 if source == "gmail" else 1 if source == "totp" else 2,
                task.get("created_at"))
    for task in sorted(rows, key=rank):
        attempt = db.db()["login_attempts"].find_one({"task_id": task["task_id"]})
        if not attempt or attempt.get("state") != "QUEUED":
            continue
        try:
            result = dispatch_attempt(attempt["attempt_id"])
        except LoginRefused:
            continue
        if result.get("ok"):
            return {"task_id": task["task_id"],
                    "attempt_id": attempt["attempt_id"], **result}
    return None


def get(attempt_id: str) -> dict[str, Any] | None:
    return db.db()["login_attempts"].find_one({"attempt_id": attempt_id})


def get_for_account(target: str, account: str) -> dict[str, Any] | None:
    return db.db()["login_attempts"].find_one(
        {"target": target, "account": account, "state": {"$nin": list(TERMINAL)}},
        sort=[("created_at", -1)],
    )


def show(attempt_id: str) -> dict[str, Any]:
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    return _public(doc)


def list_attempts(limit: int = 20) -> list[dict[str, Any]]:
    rows = db.db()["login_attempts"].find({}).sort("created_at", -1).limit(limit)
    return [_public(row) for row in rows]


def identity(attempt_id: str) -> dict[str, Any]:
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    acc = _account(doc["target"], doc["account"]) or {}
    return {"attempt_id": attempt_id, "username": acc.get("username", ""),
            "target": doc["target"], "account": doc["account"]}


def update_state(attempt_id: str, state: str, evidence: str = "",
                 actor: str = "WATCH_AUTH_SESSION",
                 trusted_device: str = "") -> dict[str, Any]:
    if state not in STATES:
        raise LoginRefused(f"unknown state: {state}")
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    current = doc.get("state", "PAGE_LOADING")
    if state not in ALLOWED.get(current, set()) and state != current:
        raise LoginRefused(f"invalid transition {current} -> {state}")
    now = db.utcnow()
    if (doc.get("backend") == "playwright_dell" and state not in TERMINAL and
            ((doc.get("expires_at") and doc["expires_at"].replace(tzinfo=None) <= now.replace(tzinfo=None)) or
             dell_hard_deadline(doc, now).replace(tzinfo=None) <= now.replace(tzinfo=None))):
        raise LoginRefused("attempt_expired: a state update cannot renew an expired Dell login")
    steps = int(doc.get("step_count") or 0) + 1
    if steps > MAX_STEPS:
        _finish(attempt_id, "LOGIN_FAILED", "step limit reached", notify_owner=True)
        raise LoginRefused("login step limit reached")
    history = list(doc.get("history") or [])
    history.append({"state": state, "at": now, "evidence": _safe_evidence(evidence)})
    update: dict[str, Any] = {
        "state": state, "step_count": steps, "updated_at": now,
        "history": history[-20:],
    }
    if state not in TERMINAL:
        if not doc.get("started_at"):
            update["started_at"] = now
        human_wait = state in REVIEW_STATES
        update["expires_at"] = _attempt_expiry(doc, now,
            HUMAN_WAIT_MINUTES if human_wait else ATTEMPT_TTL_MINUTES)
        if human_wait:
            update["human_wait_until"] = update["expires_at"]
    if trusted_device:
        if trusted_device not in {"checked", "unchecked", "not_present", "unknown"}:
            raise LoginRefused(f"invalid trusted_device status: {trusted_device}")
        update["trusted_device"] = trusted_device
    if state == "AUTHENTICATED":
        # Authentication is bound to the configured account, its dedicated
        # Browser Profile and the successful credential/OTP flow.  A rendered
        # email/username/menu is not required and is never used as proof.
        update["identity_evidence"] = _safe_evidence(evidence) or (
            f"configured account selected: {doc.get('account')}")
        update["identity_status"] = "confirmed"
        update["identity_source"] = "configured_account"
        update["authentication_basis"] = "credential_flow_and_session_material"
    if state == "IDENTITY_UNCONFIRMED":
        update["identity_status"] = (
            "mismatch" if "mismatch" in (evidence or "").lower()
            else "unconfirmed")
        update["identity_evidence"] = _safe_evidence(evidence)
    if state == "UNKNOWN_PAGE_STATE":
        update["identity_status"] = "unconfirmed"
    if state == "LOGIN_FAILED" and _is_portal_attempt(doc) and doc.get('portal_first_diagnostic'):
        evidence = doc['portal_first_diagnostic']['code']
    if state == "LOGIN_FAILED":
        update["last_error"] = _safe_evidence(evidence) or "login failed"
        update["completed_at"] = now
    db.db()["login_attempts"].update_one({"attempt_id": attempt_id}, {"$set": update})
    if (doc.get("backend") == "playwright_dell" and doc.get("task_id") and
            state in {"PAGE_LOADING", "USERNAME_REQUIRED", "PASSWORD_REQUIRED", "OTP_REQUIRED"}):
        # Inline owner chat may already be the active Auth agent turn, so the
        # mailbox dispatcher cannot send a second turn. Browser progress is
        # still real work and must not leave its task looking queued.
        tasks.db.tasks().update_one({"task_id": doc["task_id"], "status": {"$in": ["queued", "assigned"]}},
            {"$set": {"status": "running", "started_at": now, "updated_at": now,
                      "agent_id": doc.get("agent_id"), "deadline": update.get("expires_at")}})
    if state == "HUMAN_INTERACTION_REQUIRED":
        if doc.get("test_mode"):
            db.db()["login_attempts"].update_one(
                {"attempt_id": attempt_id},
                {"$set": {"last_error": "test mode: human step suppressed"}})
        else:
            req = auth.create_request(task_id=doc.get("task_id") or attempt_id,
                                      target=doc["target"], account=doc["account"],
                                      reason=_safe_evidence(evidence) or "human interaction required",
                                      requested_by=actor, auto_login=False)
            notify.queue(kind="interactive_login", title="Interactive login required",
                         body=f"{doc['target']} ({doc['account']}): "
                              f"{_safe_evidence(evidence) or 'human step required'}",
                         ref={"request_id": req["request_id"],
                              "attempt_id": attempt_id}, dedupe_minutes=30)
    if state == "LOGIN_FAILED":
        _release_account(doc, _safe_evidence(evidence) or "login failed")
        task = tasks.get(doc.get("task_id") or "")
        if task and task.get("status") in ("queued", "assigned", "running",
                                            "waiting_for_human"):
            tasks.complete(doc["task_id"], status="failed",
                           summary=f"login failed: {_safe_evidence(evidence) or 'login failed'}",
                           confidence=0.0, agent_id=actor)
        for req in db.auth_requests().find({
                "task_id": doc.get("task_id"),
                "status": {"$in": ["pending", "in_progress", "awaiting_otp",
                                    "awaiting_manual"]}}):
            auth.update_request(req["request_id"], "expired",
                                {"attempt_id": attempt_id,
                                 "reason": _safe_evidence(evidence) or "login failed"})
        notify.queue(kind="critical_failure", title="Login failed",
                     body=f"{doc['target']} ({doc['account']}): "
                          f"{_safe_evidence(evidence) or 'login failed'}",
                     ref={"attempt_id": attempt_id}, dedupe_minutes=30)
    return show(attempt_id)


def mark_waiting_for_human(attempt_id: str, reason: str,
                           image_path: str = "", captcha_url: str = "") -> dict[str, Any]:
    """Park an active attempt/task for owner CAPTCHA input.

    The Playwright context and account lock stay alive.  The task status is
    ``waiting_for_human``, which recovery ignores and session resumption does
    not treat as a blocked hunt task.
    """
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    if doc.get("state") != "HUMAN_INTERACTION_REQUIRED":
        update_state(attempt_id, "HUMAN_INTERACTION_REQUIRED", reason,
                     actor="WATCH_AUTH_SESSION")
        doc = get(attempt_id) or doc
    now = db.utcnow()
    wait_until = _attempt_expiry(doc, now, HUMAN_WAIT_MINUTES)
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": {"expires_at": wait_until, "human_wait_until": wait_until,
                  "human_kind": "captcha" if image_path else "review",
                  "captcha_image_path": image_path,
                  "captcha_url": captcha_url,
                  "updated_at": now}},
    )
    task_id = doc.get("task_id")
    if task_id:
        db.tasks().update_one(
            {"task_id": task_id},
            {"$set": {"status": "waiting_for_human",
                      "blocked_reason": _safe_evidence(reason),
                      "captcha_image_path": image_path,
                      "captcha_url": captcha_url,
                      "delivery_id": None, "lease_until": None,
                      "deadline": None, "updated_at": now}},
        )
        db.event(task_id, "waiting_for_human",
                 {"attempt_id": attempt_id, "reason": _safe_evidence(reason),
                  "captcha": bool(image_path)}, actor="authentication-broker")
    for req in db.auth_requests().find({
            "task_id": task_id,
            "status": {"$in": ["pending", "in_progress", "awaiting_manual"]}}):
        auth.update_request(req["request_id"], "awaiting_manual",
                            {"attempt_id": attempt_id,
                             "captcha_image_path": image_path,
                             "captcha_url": captcha_url,
                             "reason": _safe_evidence(reason)})
    notify.queue(
        kind="interactive_login", title="Dell CAPTCHA required",
        body=(f"attempt={attempt_id}; task={task_id}; "
              f"image={image_path or 'not captured'}; "
              "submit with bb-auth playwright-answer --attempt-id "
              f"{attempt_id} --answer <text>"),
        ref={"attempt_id": attempt_id, "task_id": task_id},
        dedupe_minutes=60,
    )
    return show(attempt_id)


def mark_identity_unconfirmed(attempt_id: str, reason: str,
                              identity_status: str = "unconfirmed") -> dict[str, Any]:
    """Park an attempt whose page is authenticated but whose identity is not.

    The live BrowserContext, the cookies in memory and the account lock are
    preserved so a read-only identity probe can still confirm the account.  No
    session is committed and no credential is submitted again.
    """
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    if doc.get("state") != "IDENTITY_UNCONFIRMED":
        update_state(attempt_id, "IDENTITY_UNCONFIRMED",
                     f"identity_status={identity_status}; {reason}",
                     actor="WATCH_AUTH_SESSION")
        doc = get(attempt_id) or doc
    now = db.utcnow()
    wait_until = _attempt_expiry(doc, now, HUMAN_WAIT_MINUTES)
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": {"identity_status": identity_status,
                  "identity_evidence": _safe_evidence(reason),
                  "expires_at": wait_until, "human_wait_until": wait_until,
                  "human_kind": "identity", "updated_at": now}},
    )
    task_id = doc.get("task_id")
    if task_id:
        db.tasks().update_one(
            {"task_id": task_id},
            {"$set": {"status": "needs_review",
                      "blocked_reason": _safe_evidence(reason),
                      "delivery_id": None, "lease_until": None,
                      "deadline": None, "updated_at": now}},
        )
        db.event(task_id, "identity_unconfirmed",
                 {"attempt_id": attempt_id,
                  "identity_status": identity_status,
                  "reason": _safe_evidence(reason)},
                 actor="authentication-broker")
    for req in db.auth_requests().find({
            "task_id": task_id,
            "status": {"$in": ["pending", "in_progress", "awaiting_manual"]}}):
        auth.update_request(req["request_id"], "awaiting_manual",
                            {"attempt_id": attempt_id,
                             "reason": _safe_evidence(reason)})
    if not doc.get("test_mode"):
        notify.queue(
            kind="interactive_login", title="Dell identity unconfirmed",
            body=(f"attempt={attempt_id}; task={task_id}; status={identity_status}; "
                  "run the read-only identity probe or abort. No session was committed."),
            ref={"attempt_id": attempt_id, "task_id": task_id},
            dedupe_minutes=30,
        )
    return show(attempt_id)


def mark_unknown_page_state(attempt_id: str, reason: str) -> dict[str, Any]:
    """Stop automation on a page that does not match any known login step."""
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    if doc.get("state") != "UNKNOWN_PAGE_STATE":
        update_state(attempt_id, "UNKNOWN_PAGE_STATE", reason,
                     actor="WATCH_AUTH_SESSION")
        doc = get(attempt_id) or doc
    now = db.utcnow()
    wait_until = _attempt_expiry(doc, now, HUMAN_WAIT_MINUTES)
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": {"expires_at": wait_until, "human_wait_until": wait_until,
                  "human_kind": "unknown_page_state", "updated_at": now}},
    )
    task_id = doc.get("task_id")
    if task_id:
        db.tasks().update_one(
            {"task_id": task_id},
            {"$set": {"status": "waiting_for_human",
                      "blocked_reason": _safe_evidence(reason),
                      "delivery_id": None, "lease_until": None,
                      "deadline": None, "updated_at": now}},
        )
        db.event(task_id, "unknown_page_state",
                 {"attempt_id": attempt_id,
                  "reason": _safe_evidence(reason)},
                 actor="authentication-broker")
    if not doc.get("test_mode"):
        notify.queue(
            kind="interactive_login", title="Dell login page state unknown",
            body=(f"attempt={attempt_id}; task={task_id}; {reason}. "
                  "No credential was submitted; inspect the live context or abort."),
            ref={"attempt_id": attempt_id, "task_id": task_id},
            dedupe_minutes=30,
        )
    return show(attempt_id)


def resume_playwright(attempt_id: str) -> dict[str, Any]:
    """Send the owner-approved continuation to WATCH_AUTH_SESSION.

    The CAPTCHA answer is not included; it stays in Broker memory and is used
    only by the same Playwright context.
    """
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    if (doc.get("backend") or "openbot") != "playwright_dell":
        raise LoginRefused("attempt is not using the Playwright backend")
    if doc.get("state") != "HUMAN_INTERACTION_REQUIRED":
        raise LoginRefused(f"attempt is not waiting for a human: {doc.get('state')}")
    task_id = doc.get("task_id")
    task = tasks.get(task_id or "")
    if not task:
        raise LoginRefused("login task is missing")
    from . import openbot

    agent = openbot.resolve("WATCH_AUTH_SESSION") or {}
    agent_id = doc.get("agent_id") or task.get("agent_id") or agent.get("agent_id")
    if not agent_id:
        raise LoginRefused("WATCH_AUTH_SESSION is not mapped")
    now = db.utcnow()
    timeout = int((task.get("budget") or {}).get("timeout_minutes") or 20)
    db.tasks().update_one(
        {"task_id": task_id},
        {"$set": {"status": "assigned", "assigned_at": now, "updated_at": now,
                  "deadline": now + timedelta(minutes=timeout + 30),
                  "lease_until": now + timedelta(minutes=timeout + 40),
                  "delivery_id": None, "agent_id": agent_id,
                  "blocked_reason": None}},
    )
    acc = _account(doc["target"], doc["account"]) or {}
    if acc.get("dispatch_enabled") is False:
        # Fixture/integration mode: the test drives the Broker tools directly.
        return {"ok": True, "attempt_id": attempt_id, "task_id": task_id,
                "agent_id": agent_id, "delivery_id": None,
                "note": "dispatch disabled for this account"}
    packet = (
        f"TASK {task_id} [WATCH_AUTH_SESSION]\n"
        "CONTINUE PLAYWRIGHT LOGIN\n"
        f"Attempt: {attempt_id}\n"
        f"Target: {doc['target']} | Account: {doc['account']}\n\n"
        "The owner supplied the CAPTCHA answer to the Broker. Do not ask for it, "
        "print it, or pass it as an argument. The same Playwright Browser Context "
        "and the same Attempt must be used. Do not create a new login.\n\n"
        f"Run: bb login playwright-continue --attempt-id {attempt_id}\n"
        f"Status: bb login playwright-status --attempt-id {attempt_id}\n"
        "If the result is authenticated, close this task with "
        f"`bb task result {task_id} --status completed`. If it is blocked_access, "
        "report BLOCKED_ACCESS and close the task failed. If it is "
        "waiting_for_human, stop and wait for the next owner message."
    )
    sent = openbot.send_message(
        agent_id, packet,
        client_message_id=f"login-resume:{attempt_id}:{secrets.token_hex(4)}")
    delivery_id = None
    for item in sent.get("deliveries") or []:
        delivery_id = item.get("id")
        break
    if not delivery_id:
        db.tasks().update_one(
            {"task_id": task_id},
            {"$set": {"status": "waiting_for_human", "updated_at": db.utcnow(),
                      "delivery_id": None, "lease_until": None, "deadline": None}})
        raise LoginRefused(sent.get("error", "continuation delivery failed"))
    tasks.record_delivery(task_id, delivery_id, agent_id)
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": {"expires_at": _attempt_expiry(doc, db.utcnow(), ATTEMPT_TTL_MINUTES),
                  "resumed_at": db.utcnow(), "updated_at": db.utcnow()},
         "$push": {"history": {"state": "HUMAN_INTERACTION_REQUIRED",
                                "at": db.utcnow(),
                                "evidence": "owner answer received; continuation sent"}}},
    )
    return {"ok": True, "attempt_id": attempt_id, "task_id": task_id,
            "agent_id": agent_id, "delivery_id": delivery_id}


def _finish(attempt_id: str, state: str, reason: str, notify_owner: bool = False, *, expired_before=None, close_native=True):
    now = db.utcnow()
    doc = get(attempt_id)
    if not doc:
        return
    if _is_portal_attempt(doc) and doc.get('portal_first_diagnostic'):
        reason = doc['portal_first_diagnostic']['code']
    history = list(doc.get("history") or [])
    history.append({"state": state, "at": now, "evidence": _safe_evidence(reason)})
    query = {"attempt_id": attempt_id}
    if expired_before is not None:
        query.update({"state": {"$nin": list(TERMINAL)}, "expires_at": {"$lt": expired_before},
                      "$or": [{"identity_operation.lease_until": {"$exists": False}},
                              {"identity_operation.lease_until": {"$lte": expired_before}},
                              {"identity_operation.status": {"$ne": "running"}},
                              {"hard_expires_at": {"$lte": expired_before}}]})
    changed = db.db()["login_attempts"].update_one(
        query,
        {"$set": {"state": state, "updated_at": now, "completed_at": now,
                  "last_error": _safe_evidence(reason), "history": history[-20:]}},
    )
    if expired_before is not None and changed.modified_count != 1:
        return False
    _release_account(doc, reason, authenticated=(state == "AUTHENTICATED" or
                                                 "session already active" in reason.lower()))
    task_id = doc.get("task_id")
    if task_id:
        task = tasks.get(task_id)
        if task and task.get("status") in ("queued", "assigned", "running",
                                           "waiting_for_human"):
            tasks.complete(task_id, status="failed",
                           summary=f"login attempt {state}: {_safe_evidence(reason)}",
                           confidence=0.0, agent_id="login-lifecycle")
            db.event(task_id, "auth_attempt_closed",
                     {"attempt_state": state, "reason": _safe_evidence(reason)},
                     actor="login-lifecycle")
    for req in db.auth_requests().find({
            "task_id": task_id,
            "status": {"$in": ["pending", "in_progress", "awaiting_otp", "awaiting_manual"]}}):
        auth.update_request(req["request_id"], "expired",
                            {"attempt_id": attempt_id, "reason": _safe_evidence(reason)})
    if notify_owner and state != "AUTHENTICATED" and not doc.get("test_mode"):
        notify.queue(kind="critical_failure", title="Login failed",
                     body=f"{doc['target']} ({doc['account']}): {_safe_evidence(reason)}",
                     ref={"attempt_id": attempt_id, "test_mode": False}, dedupe_minutes=30)
    if close_native and doc.get("backend") != "playwright_dell":
        try:
            cdp.close_tabs_for_host((doc.get("target") or "").lower())
        except Exception:
            pass
    threading.Thread(target=promote_next, daemon=True).start()
    return True


def _match_attempt(pending: dict[str, Any]) -> dict[str, Any] | None:
    origin = pending.get("origin") or ""
    host = _host(origin)
    now = db.utcnow()
    candidates = list(db.db()["login_attempts"].find({
        "state": {"$nin": list(TERMINAL)},
        "expires_at": {"$gt": now},
    }).sort("created_at", -1).limit(20))
    for doc in candidates:
        if pending.get("agent_id") and doc.get("agent_id") and \
                pending["agent_id"] != doc["agent_id"]:
            continue
        acc = _account(doc["target"], doc["account"]) or {}
        allowed = [a.lower().lstrip("=*.").lstrip(".")
               for a in (acc.get("allowed_hosts") or [])]
        target_host = (doc.get("target") or "").lower()
        if host == target_host or any(host == a or host.endswith("." + a) for a in allowed):
            return doc
    return None


def _fixture_code(target: str, account: str) -> str | None:
    if config.get("BUGHUNT_ALLOW_FIXTURE_OTP", "0") != "1":
        return None
    path = Path(config.get("BUGHUNT_FIXTURE_OTP_FILE",
                           "/var/lib/bughunt/state/fixture-otp.json"))
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if data.get("target") != target or data.get("account") != account:
        return None
    code = str(data.get("code") or "")
    return code if code.isdigit() else None


def _secret_for(attempt: dict[str, Any], method: str) -> tuple[str | None, str]:
    acc = _account(attempt["target"], attempt["account"]) or {}
    source = (acc.get("otp_source") or acc.get("otp_mode") or "none").strip().lower()
    if method == "password":
        secret = vault.get(acc.get("secret_handle", "")) or {}
        return (str(secret.get("password") or "") or None, "password")
    if method == "authenticator" and source not in {"totp", "authenticator"}:
        return None, "otp_unconfigured; authenticator was not configured"
    if method == "authenticator" or source == "totp":
        secret = vault.get(acc.get("secret_handle", "")) or {}
        seed = str(secret.get("totp_seed") or "")
        return (totp.totp(seed) if seed else None, "totp")
    if source in {"none", "disabled", "password", "password_only", "manual"}:
        return None, "otp_unconfigured; observed OTP step requires owner review"
    if source == "fixture":
        if not attempt.get("test_mode"):
            return None, "fixture_otp_not_allowed_for_real_target"
        return (_fixture_code(attempt["target"], attempt["account"]), "fixture_otp")
    if source == "gmail":
        mailbox_id = (attempt.get("gmail_mailbox_id")
                      or acc.get("gmail_mailbox_id") or "primary")
        mailbox = gmail_otp.get_mailbox(mailbox_id) or {}
        allow = (acc.get("gmail_allowlist") or mailbox.get("allowlist")
                 or gmail_otp.allowlist())
        hints = (acc.get("gmail_subject_hints")
                 or mailbox.get("subject_hints") or None)
        deadline = time.time() + int(config.get("BUGHUNT_OTP_WAIT_SECONDS", "45"))
        last = None
        while time.time() < deadline:
            found = gmail_otp.fetch_code(
                since=attempt["created_at"], attempt_id=attempt["attempt_id"],
                mailbox_id=mailbox_id, allow=allow, subject_hints=hints)
            if found.get("ok"):
                return found["code"], f"gmail_otp:{mailbox_id}"
            last = found.get("reason", "no OTP")
            time.sleep(4)
        return None, f"gmail_otp_failed[{mailbox_id}]: {last}"
    return None, "manual"


def watch_once() -> dict[str, Any]:
    """Answer every pending OpenBot secure card that belongs to an active attempt."""
    if not _watch_lock.acquire(blocking=False):
        return {"skipped": "already running"}
    try:
        expire_stale()
        try:
            _close_finished_attempts()
        except Exception:
            pass
        try:
            release_stale_locks()
        except Exception:
            pass
        try:
            recover_stuck()
        except Exception:
            pass
        try:
            from . import openbot
            agent = openbot.resolve("WATCH_AUTH_SESSION") or {}
            if agent.get("agent_id"):
                for delivery in openbot.active_deliveries(agent["agent_id"]):
                    if delivery.get("status") != "running":
                        continue
                    task = db.tasks().find_one({"delivery_id": delivery["delivery_id"]})
                    if task:
                        mark_started_for_task(task["task_id"])
        except Exception:
            pass
        try:
            promote_next()
        except Exception:
            pass
        try:
            pending = cdp.pending_takeovers()
        except Exception as exc:
            return {"cdp": "unavailable", "reason": type(exc).__name__}
        handled = []
        for item in pending:
            request_id = item.get("request_id")
            agent_id = item.get("agent_id")
            if not request_id or not agent_id:
                continue
            if db.db()["login_secret_events"].find_one({"request_id": request_id}):
                continue
            attempt = _match_attempt(item)
            if not attempt:
                continue
            method = item.get("method") or ""
            secret, source = _secret_for(attempt, method)
            if not secret:
                cdp.respond_secret(request_id, agent_id, "", decision="takeover")
                db.db()["login_secret_events"].insert_one({
                    "request_id": request_id, "attempt_id": attempt["attempt_id"],
                    "mailbox_id": attempt.get("gmail_mailbox_id"),
                    "method": method, "source": source, "result": "takeover",
                    "at": db.utcnow(),
                })
                update_state(attempt["attempt_id"], "HUMAN_INTERACTION_REQUIRED",
                             f"{method} could not be supplied automatically ({source})")
                handled.append({"request_id": request_id, "result": "takeover",
                                "source": source})
                continue
            try:
                cdp.respond_secret(request_id, agent_id, secret, decision="submit")
                state = "PASSWORD_REQUIRED" if method == "password" else "OTP_REQUIRED"
                db.db()["login_secret_events"].insert_one({
                    "request_id": request_id, "attempt_id": attempt["attempt_id"],
                    "mailbox_id": attempt.get("gmail_mailbox_id"),
                    "method": method, "source": source, "result": "submitted",
                    "at": db.utcnow(),
                })
                db.db()["login_attempts"].update_one(
                    {"attempt_id": attempt["attempt_id"]},
                    {"$set": {"last_secret_at": db.utcnow(),
                              "last_credential_at": db.utcnow(),
                              "quota_consumed": True,
                              "expires_at": _attempt_expiry(attempt, db.utcnow(), ATTEMPT_TTL_MINUTES)},
                     "$inc": {"secret_events": 1, "credential_events": 1,
                              f"{method}_submit_count": 1}})
                if attempt.get("state") in ("PAGE_LOADING", "USERNAME_REQUIRED"):
                    update_state(attempt["attempt_id"], state,
                                 f"secure {method} card answered from {source}")
                handled.append({"request_id": request_id, "result": "submitted",
                                "method": method, "source": source})
            except Exception as exc:
                db.db()["login_secret_events"].insert_one({
                    "request_id": request_id, "attempt_id": attempt["attempt_id"],
                    "method": method, "source": source, "result": "error",
                    "reason": type(exc).__name__, "at": db.utcnow(),
                })
                handled.append({"request_id": request_id, "result": "error",
                                "reason": type(exc).__name__})
        finalized = []
        try:
            finalized = _finalize_ready_attempts()
        except Exception as exc:
            finalized = [{"status": "error", "reason": type(exc).__name__}]
        return {"pending": len(pending), "handled": handled,
                "finalized": finalized}
    finally:
        _watch_lock.release()


def expire_stale() -> int:
    now = db.utcnow()
    count = 0
    for doc in db.db()["login_attempts"].find({
        "state": {"$nin": list(TERMINAL)},
        "started_at": {"$ne": None},
        "expires_at": {"$lt": now},
    }):
        if identity_lease_active(doc, now):
            continue
        reason = f"timeout at state {doc.get('state')}"
        if doc.get("state") == "HUMAN_INTERACTION_REQUIRED":
            reason = "human interaction wait expired (CAPTCHA/OTP)"
        if not _finish(doc["attempt_id"], "LOGIN_FAILED", reason, notify_owner=True, expired_before=now):
            continue
        if (doc.get("backend") or "openbot") == "playwright_dell":
            try:
                from . import dell_playwright
                dell_playwright.close_if_started(doc["target"], doc["account"])
            except Exception:
                pass
        count += 1
    return count


def _committed_profile_identity_fields(target: str, account: str,
                                       attempt: dict[str, Any], *,
                                       fresh: bool = False) -> dict[str, Any]:
    """Return session identity metadata only from the stored profile proof/file."""
    if target != "www.dell.com" or attempt.get("backend") != "playwright_dell":
        return {}
    acc = _account(target, account) or {}
    expected = str(acc.get("username") or acc.get("identity_marker") or "").strip()
    proof = attempt.get("identity_verification") or {}
    from . import dell_identity
    if not dell_identity.valid_proof(proof, expected, attempt.get("attempt_id", ""),
                                     fresh=fresh):
        raise LoginRefused("identity_not_verified: stored profile proof is invalid")
    raw_path = str(attempt.get("identity_evidence_path") or "")
    path = Path(raw_path).resolve()
    task_id = str(attempt.get("task_id") or "")
    expected_parent = (config.REPORTS / "evidence" / task_id).resolve()
    if not task_id or path.parent != expected_parent or path.name != "dell-identity.json":
        raise LoginRefused("identity_not_verified: evidence path is outside the login task")
    try:
        evidence = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise LoginRefused("identity_not_verified: profile evidence file is unavailable")
    if not dell_identity.valid_proof(evidence, expected, attempt.get("attempt_id", ""),
                                     fresh=fresh):
        raise LoginRefused("identity_not_verified: profile evidence file does not verify")
    if any(proof.get(key) != evidence.get(key) for key in
           ("status", "observed_email", "method", "url", "attempt_id", "verified_at")):
        raise LoginRefused("identity_not_verified: Mongo and file evidence disagree")
    return {
        "identity_verified": True,
        "identity_verified_at": proof.get("verified_at"),
        "identity_evidence_path": str(path),
        "identity_verification_method": proof.get("method"),
    }


def reconcile_committed_identity(target: str, account: str,
                                 actor: str = "identity-metadata-reconciler") -> dict[str, Any]:
    """Repair only identity metadata for an already committed, evidence-backed Dell session.

    This is offline: it does not inspect a browser, contact Dell, export cookies,
    or create a login attempt.
    """
    identity = auth.resolve_identity(target, account)
    if not identity or identity.get("origin") != "www.dell.com":
        return {"ok": False, "reason": "registered_dell_account_required"}
    target, account = identity["origin"], identity["account"]
    session = db.auth_sessions().find_one({"target": target, "account": account}) or {}
    if session.get("status") != "active" or not auth.session_active(target, account):
        return {"ok": False, "reason": "committed_active_session_required"}
    attempt = db.db()["login_attempts"].find_one(
        {"target": target, "account": account, "state": "AUTHENTICATED",
         "identity_status": "verified", "session.session_id": session.get("session_id")},
        sort=[("completed_at", -1)],
    )
    if not attempt:
        return {"ok": False, "reason": "matching_verified_attempt_not_found"}
    fields = _committed_profile_identity_fields(target, account, attempt, fresh=False)
    already = session.get("identity_verified") is True
    if not already or any(session.get(key) != value for key, value in fields.items()):
        db.auth_sessions().update_one(
            {"target": target, "account": account, "status": "active",
             "session_id": session.get("session_id")},
            {"$set": fields},
        )
        db.event(attempt.get("task_id"), "session_identity_metadata_reconciled",
                 {"attempt_id": attempt["attempt_id"],
                  "evidence_path": fields["identity_evidence_path"],
                  "method": fields["identity_verification_method"]}, actor=actor)
    return {"ok": True, "target": target, "account": account,
            "identity_verified": True, "already_verified": already,
            "attempt_id": attempt["attempt_id"], "task_id": attempt.get("task_id"),
            "evidence_path": fields["identity_evidence_path"],
            "method": fields["identity_verification_method"]}


def _is_portal_attempt(doc: dict) -> bool:
    from . import auth_material
    return (doc.get('target') == auth_material.DIGICERT_ORIGIN and
            (doc.get('portal_approval') or {}).get('host') == auth_material.DIGICERT_PORTAL and
            not doc.get('application_approval'))


def _portal_next_operation(doc: dict) -> str:
    if doc.get('session'):
        return 'done'
    if doc.get('completed_at'):
        return 'report-failure'
    return 'automatic-finalization'


def _finalize_binding(doc: dict):
    """Exact account/Task/Agent/Profile binding for autonomous finalization.

    The account selected at attempt start is authoritative.  No rendered
    identity text participates in this binding.
    """
    from . import auth_material, openbot
    now = db.utcnow()
    if doc.get('backend') == 'playwright_dell':
        raise LoginRefused('AUTH_FINALIZE_BACKEND_UNSUPPORTED')
    if doc.get('completed_at') or doc.get('session'):
        raise LoginRefused('AUTH_FINALIZE_ATTEMPT_CLOSED')
    if doc.get('state') in {'LOGIN_FAILED', 'EXPIRED'}:
        raise LoginRefused('AUTH_FINALIZE_ATTEMPT_CLOSED')
    expires = doc.get('expires_at')
    if isinstance(expires, datetime) and expires.replace(tzinfo=None) <= now.replace(tzinfo=None):
        raise LoginRefused('AUTH_FINALIZE_ATTEMPT_EXPIRED')
    task = tasks.get(doc.get('task_id') or '') or {}
    if (task.get('category') != 'AUTH_LOGIN' or
            task.get('agent_role') != 'WATCH_AUTH_SESSION' or
            task.get('status') not in {'queued', 'assigned', 'running'} or
            task.get('auth_target') != doc.get('target') or
            task.get('auth_account') != doc.get('account') or
            task.get('agent_id') not in (None, doc.get('agent_id'))):
        raise LoginRefused('AUTH_FINALIZE_LOGIN_TASK_MISMATCH')
    agent = openbot.resolve('WATCH_AUTH_SESSION') or {}
    if not doc.get('agent_id') or agent.get('agent_id') != doc.get('agent_id'):
        raise LoginRefused('AUTH_FINALIZE_NATIVE_AUTH_AGENT_REQUIRED')
    acc = _account(doc['target'], doc['account']) or {}
    # Dedicated profiles must match exactly.  A shared-profile account has an
    # empty value on both sides; its tab ownership and Task binding are still
    # verified, and dispatch cleared the shared partition before login.
    if ((doc.get('browser_profile_id') or '') !=
            (acc.get('browser_profile_id') or '')):
        raise LoginRefused('AUTH_FINALIZE_BROWSER_PROFILE_BINDING_MISMATCH')
    if not auth.host_in_program_scope(
            doc.get('program') or doc.get('watch_program'), doc.get('target')):
        raise LoginRefused('AUTH_FINALIZE_SCOPE_DENIED')
    return acc, task


def _safe_cookie_metadata(snapshot: dict) -> list[dict[str, Any]]:
    rows = snapshot.get('cookie_metadata')
    if isinstance(rows, list):
        return [{k: c.get(k) for k in
                 ('name', 'domain', 'path', 'expires', 'httpOnly', 'secure')}
                for c in rows if isinstance(c, dict)]
    return [{k: c.get(k) for k in
             ('name', 'domain', 'path', 'expires', 'httpOnly', 'secure')}
            for c in (snapshot.get('state') or {}).get('cookies', [])
            if isinstance(c, dict)]


def _require_material(material: dict, snapshot: dict, prefix: str) -> None:
    if material.get('usable'):
        return
    cookies = _safe_cookie_metadata(snapshot)
    required = material.get('cookie_names') or []
    kind = ('auth_cookie_expired' if material.get('reason') == 'AUTH_MATERIAL_EXPIRED' else
            'cookie_scope_mismatch' if required and all(
                any(c.get('name') == n for c in cookies) for n in required) else
            'mandatory_auth_cookie_missing')
    raise LoginRefused(material.get('reason') or f'{prefix}_AUTH_MATERIAL_MISSING',
                       evidence={'stage': 'auth_material_classification',
                                 'cookies': cookies, 'cookie_failure_kind': kind,
                                 'tab': snapshot.get('tab')})


def _digicert_binding(doc: dict, approval_key: str, expected_host: str,
                      prefix: str) -> dict:
    from . import auth_material, openbot
    approval = doc.get(approval_key) or {}
    host, origin = approval.get('host'), doc.get('target')
    now = db.utcnow()
    approved_at = approval.get('approved_at')
    if (origin != auth_material.DIGICERT_ORIGIN or host != expected_host or
            not isinstance(approved_at, datetime) or
            (now.replace(tzinfo=None) - approved_at.replace(tzinfo=None)) >
            timedelta(minutes=20)):
        raise LoginRefused(f'{prefix}_APPROVAL_REQUIRED')
    agent = openbot.resolve('WATCH_AUTH_SESSION') or {}
    native_turn = approval.get('native_turn_id')
    live_turn = openbot.active_turn_id(doc['agent_id']) if doc.get('agent_id') else ''
    if native_turn:
        native_ok = live_turn == native_turn
    else:
        # The owner/admin CLI path records source=owner and has no chat turn.
        native_ok = str(approval.get('source') or '') == 'owner'
    if (not doc.get('agent_id') or agent.get('agent_id') != doc['agent_id'] or
            not native_ok):
        raise LoginRefused(f'{prefix}_NATIVE_AUTH_AGENT_REQUIRED')
    task = tasks.get(doc.get('task_id') or '') or {}
    for deadline in (doc.get('expires_at'), task.get('deadline')):
        if isinstance(deadline, datetime) and deadline.replace(tzinfo=None) <= now.replace(tzinfo=None):
            raise LoginRefused(f'{prefix}_ATTEMPT_EXPIRED')
    if (task.get('category') != 'AUTH_LOGIN' or
            task.get('agent_role') != 'WATCH_AUTH_SESSION' or
            task.get('status') not in {'queued', 'assigned', 'running'} or
            task.get('auth_target') != origin or
            task.get('auth_account') != doc.get('account') or
            task.get('agent_id') not in (None, doc['agent_id']) or
            doc.get('session')):
        raise LoginRefused(f'{prefix}_LOGIN_TASK_MISMATCH')
    if (not auth.host_in_program_scope(doc.get('program') or doc.get('watch_program'), origin) or
            not auth.host_in_program_scope(doc.get('program') or doc.get('watch_program'), host)):
        raise LoginRefused(f'{prefix}_SCOPE_DENIED')
    acc = _account(doc['target'], doc['account']) or {}
    if (not doc.get('browser_profile_id') or
            doc['browser_profile_id'] != acc.get('browser_profile_id')):
        raise LoginRefused(f'{prefix}_BROWSER_PROFILE_BINDING_MISMATCH')
    return acc


def _application_capture(doc: dict, acc: dict,
                         cookie_names: list[str] | None = None) -> tuple[dict, dict]:
    from . import auth_material
    _digicert_binding(doc, 'application_approval',
                      auth_material.DIGICERT_APPLICATION, 'AUTH_APPLICATION')
    names = tuple(cookie_names or ())
    if (len(names) > 8 or any(
            not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', n) or auth_material.auxiliary(n)
            for n in names)):
        raise LoginRefused('AUTH_APPLICATION_AUTH_COOKIE_NAMES_REQUIRED')
    try:
        snapshot = cdp.application_snapshot(
            auth_material.DIGICERT_APPLICATION, doc['target'], None,
            owner_agent_id=doc['agent_id'],
            profile_id=doc.get('browser_profile_id'))
    except Exception as exc:
        code = str(exc)
        if not re.fullmatch(r'AUTH_[A-Z_]+', code):
            code = 'AUTH_APPLICATION_OBSERVATION_UNAVAILABLE'
        raise LoginRefused(code) from None
    material = auth_material.assess(
        snapshot['state'], snapshot['scope_url'], origin=doc['target'],
        account=doc['account'], required_names=names, application=True,
        now=db.utcnow())
    _require_material(material, snapshot, 'AUTH_APPLICATION')
    return snapshot, material


def _portal_capture(doc: dict, acc: dict,
                    cookie_names: list[str] | None = None) -> tuple[dict, dict]:
    from . import auth_material
    _digicert_binding(doc, 'portal_approval',
                      auth_material.DIGICERT_PORTAL, 'AUTH_PORTAL')
    names = tuple(cookie_names or ())
    if (len(names) > 8 or any(
            not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', n) or auth_material.auxiliary(n)
            for n in names)):
        raise LoginRefused('AUTH_PORTAL_AUTH_COOKIE_NAMES_REQUIRED')
    # The account access cookie is always mandatory for a portal session; a
    # caller cannot substitute an unrelated non-auxiliary cookie.
    required = tuple(dict.fromkeys([auth_material.DIGICERT_ACCESS, *names]))
    try:
        snapshot = cdp.portal_snapshot(
            auth_material.DIGICERT_PORTAL, None,
            owner_agent_id=doc['agent_id'],
            profile_id=doc.get('browser_profile_id'))
    except Exception as exc:
        code = str(exc)
        if not re.fullmatch(r'AUTH_[A-Z_]+', code):
            code = 'AUTH_PORTAL_OBSERVATION_UNAVAILABLE'
        raise LoginRefused(code) from None
    material = auth_material.assess(
        snapshot['state'], snapshot['scope_url'], origin=doc['target'],
        account=doc['account'], required_names=required, portal=True,
        now=db.utcnow())
    _require_material(material, snapshot, 'AUTH_PORTAL')
    return snapshot, material


def _generic_capture(doc: dict, acc: dict,
                     cookie_names: list[str] | None = None) -> tuple[dict, dict]:
    from . import auth_material
    try:
        snapshot = cdp.authenticated_snapshot(
            doc['target'], doc['agent_id'], doc.get('browser_profile_id') or '',
            doc.get('login_url'))
    except Exception as exc:
        code = str(exc)
        if code == 'AUTH_FINALIZE_PENDING':
            raise FinalizationPending(code) from None
        if not re.fullmatch(r'AUTH_[A-Z_]+', code):
            code = 'AUTH_FINALIZE_PAGE_UNAVAILABLE'
        raise LoginRefused(code) from None
    material = auth_material.assess(
        snapshot['state'], snapshot['scope_url'], origin=doc['target'],
        account=doc['account'], required_names=tuple(cookie_names or ()),
        now=db.utcnow())
    _require_material(material, snapshot, 'AUTH_FINALIZE')
    return snapshot, material


def _capture_completed_login(doc: dict, acc: dict,
                             cookie_names: list[str] | None = None) -> tuple[dict, dict]:
    from . import auth_material
    approval = doc.get('application_approval') or {}
    if (doc.get('target') == auth_material.DIGICERT_ORIGIN and
            approval.get('host') == auth_material.DIGICERT_APPLICATION):
        return _application_capture(doc, acc, cookie_names)
    if _is_portal_attempt(doc):
        return _portal_capture(doc, acc, cookie_names)
    return _generic_capture(doc, acc, cookie_names)


def observe_application(attempt_id: str, cookie_names: list[str]) -> dict:
    """Read-only compatibility endpoint; autonomous finalization needs no call."""
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused('unknown login attempt')
    acc = _account(doc['target'], doc['account']) or {}
    if doc.get('state') != 'AUTHENTICATED':
        raise LoginRefused('AUTH_APPLICATION_NOT_AUTHENTICATED')
    snapshot, material = _application_capture(doc, acc, cookie_names)
    if not cookie_names:
        from . import auth_material
        candidates = auth_material.eligible(snapshot['state'], snapshot['scope_url'], db.utcnow())
        return {'ok': True, 'attempt_id': attempt_id,
                'application_host': material['host'],
                'reason': 'AUTH_APPLICATION_COOKIE_SELECTION_REQUIRED',
                'cookie_candidates': [
                    {'name': c.name, 'domain': c.domain, 'path': c.path,
                     'secure': c.secure, 'expires': c.expires,
                     'httpOnly': bool(c._rest.get('HttpOnly'))}
                    for c in candidates if not auth_material.auxiliary(c.name)],
                'network_request_performed': False}
    observation = {'host': material['host'], 'scope_url': snapshot['scope_url'],
                   'cookie_names': material['cookie_names'], 'observed_at': db.utcnow(),
                   'identity_confirmed': False, 'identity_source': 'configured_account',
                   'transport': 'cookies', 'tab': snapshot.get('tab')}
    db.db()['login_attempts'].update_one(
        {'attempt_id': attempt_id},
        {'$set': {'application_observation': observation}})
    return {'ok': True, 'attempt_id': attempt_id, 'application': observation,
            'auth_material': material, 'network_request_performed': False}


def observe_portal(attempt_id: str, cookie_names: list[str]) -> dict:
    """Read-only compatibility endpoint; autonomous finalization needs no call."""
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused('unknown login attempt')
    acc = _account(doc['target'], doc['account']) or {}
    if doc.get('state') != 'AUTHENTICATED':
        raise LoginRefused('AUTH_PORTAL_NOT_AUTHENTICATED')
    snapshot, material = _portal_capture(doc, acc, cookie_names)
    if not cookie_names:
        from . import auth_material
        candidates = auth_material.eligible(snapshot['state'], snapshot['scope_url'], db.utcnow())
        candidates = [c for c in candidates if c.name == auth_material.DIGICERT_ACCESS]
        return {'ok': True, 'attempt_id': attempt_id, 'portal_host': material['host'],
                'reason': 'AUTH_PORTAL_COOKIE_SELECTION_REQUIRED',
                'next_operation': 'automatic-finalization',
                'cookie_candidates': [
                    {'name': c.name, 'domain': c.domain, 'path': c.path,
                     'secure': c.secure, 'expires': c.expires,
                     'httpOnly': bool(c._rest.get('HttpOnly'))}
                    for c in candidates if not auth_material.auxiliary(c.name)],
                'network_request_performed': False}
    observation = {'host': material['host'], 'scope_url': snapshot['scope_url'],
                   'cookie_names': material['cookie_names'], 'observed_at': db.utcnow(),
                   'identity_confirmed': False, 'identity_source': 'configured_account',
                   'transport': 'cookies', 'scope': 'portal',
                   'tab': snapshot.get('tab')}
    db.db()['login_attempts'].update_one(
        {'attempt_id': attempt_id}, {'$set': {'portal_observation': observation}})
    return {'ok': True, 'attempt_id': attempt_id, 'portal': observation,
            'next_operation': 'automatic-finalization',
            'auth_material': material, 'network_request_performed': False}


def _complete_authentication_task(doc: dict, result: dict) -> None:
    task_id = doc.get('task_id')
    if not task_id:
        return
    task = tasks.get(task_id) or {}
    material = result.get('auth_material') or {}
    details = {
        'attempt_id': doc['attempt_id'],
        'session_id': result.get('session_id'),
        'authentication_basis': 'configured_account_and_session_material',
        'identity_source': 'configured_account',
        'cookie_names': material.get('cookie_names') or [],
        'network_request_performed': False,
        'observed_behavior': 'Credential/OTP flow completed; Broker captured fresh encrypted session material',
        'test_coverage': 'Authentication session capture only; no target request or vulnerability conclusion',
        'confidence': 1.0,
        'conclusion': 'INCONCLUSIVE',
    }
    summary = 'Authentication completed; encrypted session committed by Broker'
    status = task.get('status')
    if status == 'completed':
        # The Agent can close the task after a transient browser-side commit
        # error while the Broker's autonomous finalizer is still completing
        # the encrypted session.  Repair that stale false negative once the
        # session is actually committed; never leave a successful login
        # reported as "commit failed".
        previous = str((task.get('result') or {}).get('summary') or '')
        stale = any(marker in previous.lower() for marker in
                    ('commit failed', 'not committed', 'session not committed',
                     'commit نشد', 'session null'))
        if not stale:
            return
        db.tasks().update_one(
            {'task_id': task_id},
            {'$set': {
                'result.status': 'completed',
                'result.summary': summary,
                'result.conclusion': 'INCONCLUSIVE',
                'result.details': details,
                'result.at': db.utcnow(),
                'result.broker_session_committed': True,
                'broker_session_committed': True,
                'validation_outcome': 'INCONCLUSIVE',
                'updated_at': db.utcnow()}})
        db.event(task_id, 'session_committed_after_agent_result',
                 {'attempt_id': doc['attempt_id'],
                  'session_id': result.get('session_id'),
                  'previous_summary': previous[:300]},
                 actor='login-lifecycle')
        return
    if status not in {'queued', 'assigned', 'running'}:
        return
    try:
        tasks.complete(task_id, status='completed',
                       summary=summary,
                       confidence=1.0, details=details, agent_id='login-lifecycle')
        db.event(task_id, 'session_committed',
                 {'attempt_id': doc['attempt_id'], 'session_id': result.get('session_id'),
                  'authentication_basis': 'configured_account_and_session_material'},
                 actor='login-lifecycle')
    except Exception:
        # Session commit already succeeded; task bookkeeping is best-effort and
        # must never roll back or invalidate the encrypted session.
        pass


def finalize_attempt(attempt_id: str, *, force: bool = False) -> dict[str, Any]:
    """Deterministically finalize a completed credential/OTP login.

    Idempotent, autonomous and independent of LLM post-login commands.  The
    configured account + dedicated Browser Profile select the principal; the
    Broker observes post-login structure, validates freshauth material, writes
    the encrypted Vault state, activates the account-bound session and retires
    the native authenticated context.
    """
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused('unknown login attempt')
    existing = db.auth_sessions().find_one(
        {'target': doc['target'], 'account': doc['account']})
    if (doc.get('session') and doc.get('state') == 'AUTHENTICATED' and existing and
            auth.session_active(doc['target'], doc['account'])):
        _complete_authentication_task(doc, {
            'session_id': existing.get('session_id'),
            'auth_material': existing.get('auth_material') or {}})
        return {'ok': True, 'already_committed': True,
                'attempt_id': attempt_id,
                'session_id': existing.get('session_id'),
                'expires_at': str(existing.get('expires_at'))}
    if doc.get('backend') == 'playwright_dell':
        return {'ok': False, 'status': 'unsupported', 'reason': 'playwright_dell'}
    try:
        acc, _task = _finalize_binding(doc)
    except LoginRefused as exc:
        if force:
            raise
        return {'ok': False, 'status': 'pending', 'reason': str(exc)}
    if (int(doc.get('credential_events') or 0) <= 0 and
            int(doc.get('password_submit_count') or 0) <= 0 and
            int(doc.get('otp_submit_count') or 0) <= 0):
        return {'ok': False, 'status': 'pending', 'reason': 'credential_not_submitted'}
    now = db.utcnow()
    lease_until = now + timedelta(seconds=90)
    claimed = db.db()['login_attempts'].update_one(
        {'attempt_id': attempt_id,
         '$or': [{'finalization_lease_until': {'$exists': False}},
                 {'finalization_lease_until': {'$lte': now}}]},
        {'$set': {'finalization_lease_until': lease_until,
                  'finalization_last_at': now}})
    if claimed.modified_count != 1:
        return {'ok': False, 'status': 'wait', 'reason': 'finalization_in_progress'}
    try:
        try:
            snapshot, material = _capture_completed_login(doc, acc)
        except FinalizationPending as exc:
            return {'ok': False, 'status': 'pending', 'reason': str(exc)}
        except LoginRefused as exc:
            code = str(exc)
            diagnostic = {key: exc.evidence[key] for key in
                ('stage', 'cookie_failure_kind', 'cookies') if key in exc.evidence}
            db.db()['login_attempts'].update_one({'attempt_id': attempt_id},
                {'$set': {'finalization_last_reason': code,
                          'finalization_diagnostic': diagnostic}})
            if code in {'AUTH_FINALIZE_CREDENTIAL_REJECTED',
                        'AUTH_PORTAL_CREDENTIAL_REJECTED'}:
                _finish(attempt_id, 'LOGIN_FAILED', code)
                return {'ok': False, 'status': 'failed', 'reason': code}
            if code in {'AUTH_FINALIZE_MFA_REJECTED', 'AUTH_PORTAL_MFA_REJECTED'}:
                _finish(attempt_id, 'LOGIN_FAILED', code)
                return {'ok': False, 'status': 'failed', 'reason': code}
            if code in {'AUTH_FINALIZE_BLOCKED_PAGE',
                        'AUTH_APPLICATION_LOGIN_OR_ENTITLEMENT_BLOCKED',
                        'AUTH_PORTAL_LOGIN_OR_ENTITLEMENT_BLOCKED'}:
                _finish(attempt_id, 'LOGIN_FAILED', f'blocked_access: {code}')
                return {'ok': False, 'status': 'failed', 'reason': code}
            # Internal finalization/material problems are not credential
            # failures; keep the attempt open for the next Broker tick.
            if force:
                raise
            return {'ok': False, 'status': 'pending', 'reason': code}
        current = get(attempt_id) or doc
        if current.get('state') != 'AUTHENTICATED':
            update_state(attempt_id, 'AUTHENTICATED',
                         'Broker observed post-login completion and valid session material')
        result = commit(attempt_id, actor='login-lifecycle',
                        _captured=(snapshot, material), finalize=True)
        result['auth_material'] = material
        _complete_authentication_task(doc, result)
        return {'ok': True, **result,
                'status': 'committed',
                'authentication_basis': 'configured_account_and_session_material'}
    finally:
        db.db()['login_attempts'].update_one(
            {'attempt_id': attempt_id},
            {'$unset': {'finalization_lease_until': ''}})


def _finalize_ready_attempts(limit: int = 5) -> list[dict[str, Any]]:
    query = {'state': {'$in': ['PASSWORD_REQUIRED', 'OTP_REQUIRED', 'AUTHENTICATED']},
             'completed_at': None,
             'session': None,
             'backend': {'$ne': 'playwright_dell'},
             'credential_events': {'$gt': 0}}
    rows = list(db.db()['login_attempts'].find(query).sort('updated_at', 1).limit(limit))
    out = []
    now = db.utcnow()
    for doc in rows:
        lease = doc.get('finalization_lease_until')
        if isinstance(lease, datetime) and lease.replace(tzinfo=None) > now.replace(tzinfo=None):
            continue
        try:
            result = finalize_attempt(doc['attempt_id'])
        except Exception as exc:
            result = {'ok': False, 'status': 'error', 'reason': type(exc).__name__}
        out.append({'attempt_id': doc['attempt_id'], **result})
    return out


def commit(attempt_id: str, actor: str = "WATCH_AUTH_SESSION", *,
           storage_state: dict[str, Any] | None = None,
           page_text: str | None = None,
           source: str = "openbot_browser",
           trusted_device: str | None = None,
           browser_profile_id: str | None = None,
           _captured: tuple[dict, dict] | None = None,
           finalize: bool = False) -> dict[str, Any]:
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    existing = db.auth_sessions().find_one(
        {"target": doc["target"], "account": doc["account"]})
    if (doc.get("session") and doc.get("state") == "AUTHENTICATED" and existing and
            auth.session_active(doc["target"], doc["account"])):
        return {"ok": True, "already_committed": True, "attempt_id": attempt_id,
                "session_id": existing.get("session_id"),
                "expires_at": str(existing.get("expires_at")),
                "tasks_resumed": 0}
    if doc.get("state") != "AUTHENTICATED":
        raise LoginRefused(
            f"cannot commit from state {doc.get('state')}; "
            "the login must be authenticated first")
    acc = _account(doc["target"], doc["account"]) or {}
    identity_fields: dict[str, Any] = {}
    if doc.get("backend") == "playwright_dell" and doc.get("target") == "www.dell.com":
        if doc.get("expires_at") and doc["expires_at"].replace(tzinfo=None) <= db.utcnow().replace(tzinfo=None):
            raise LoginRefused("identity_not_verified: attempt expired")
        identity_fields = _committed_profile_identity_fields(
            doc["target"], doc["account"], doc, fresh=True)
        marker = (doc.get("identity_marker") or acc.get("identity_marker")
                  or acc.get("username") or "").strip().lower()
        evidence = str(doc.get("identity_evidence") or "").lower()
        if marker:
            confirmed = marker in evidence
            if not confirmed and page_text:
                confirmed = marker in page_text.lower()
            if not confirmed and storage_state is None:
                try:
                    confirmed = marker in cdp.page_text_for_origin(doc["origin"]).lower()
                except Exception:
                    confirmed = False
            if not confirmed:
                raise LoginRefused(
                    "identity_not_confirmed: the authenticated page/evidence does not "
                    f"contain the expected account marker for {doc['account']}")
    elif doc.get("backend") != "playwright_dell":
        # Bind the capture to the same account, Task, Agent and dedicated
        # Browser Profile selected at attempt start.  No rendered identity is
        # required or consulted.
        _finalize_binding(doc)
    host = _host(doc["login_url"])
    allowed = [a.lower().lstrip("=*.").lstrip(".")
               for a in (acc.get("allowed_hosts") or [])]
    from . import auth_material
    digicert = doc.get('target') == auth_material.DIGICERT_ORIGIN
    application = (digicert and
        (doc.get('application_approval') or {}).get('host') == auth_material.DIGICERT_APPLICATION)
    portal = (digicert and not application and
        (doc.get('portal_approval') or {}).get('host') == auth_material.DIGICERT_PORTAL)
    if digicert and not (application or portal):
        raise LoginRefused('AUTH_PORTAL_APPROVAL_REQUIRED')
    material = None
    if _captured is not None:
        snapshot, material = _captured
        state = snapshot['state']
    elif application:
        if storage_state is not None or source != 'openbot_browser':
            raise LoginRefused('AUTH_APPLICATION_NATIVE_CAPTURE_REQUIRED')
        snapshot, material = _application_capture(
            doc, acc, (doc.get('application_observation') or {}).get('cookie_names') or [])
        state = snapshot['state']
    elif portal:
        if storage_state is not None or source != 'openbot_browser':
            raise LoginRefused('AUTH_PORTAL_NATIVE_CAPTURE_REQUIRED')
        snapshot, material = _portal_capture(
            doc, acc, (doc.get('portal_observation') or {}).get('cookie_names') or [])
        state = snapshot['state']
    elif storage_state is not None:
        state = storage_state
    elif source == 'openbot_browser' and doc.get('backend') != 'playwright_dell':
        snapshot, material = _generic_capture(doc, acc, [])
        state = snapshot['state']
    else:
        try:
            state = cdp.storage_state_for(host, allowed)
        except Exception as exc:
            raise LoginRefused(
                f"could not export the OpenBot session: {type(exc).__name__}")
    if not state.get("cookies"):
        raise LoginRefused("no cookies were found for this target")
    if material is None:
        material = auth_material.assess(state, doc['login_url'],
            origin=doc['target'], account=doc['account'], now=db.utcnow())
        if not material['usable']:
            _require_material(material, {'state': state}, 'AUTH')
    key = auth.session_key(doc["target"], doc["account"])
    if existing:
        db.auth_sessions().update_one(
            {'target': doc['target'], 'account': doc['account']},
            {'$set': {'status': 'pending_retirement'}})
    try:
        vault.put_state(key, state)
    except Exception:
        raise LoginRefused('AUTH_FINALIZE_VAULT_WRITE_FAILED') from None
    if source == 'openbot_browser':
        try:
            if application:
                cdp.retire_authenticated_origins([host, material['host']])
            else:
                cdp.retire_authenticated_origin(host)
        except Exception:
            raise LoginRefused('native_state_retirement_unverified; session_not_activated') from None
    reason = auth_material.metadata_reason(
        {'auth_material': material}, doc['target'], doc['account'], db.utcnow())
    if reason:
        raise LoginRefused(reason)
    ttl = int(acc.get("ttl_hours") or 12)
    expires = db.utcnow() + timedelta(hours=ttl)
    session_fields = {"session_id": key, "status": "active", "updated_at": db.utcnow(),
                      "expires_at": expires, "storage_state_handle": key,
                      "source": source,
                      "task_bound_transport_required": True,
                      "native_state_retired": source == 'openbot_browser',
                      "auth_material": material,
                      "session_scope": ("application" if application else
                                        "portal" if portal else "origin"),
                      "portal": bool(portal),
                      "authentication_basis": "configured_account_and_session_material",
                      "identity_source": "configured_account",
                      "captured_auth_hosts": [host, material['host']] if application else [host],
                      "browser_profile_id": (browser_profile_id or
                                             acc.get("browser_profile_id") or
                                             doc.get("browser_profile_id") or ""),
                      "trusted_device": (trusted_device or
                                         doc.get("trusted_device") or "unknown")}
    from . import session_refresh
    if portal:
        renewal = session_refresh.enrollment(doc, material, state, expires)
        session_fields['renewal'] = renewal or {'enabled': False, 'status': 'not_enrolled'}
    session_fields.update(identity_fields)
    db.auth_sessions().update_one(
        {"target": doc["target"], "account": doc["account"]},
        {"$set": session_fields,
         "$setOnInsert": {"created_at": db.utcnow(), "request_count": 0}},
        upsert=True,
    )
    for req in db.auth_requests().find({
        "target": doc["target"], "account": doc["account"],
        "status": {"$in": ["pending", "in_progress", "awaiting_otp", "awaiting_manual"]},
    }):
        auth.update_request(req["request_id"], "completed", {"source": source})
    resumed = tasks.resume_after_auth(doc["target"], doc["account"])
    now = db.utcnow()
    history = list(doc.get("history") or [])
    history.append({"state": "AUTHENTICATED", "at": now,
                    "evidence": f"session exported by {actor}"})
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id},
        {"$set": {"state": "AUTHENTICATED", "updated_at": now, "completed_at": now,
                  "last_error": None, "history": history[-20:],
                  "identity_status": "confirmed",
                  "identity_source": "configured_account",
                  "authentication_basis": "configured_account_and_session_material",
                  "identity_phase": "SESSION_COMMITTED"}},
    )
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id}, {"$set": {"session": {
            "session_id": key, "expires_at": expires, "ttl_hours": ttl}},
            "$unset": {"human_kind": "", "human_wait_until": ""}})
    if portal:
        db.db()['login_attempts'].update_one(
            {'attempt_id': attempt_id}, {'$set': {'portal_workflow': {'phase': 'committed'}}})
    _release_account(doc, "session committed", authenticated=True)
    if doc.get("identity_verification"):
        db.event(doc.get("task_id"), "session_committed", {
            "attempt_id": attempt_id, "identity_phase": "SESSION_COMMITTED",
            "evidence_path": doc.get("identity_evidence_path")}, actor=actor)
    if source == "openbot_browser":
        try:
            cdp.close_tabs_for_host((doc.get("target") or "").lower())
        except Exception:
            pass
    threading.Thread(target=promote_next, daemon=True).start()
    return {"ok": True, "attempt_id": attempt_id, "session_id": key,
            "expires_at": db.iso(expires), "tasks_resumed": resumed,
            "cookie_names": material.get("cookie_names") or [],
            "auth_material": material}


def abort(attempt_id: str, reason: str = "aborted by agent") -> dict[str, Any]:
    doc = get(attempt_id) or {}
    if doc.get('state') == 'LOGIN_FAILED' and doc.get('portal_cleanup_started'):
        return {'ok': True, 'attempt_id': attempt_id, 'state': 'LOGIN_FAILED', 'cleanup': doc.get('portal_cleanup')}
    approval = doc.get('application_approval') or {}
    from . import auth_material
    if (doc.get('target') == auth_material.DIGICERT_ORIGIN and
            approval.get('host') == auth_material.DIGICERT_APPLICATION):
        if doc.get('session'):
            raise LoginRefused('AUTH_APPLICATION_ALREADY_COMMITTED')
        try:
            cdp.retire_authenticated_origins([doc['target'], approval['host']])
        except Exception:
            raise LoginRefused('native_state_retirement_unverified; abort_cleanup_requires_review') from None
    portal_approval = doc.get('portal_approval') or {}
    if (doc.get('target') == auth_material.DIGICERT_ORIGIN and
            portal_approval.get('host') == auth_material.DIGICERT_PORTAL):
        if doc.get('session'):
            raise LoginRefused('AUTH_PORTAL_ALREADY_COMMITTED')
        try:
            cdp.retire_authenticated_origin(doc['target'])
        except Exception:
            raise LoginRefused('native_state_retirement_unverified; abort_cleanup_requires_review') from None
    _finish(attempt_id, "LOGIN_FAILED", reason, notify_owner=False)
    return {"ok": True, "attempt_id": attempt_id, "state": "LOGIN_FAILED"}


def cleanup_test() -> dict[str, Any]:
    """Close and clear fixture/synthetic login artifacts only."""
    closed = 0
    tasks_closed = 0
    for doc in db.db()["login_attempts"].find({"test_mode": True}):
        if doc.get("state") not in TERMINAL:
            _finish(doc["attempt_id"], "LOGIN_FAILED", "test-mode cleanup")
            closed += 1
        task_id = doc.get("task_id")
        if task_id:
            task = tasks.get(task_id)
            if task and task.get("status") in ("queued", "assigned", "running",
                                               "needs_review"):
                tasks.complete(task_id, status="failed",
                               summary="test-mode cleanup", confidence=0.0,
                               agent_id="test-cleanup")
                tasks_closed += 1
    reqs = db.auth_requests().delete_many({"test_mode": True}).deleted_count
    notes = db.notifications().delete_many({
        "$or": [{"test_mode": True}, {"status": "suppressed_test"}]}).deleted_count
    events = db.db()["login_secret_events"].delete_many({}).deleted_count
    return {"attempts_closed": closed, "tasks_closed": tasks_closed,
            "auth_requests_removed": reqs, "notifications_removed": notes,
            "secret_events_removed": events}


def diagnose(attempt_id: str) -> dict[str, Any]:
    doc = get(attempt_id)
    if not doc:
        raise LoginRefused("unknown login attempt")
    pending = []
    try:
        pending = [p for p in cdp.pending_takeovers()
                   if p.get("origin") and _host(p["origin"]) == _host(doc["login_url"])]
    except Exception:
        pass
    return {"attempt": show(attempt_id), "pending_secrets": pending,
            "cdp_available": cdp.cdp_available()}
