"""Optional Playwright backend for Dell consumer accounts.

The implementation follows the working Hermes ``dell-login-playwright`` skill
and the scripts in ``/tmp/dell_login5.py`` / ``dell_stage2.py``:

* standalone Playwright Chromium (not ``browser_exec`` and not CDP),
* a full desktop Chrome User-Agent set at context creation,
* isolated fresh contexts by default; a configured profile directory is used as
  Chromium user-data-dir only in explicit persistent mode,
* encrypted, attempt-bound recovery checkpoints for unfinished future logins;
  exported browser state is neither identity proof nor guaranteed device trust,
* headless launch with ``--no-sandbox --disable-dev-shm-usage``,
* Dell's text CAPTCHA is shown to the owner and never guessed,
* password is read from the Broker Vault and never returned or logged,
* the six ``#otpBoxmfaOtpBox1..6`` fields are filled from the account's own
  Gmail mailbox; the code is never returned or logged,
* ``addpasskey`` / ``addmobile`` onboarding is skipped as in the proven flow,
* authenticated requests run with ``fetch`` inside the same persistent browser
  context, not from a cookie-only HTTP client.

The backend keeps one BrowserContext per account.  All Playwright objects are
owned by one worker thread because the synchronous Playwright API is
thread-bound.
"""
from __future__ import annotations

import json
import os
import queue
import re
import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse, urlsplit, urlunsplit

from . import auth, config, db, gmail_otp, login, resource_evidence as resource_evidence_log, vault

# Exact values recovered from the working Hermes scripts.
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/126.0.0.0 Safari/537.36")
LOCALE = "fr-FR"
VIEWPORT = {"width": 1366, "height": 900}
LAUNCH_ARGS = ["--no-sandbox", "--disable-dev-shm-usage"]
CHROMIUM_1234 = "/root/.cache/ms-playwright/chromium-1234/chrome-linux64/chrome"
DEFAULT_LOGIN_URL = "https://www.dell.com/myaccount/en-us"
PROFILE_ROOT = Path(os.environ.get(
    "BUGHUNT_DELL_PLAYWRIGHT_PROFILES", "/var/lib/bughunt/dell-playwright"))
STATE_WRITEBACK_VERSION = "dell-state-writeback-v1"
RESOURCE_EVIDENCE_VERSION = "dell-resource-evidence-v1"
MAX_TEXT_BYTES = 200_000
RESOURCE_ID_FIELDS = {
    "cartid": "cart", "quoteid": "quote", "orderid": "order",
    "addressid": "address", "resourceid": "resource",
}
RESOURCE_LIST_FIELDS = {
    "activecarts": "cart", "carts": "cart", "activequotes": "quote",
    "quotes": "quote", "orders": "order", "addresses": "address",
}
SUBJECT_ID_FIELDS = {
    "profileid", "principalid", "ownerid", "userid", "accountid",
    "customerid", "customersetid", "accessgroupid",
}
CAPTCHA_NAME_RE = re.compile(
    r"(don't ask for codes|do not ask for codes|not ask for codes|"
    r"ne plus demander|no volver a pedir)", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
OVERVIEW_HINTS = ("/overview", "/myaccount/en-us/overview")
ACCOUNT_UI_HINTS = ("sign out", "signout", "log out", "logout",
                    "my account", "account settings", "profile", "orders",
                    "welcome")
MFA_SELECTOR = "#otpBoxmfaOtpBox1"


class DellPlaywrightError(RuntimeError):
    """Backend error safe to return as a broker failure."""


def _retry_after_seconds(value: Any) -> int | None:
    """Parse standard delta-seconds and HTTP-date Retry-After values."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return max(0, int(text))
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(text)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(0, int((retry_at - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return None


def _safe_response_url(url: str) -> str:
    try:
        parsed = urlsplit(str(url or ""))
        if not parsed.scheme or not parsed.hostname:
            return ""
        host = parsed.hostname.lower()
        if parsed.port:
            host += f":{parsed.port}"
        path = EMAIL_RE.sub("<email>", parsed.path or "/")[:240]
        return urlunsplit((parsed.scheme, host, path, "", ""))
    except (TypeError, ValueError):
        return ""


def _safe_response_headers(headers: Any, response_url: str = "") -> dict[str, str]:
    allowed = {"content-type", "server", "via", "retry-after",
               "x-akamai-request-id", "x-akamai-error",
               "x-akamai-transformed"}
    out: dict[str, str] = {}
    for name, value in dict(headers or {}).items():
        key = str(name).lower().strip()
        if key in allowed:
            out[key] = re.sub(r"[\r\n]", " ", str(value))[:200]
        elif key == "location":
            out["location"] = _safe_response_url(urljoin(response_url, str(value)))
    return out


def _challenge_classification(status: int, headers: dict[str, str],
                              visible_text: str = "") -> str:
    lower_headers = " ".join(f"{k}={v}" for k, v in headers.items()).lower()
    low = (visible_text or "").lower()
    if (any(name.startswith("x-akamai-") for name in headers) or
            "akamai" in lower_headers or "akamai" in low or "akamai ghost" in low):
        return "akamai_marker_observed"
    if "access denied" in low or "request unsuccessful" in low:
        return "access_denied_marker_observed"
    return f"http_{int(status)}_unclassified"


def _redirect_classification(events: list[dict[str, Any]], final_url: str) -> str:
    urls = [str(row.get("url") or "") for row in events]
    urls.extend(str(row.get("redirect_to") or "") for row in events)
    if final_url:
        urls.append(final_url)
    urls = [value for value in urls if value]
    hosts = {(urlsplit(value).hostname or "").lower() for value in urls}
    if len(hosts) > 1:
        return "cross_origin_redirect"
    if any("/di/" in urlsplit(value).path.lower() or
           "/dci/" in urlsplit(value).path.lower() for value in urls):
        return "dell_identity_provider_redirect"
    if any(row.get("redirect_to") for row in events):
        return "same_origin_redirect"
    return "no_redirect"


class WorkerOperationTimeout(DellPlaywrightError):
    def __init__(self, source: str, running: bool):
        self.source, self.running = source, running
        super().__init__(source)


class _PlaywrightWorker:
    """One thread owns Playwright, the browser and every context."""

    def __init__(self) -> None:
        self._queue: queue.Queue = queue.Queue()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._playwright = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="dell-playwright",
                                        daemon=True)
        self._thread.start()
        self._ready.wait(30)
        if self._error:
            raise DellPlaywrightError(
                f"Playwright failed to start: {type(self._error).__name__}")

    def _run(self) -> None:
        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as playwright:
                self._playwright = playwright
                self._ready.set()
                while True:
                    item = self._queue.get()
                    if item is None:
                        break
                    fn, args, kwargs, future = item
                    if not future.set_running_or_notify_cancel():
                        continue
                    try:
                        future.set_result(fn(*args, **kwargs))
                    except BaseException as exc:  # noqa: BLE001
                        future.set_exception(exc)
        except BaseException as exc:  # noqa: BLE001
            self._error = exc
            self._ready.set()
            while True:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                item[3].set_exception(exc)

    def submit(self, fn, *args, **kwargs):
        self.start()
        future: Future = Future()
        self._queue.put((fn, args, kwargs, future))
        return future

    def call(self, fn, *args, timeout: float = 180, **kwargs):
        future = self.submit(fn, *args, **kwargs)
        try:
            return future.result(timeout=timeout)
        except FutureTimeout:
            if future.done():
                raise
            cancelled = future.cancel()
            raise WorkerOperationTimeout("worker_queue_timeout" if cancelled else "worker_operation_timeout", not cancelled)

    def stop(self) -> None:
        if not self._thread:
            return
        self._queue.put(None)
        self._thread.join(timeout=20)


class DellPlaywrightBackend:
    """Persistent Dell Playwright contexts keyed by ``target::account``."""

    def __init__(self) -> None:
        self._worker = _PlaywrightWorker()
        self._browser = None
        self._contexts: dict[str, Any] = {}
        self._pages: dict[str, Any] = {}
        self._modes: dict[str, str] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self._identity_jobs: dict[str, dict[str, Any]] = {}
        self._identity_job_lock = threading.Lock()

    # -- helpers ---------------------------------------------------------

    @staticmethod
    def _key(target: str, account: str) -> str:
        return auth.session_key(target, account)

    @staticmethod
    def _account(target: str, account: str) -> dict[str, Any]:
        doc = db.auth_accounts().find_one({"target": target, "account": account})
        if not doc:
            raise DellPlaywrightError("account_not_configured")
        return doc

    def _profile_dir(self, acc: dict[str, Any]) -> Path:
        key = self._key(acc["target"], acc["account"])
        raw = str(acc.get("playwright_profile_dir") or "").strip()
        path = Path(raw) if raw else PROFILE_ROOT / key
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return path

    @staticmethod
    def _chromium() -> str | None:
        return CHROMIUM_1234 if os.path.exists(CHROMIUM_1234) else None

    @staticmethod
    def _mode(acc: dict[str, Any]) -> str:
        value = str(acc.get("playwright_profile_mode") or "fresh").strip().lower()
        return "persistent" if value == "persistent" else "fresh"

    def _shared_browser(self):
        if self._browser is not None:
            try:
                if self._browser.is_connected():
                    return self._browser
            except Exception:
                pass
        kwargs: dict[str, Any] = {
            "headless": True,
            "args": LAUNCH_ARGS,
        }
        executable = self._chromium()
        if executable:
            kwargs["executable_path"] = executable
        try:
            self._browser = self._worker._playwright.chromium.launch(**kwargs)
        except Exception as exc:
            raise DellPlaywrightError(
                f"browser_launch_failed: {type(exc).__name__}") from exc
        return self._browser

    def _launch(self, acc: dict[str, Any],
                storage_state: dict[str, Any] | None = None):
        self._worker.start()
        key = self._key(acc["target"], acc["account"])
        profile = self._profile_dir(acc)
        mode = self._mode(acc)
        context_options: dict[str, Any] = {
            "user_agent": USER_AGENT,
            "locale": LOCALE,
            "viewport": VIEWPORT,
            "ignore_https_errors": bool(acc.get("allow_private_hosts")),
        }
        if storage_state:
            from . import dell_recovery
            context_options["storage_state"] = {k: v for k, v in storage_state.items()
                                                 if k != dell_recovery.STORAGE_KEY}
        executable = self._chromium()
        try:
            if mode == "persistent":
                launch_kwargs = {**context_options, "headless": True,
                                 "args": LAUNCH_ARGS}
                if executable:
                    launch_kwargs["executable_path"] = executable
                ctx = self._worker._playwright.chromium.launch_persistent_context(
                    str(profile), **launch_kwargs)
            else:
                browser = self._shared_browser()
                ctx = browser.new_context(**context_options)
        except Exception as exc:
            raise DellPlaywrightError(
                f"browser_launch_failed: {type(exc).__name__}") from exc
        ctx.set_default_timeout(15_000)
        if storage_state:
            from . import dell_recovery
            dell_recovery.restore_session_storage(ctx, storage_state.get(dell_recovery.STORAGE_KEY) or {})
        page = ctx.pages[0] if getattr(ctx, "pages", None) else ctx.new_page()
        self._contexts[key] = ctx
        self._pages[key] = page
        self._modes[key] = mode
        self._meta.setdefault(key, {})
        self._meta[key].update({
            "profile_dir": str(profile),
            "profile_mode": mode,
            "profile_dir_used_for_browser": mode == "persistent",
            "launched_at": db.iso(),
            "browser": "chromium-1234" if executable else "playwright-default",
            "storage_state_loaded": bool(storage_state),
            "navigation_responses": [],
            "target_access_responses": [],
        })
        page.on("response", lambda response, account_key=key, current_page=page:
                self._capture_response(account_key, response, current_page))
        return ctx, page

    def _capture_response(self, key: str, response: Any, page: Any) -> None:
        """Record bounded Dell response metadata; never retain response bodies."""
        try:
            status = int(response.status)
            response_url = str(response.url or "")
            if (urlparse(response_url).hostname or "").lower() != "www.dell.com":
                return
            headers = dict(response.headers or {})
            safe_headers = _safe_response_headers(headers, response_url)
            request = response.request
            navigation = False
            try:
                navigation = bool(request.is_navigation_request() and
                                  request.frame == page.main_frame)
            except Exception:
                navigation = False
            event = {
                "status": status,
                "url": _safe_response_url(response_url),
                "method": str(request.method or "")[:12],
                "resource_type": str(request.resource_type or "")[:24],
                "main_frame_navigation": navigation,
                "navigation_stage": (self._meta.get(key) or {}).get(
                    "navigation_stage", "navigation" if navigation else "subresource"),
                "headers": safe_headers,
            }
            if safe_headers.get("location"):
                event["redirect_to"] = safe_headers["location"]
            meta = self._meta.setdefault(key, {})
            if navigation:
                rows = list(meta.get("navigation_responses") or [])
                rows.append(event)
                meta["navigation_responses"] = rows[-12:]
            if status in {403, 429}:
                rows = list(meta.get("target_access_responses") or [])
                rows.append(event)
                meta["target_access_responses"] = rows[-12:]
            if status == 429 and navigation:
                meta["rate_limit"] = {
                    "http_status": 429,
                    "retry_after_seconds": _retry_after_seconds(
                        safe_headers.get("retry-after")),
                }
        except Exception:
            return

    def _target_response_diagnostic(self, key: str, page: Any,
                                    status: int | None,
                                    visible_text: str) -> dict[str, Any] | None:
        if status not in {403, 429}:
            return None
        meta = self._meta.setdefault(key, {})
        final_url = _safe_response_url(page.url or "")
        events = list(meta.get("navigation_responses") or [])[-12:]
        matched = next((row for row in reversed(events)
                        if row.get("status") == status), {})
        headers = dict(matched.get("headers") or {})
        retry_after = _retry_after_seconds(headers.get("retry-after"))
        return {
            "classification": "TARGET_ACCESS_DENIED",
            "source": "playwright_main_frame_navigation",
            "status": int(status),
            "navigation_stage": meta.get("navigation_stage") or "login_navigation",
            "final_url": final_url,
            "redirect_classification": _redirect_classification(events, final_url),
            "redirect_chain": [{
                "status": row.get("status"), "url": row.get("url"),
                "redirect_to": row.get("redirect_to") or "",
            } for row in events],
            "response_headers": headers,
            "retry_after_seconds": retry_after,
            "challenge_classification": _challenge_classification(
                status, headers, visible_text),
            "observed_at": db.iso(),
        }

    def _stored_state(self, acc: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return vault.get_state(self._key(acc["target"], acc["account"]))
        except Exception:
            return None

    def _persist_identity_verified_state(
            self, acc: dict[str, Any], ctx: Any, *,
            identity_verified: bool, verified_url: str) -> dict[str, Any]:
        """Write rotated Dell state only after an exact-identity read succeeds."""
        from . import dell_identity, dell_recovery

        if (not identity_verified or acc.get("target") != "www.dell.com" or
                not dell_identity.navigation_allowed(verified_url)):
            return {"state_persist_attempted": False,
                    "state_persisted": False}
        try:
            state = dell_recovery.capture(ctx)
            # Committed browser origins stay bound to the approved Dell origin.
            state["origins"] = [
                row for row in (state.get("origins") or [])
                if row.get("origin") == "https://www.dell.com"
            ]
            session_storage = state.get(dell_recovery.STORAGE_KEY)
            if isinstance(session_storage, dict):
                state[dell_recovery.STORAGE_KEY] = {
                    origin: values for origin, values in session_storage.items()
                    if origin == "https://www.dell.com"
                }
            if not (state.get("cookies") or state.get("origins") or
                    state.get(dell_recovery.STORAGE_KEY)):
                return {"state_persist_attempted": True,
                        "state_persisted": False,
                        "state_persist_error": "empty_storage_state"}
            # vault.put_state replaces the encrypted file atomically; a failed
            # capture/write therefore leaves the previous committed state intact.
            vault.put_state(self._key(acc["target"], acc["account"]), state)
            return {"state_persist_attempted": True,
                    "state_persisted": True}
        except Exception as exc:
            return {"state_persist_attempted": True,
                    "state_persisted": False,
                    "state_persist_error": type(exc).__name__}

    def _live(self, acc: dict[str, Any], *, create: bool = True):
        key = self._key(acc["target"], acc["account"])
        ctx = self._contexts.get(key)
        page = self._pages.get(key)
        if ctx is not None and page is not None and not page.is_closed():
            return ctx, page
        if not create:
            raise DellPlaywrightError("browser_context_not_alive")
        # A fresh login must not inherit stale edge cookies.  For an
        # authenticated request after a broker restart, reuse only the saved
        # storage_state; the persistent profile is never the login source.
        state = self._stored_state(acc) if self._mode(acc) == "fresh" else None
        return self._launch(acc, storage_state=state)

    def _close_ctx(self, acc: dict[str, Any]) -> None:
        key = self._key(acc["target"], acc["account"])
        ctx = self._contexts.pop(key, None)
        self._pages.pop(key, None)
        if ctx is not None:
            try:
                ctx.close()
            except Exception:
                pass
        self._meta.setdefault(key, {})["stage"] = "closed"
        if ctx is not None and self._meta[key].get("attempt_id"):
            self._record_context_observation(acc, False, "context_closed")

    @staticmethod
    def _record_context_observation(acc, alive, source):
        # Explicitly a timestamped cache, never an assertion about a future
        # browser. Inspector responses below carry the live observation.
        db.auth_login_locks().update_one({"target": acc["target"], "account": acc["account"]},
            {"$set": {"context_alive": alive, "context_checked_at": db.utcnow(),
                      "context_observation_source": source}})

    @staticmethod
    def _page_text(page) -> str:
        try:
            return (page.inner_text("body", timeout=2000) or "")[:8_000]
        except Exception:
            return ""

    @staticmethod
    def _short(text: str, limit: int = 240) -> str:
        return config.redact(re.sub(r"\s+", " ", text or "").strip())[:limit]

    def _capture_captcha(self, page, profile: Path) -> str:
        target = profile / f"captcha-{int(time.time())}.png"
        locator = page.locator(
            "img[id^='captcha-image'], img[src*='captcha'], img[id*='captcha' i]"
        ).first
        try:
            if locator.count():
                locator.screenshot(path=str(target), timeout=5_000)
                return str(target)
        except Exception:
            pass
        full = profile / "login-page.png"
        try:
            page.screenshot(path=str(full))
        except Exception:
            return ""
        try:
            from PIL import Image
            image = Image.open(full)
            width, height = image.size
            image.crop((int(width * 0.15), int(height * 0.52),
                        int(width * 0.34), int(height * 0.72))).save(target)
            return str(target)
        except Exception:
            # Pillow is optional; the full page screenshot is still usable by
            # the owner and never contains a password (this is the login page).
            return str(full)

    def _dismiss_cookie_banner(self, page) -> None:
        for selector in ("#onetrust-reject-all-handler",
                         "button:has-text('Tout Refuser')",
                         "button:has-text('Decline All')",
                         "button:has-text('Reject All')"):
            try:
                locator = page.locator(selector).first
                if locator.count() and locator.is_visible():
                    locator.click(timeout=3_000)
                    page.wait_for_timeout(800)
                    return
            except Exception:
                continue

    def _trusted_device(self, page) -> str:
        """Check the real 'Don't ask for codes on this device' checkbox."""
        try:
            checkbox = page.get_by_role("checkbox", name=CAPTCHA_NAME_RE).first
            if checkbox.count():
                if not checkbox.is_checked():
                    checkbox.check(timeout=5_000)
                    page.wait_for_timeout(600)
                return "checked" if checkbox.is_checked() else "unchecked"
        except Exception:
            return "unknown"
        return "not_present"

    def _mark(self, attempt_id: str | None, state: str, evidence: str) -> None:
        if not attempt_id:
            return
        try:
            login.update_state(attempt_id, state, evidence)
        except Exception:
            # The backend's returned stage remains authoritative; a stale state
            # transition must not hide the browser result.
            pass

    # -- login -----------------------------------------------------------

    @staticmethod
    def _identity_scan(acc: dict[str, Any], body: str,
                       html: str) -> dict[str, Any]:
        marker = str(acc.get("identity_marker") or acc.get("username") or "").strip()
        low_body = (body or "").lower()
        low_html = (html or "").lower()
        emails = sorted({item.lower() for item in EMAIL_RE.findall(
            f"{body or ''}\n{html or ''}")})
        expected = marker.lower()
        others = [item for item in emails if item != expected]
        return {
            "marker": marker,
            "marker_present": bool(expected),
            "marker_in_body": bool(expected and expected in {e.lower() for e in EMAIL_RE.findall(body or "")}),
            "marker_in_html": bool(expected and expected in emails),
            "other_email_present": bool(others),
            "other_email_count": len(others),
            "email_count": len(emails),
        }

    def _read_only_probe(self, page, acc: dict[str, Any]) -> dict[str, Any]:
        """GET-only authenticated probe used only for identity evidence.

        It never sends a form, never follows a credential prompt and never
        returns cookie values.  Same-origin URLs are preferred; a CORS failure
        is reported as ``probe_unavailable`` rather than treated as identity.
        """
        candidates = []
        for key in ("identity_check_url", "check_url"):
            value = str(acc.get(key) or "").strip()
            if value and value not in candidates:
                candidates.append(value)
        marker = str(acc.get("identity_marker") or acc.get("username") or "").strip()
        results = []
        for url in candidates[:3]:
            try:
                rendered = page.evaluate(
                    """async ({url}) => {
                        const response = await fetch(url, {
                            method: 'GET', credentials: 'include',
                            redirect: 'follow', cache: 'no-store'
                        });
                        const text = await response.text();
                        return {status: response.status, url: response.url,
                                body: text.slice(0, 200000)};
                    }""",
                    {"url": url},
                )
            except Exception as exc:
                results.append({"url": url, "error": type(exc).__name__,
                                "marker_in_body": False})
                continue
            text = str(rendered.get("body") or "")
            results.append({
                "url": url,
                "final_url": rendered.get("url"),
                "status": rendered.get("status"),
                "marker_in_body": bool(marker and marker.lower() in text.lower()),
                "body_excerpt_redacted": self._short(text, 500),
            })
        return {
            "attempted": len(results),
            "confirmed": any(item.get("marker_in_body") for item in results),
            "results": results,
        }

    def _inspect_page(self, page, status: int | None,
                      acc: dict[str, Any], error: str = "") -> dict[str, Any]:
        key = self._key(acc["target"], acc["account"])
        rate_limit = self._meta.setdefault(key, {}).pop("rate_limit", None)
        if status == 429 and not rate_limit:
            rate_limit = {"http_status": 429, "retry_after_seconds": None}
        if rate_limit:
            status = 429
        body = self._page_text(page)
        try:
            full_body = (page.inner_text("body", timeout=2500) or "")[:50_000]
        except Exception:
            full_body = body
        try:
            html = (page.content() or "")[:200_000]
        except Exception:
            html = ""
        low = full_body.lower()
        try:
            title = page.title()
        except Exception:
            title = ""
        final_url = page.url
        premier = (("dell premier sign in" in low) or
                   ("/premier/" in final_url.lower()) or
                   ("dell premier" in title.lower() and "sign in" in title.lower()))
        access_denied = (
            status in (401, 403, 429) or
            "access denied" in low or
            "you don't have permission" in low or
            ("request unsuccessful" in low and "access" in low))
        email_locator = page.locator("#SignInModel_EmailAddress")
        password_locator = page.locator("#userPwd_UserInputSecret")
        email_field = bool(email_locator.count() and email_locator.first.is_visible())
        password_field = bool(password_locator.count() and
                              password_locator.first.is_visible())
        mfa_field = False
        try:
            mfa_locator = page.locator(MFA_SELECTOR)
            mfa_field = bool(mfa_locator.count() and
                             mfa_locator.first.is_visible())
        except Exception:
            mfa_field = False
        captcha_images = page.locator(
            "img[id^='captcha-image'], img[src*='captcha'], img[id*='captcha' i]"
        ).count()
        captcha_required = (captcha_images > 0 and not password_field and
                            not mfa_field and
                            (email_field or "characters" in low or
                             "text displayed above" in low or "caract" in low))
        account_ui_signals = {signal: signal in low for signal in ACCOUNT_UI_HINTS}
        authenticated_hint = (
            not email_field and not password_field and not mfa_field and
            not access_denied and not premier and
            (any(hint in final_url.lower() for hint in OVERVIEW_HINTS) or
             any(account_ui_signals.values())))
        identity = self._identity_scan(acc, full_body, html)
        if status == 429:
            stage = "rate_limited"
        elif access_denied:
            stage = "blocked_access"
        elif premier:
            stage = "login_flow_mismatch"
        elif captcha_required:
            stage = "captcha_required"
        elif email_field:
            stage = "email_required"
        elif password_field:
            stage = "password_required"
        elif mfa_field:
            stage = "otp_required"
        elif authenticated_hint:
            stage = "authenticated"
        elif error:
            stage = "browser_error"
        else:
            stage = "unknown_page_state"
        observed_state = {
            "email_required": "USERNAME_REQUIRED",
            "password_required": "PASSWORD_REQUIRED",
            "otp_required": "OTP_REQUIRED",
            "authenticated": "AUTHENTICATED",
            "blocked_access": "LOGIN_FAILED",
            "rate_limited": "LOGIN_FAILED",
            "login_flow_mismatch": "HUMAN_INTERACTION_REQUIRED",
            "captcha_required": "HUMAN_INTERACTION_REQUIRED",
            "unknown_page_state": "UNKNOWN_PAGE_STATE",
            "browser_error": "LOGIN_FAILED",
        }.get(stage, "UNKNOWN_PAGE_STATE")
        captcha_path = ""
        if stage == "captcha_required":
            captcha_path = self._capture_captcha(page, self._profile_dir(acc))
        target_response = self._target_response_diagnostic(
            key, page, status, full_body)
        target_access_events = list(
            self._meta.get(key, {}).get("target_access_responses") or [])[-12:]
        return {
            "ok": stage not in {"browser_error"},
            "stage": stage,
            "observed_state": observed_state,
            "url": final_url,
            "title": title,
            "http_status": status,
            "retry_after_seconds": (rate_limit or {}).get("retry_after_seconds"),
            "error_code": ("TARGET_ACCESS_DENIED" if target_response else
                           "TARGET_DENIED_MARKER" if access_denied else ""),
            "target_response": target_response,
            "target_access_events": target_access_events,
            "premier": premier,
            "access_denied": access_denied,
            "email_field": email_field,
            "password_field": password_field,
            "mfa_field": mfa_field,
            "captcha_required": captcha_required,
            "captcha_image_path": captcha_path,
            "authenticated_hint": authenticated_hint,
            "account_ui_signals": account_ui_signals,
            "identity": identity,
            "message": self._short(full_body, 400),
            "error": error,
            "browser": "Playwright Chromium 1234",
            "user_agent": USER_AGENT,
            "profile_dir": str(self._profile_dir(acc)),
            "profile_mode": self._mode(acc),
        }

    def open_login(self, target: str, account: str,
                   attempt_id: str | None = None) -> dict[str, Any]:
        return self._worker.call(self._open_login, target, account, attempt_id,
                                 timeout=150)

    def _open_login(self, target: str, account: str,
                    attempt_id: str | None) -> dict[str, Any]:
        acc = self._account(target, account)
        key = self._key(target, account)
        existing = self._pages.get(key)
        if attempt_id and (self._meta.get(key) or {}).get("attempt_id") == attempt_id and existing is not None and not existing.is_closed():
            return self._inspect_current(target, account, attempt_id, False)
        self._close_ctx(acc)
        ctx, page = self._launch(acc)
        self._meta[key]["attempt_id"] = attempt_id
        self._meta[key]["navigation_stage"] = "login_initial_navigation"
        self._meta[key]["navigation_responses"] = []
        self._meta[key]["target_access_responses"] = []
        self._meta[key].pop("rate_limit", None)
        url = str(acc.get("login_url") or DEFAULT_LOGIN_URL)
        status = None
        error = ""
        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=60_000)
            status = response.status if response else None
            page.wait_for_timeout(5_000)
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
        self._dismiss_cookie_banner(page)
        result = self._inspect_page(page, status, acc, error)
        self._record_observation(attempt_id, result, "PAGE_LOADING")
        self._meta[key].update({
            "stage": result["stage"], "url": result["url"],
            "title": result["title"],
            "captcha_path": result["captcha_image_path"],
            "captcha_required": result["captcha_required"],
            "email_field": result["email_field"],
            "password_field": result["password_field"],
            "http_status": status,
            "last_error": error,
        })
        return result

    def probe_login_page(self, target: str, account: str) -> dict[str, Any]:
        """Read-only probe using the exact same launch/inspect path."""
        return self._worker.call(self._probe_login_page, target, account,
                                 timeout=150)

    def _probe_login_page(self, target: str, account: str) -> dict[str, Any]:
        acc = self._account(target, account)
        self._close_ctx(acc)
        ctx, page = self._launch(acc)
        url = str(acc.get("login_url") or DEFAULT_LOGIN_URL)
        status = None
        error = ""
        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=60_000)
            status = response.status if response else None
            page.wait_for_timeout(6_000)
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
        self._dismiss_cookie_banner(page)
        result = self._inspect_page(page, status, acc, error)
        self._close_ctx(acc)
        return result

    @staticmethod
    def _identity_status(observed: dict[str, Any]) -> str:
        identity = observed.get("identity") or {}
        probe = observed.get("probe") or {}
        if observed.get("stage") != "authenticated":
            return "not_authenticated"
        if identity.get("marker_in_body") or probe.get("confirmed"):
            return "confirmed"
        if identity.get("other_email_present"):
            return "mismatch"
        return "unconfirmed"

    def inspect_current(self, target: str, account: str,
                        attempt_id: str | None = None,
                        probe: bool = True) -> dict[str, Any]:
        """Read-only inspection of the live context; never submits anything."""
        return self._worker.call(self._inspect_current, target, account,
                                 attempt_id, probe, timeout=120)

    def _inspect_current(self, target: str, account: str,
                         attempt_id: str | None,
                         probe: bool) -> dict[str, Any]:
        acc = self._account(target, account)
        key = self._key(target, account)
        ctx = self._contexts.get(key)
        page = self._pages.get(key)
        if ctx is None or page is None or page.is_closed():
            return {"ok": False, "context_alive": False, "context_source": "live_inspector", "context_checked_at": db.iso(), "stage": "context_lost",
                    "observed_state": "LOGIN_FAILED", "url": "", "title": "",
                    "identity_status": "not_authenticated",
                    "auth_required": True,
                    "profile_dir": str(acc.get("playwright_profile_dir") or PROFILE_ROOT / key),
                    "profile_mode": self._mode(acc)}
        observed = self._inspect_page(page, None, acc)
        observed["context_alive"] = True
        observed.update({"context_source": "live_inspector", "context_checked_at": db.iso()})
        from .dell_identity import safe_url
        observed["url"] = safe_url(observed.get("url") or "")
        try:
            state = ctx.storage_state()
            cookies = state.get("cookies") or []
            observed["cookie_count"] = len(cookies)
            observed["cookie_domains"] = sorted({
                str(cookie.get("domain") or "") for cookie in cookies})
        except Exception as exc:
            observed["storage_state_error"] = type(exc).__name__
        try:
            observed["api_urls"] = [safe_url(url) for url in page.evaluate(
                """() => performance.getEntriesByType('resource')
                    .map(e => e.name)
                    .filter(u => /api|account|profile|user|dci|identity|idp/i.test(u))
                    .slice(0, 120)"""
            )]
        except Exception as exc:
            observed["api_urls_error"] = type(exc).__name__
        stored = login.get(attempt_id) if attempt_id else None
        observed["stored_state"] = (stored or {}).get("state")
        observed["state_match"] = (
            observed.get("observed_state") == observed["stored_state"] or
            observed["stored_state"] in (None, "PAGE_LOADING", "QUEUED",
                                         "IDENTITY_UNCONFIRMED",
                                         "UNKNOWN_PAGE_STATE") or
            observed.get("observed_state") == "AUTHENTICATED")
        if probe and observed.get("stage") in {"authenticated",
                                               "unknown_page_state"}:
            observed["probe"] = self._read_only_probe(page, acc)
        observed["identity_status"] = self._identity_status(observed)
        observed["auth_required"] = observed.get("stage") in {
            "email_required", "password_required", "captcha_required",
            "otp_required", "context_lost"}
        return observed

    def verify_and_commit(self, target: str, account: str,
                          attempt_id: str) -> dict[str, Any]:
        """Read-only identity probe, then commit only on positive proof."""
        import uuid
        key = self._key(target, account)
        with self._identity_job_lock:
            current = self._identity_jobs.get(key)
            if current and ((current.get("future") is not None and not current["future"].done()) or
                            (current.get("future") is None and current.get("status") == "running")):
                return {"ok": False, "stage": "identity_in_progress", "context_preserved": True,
                        "correlation_id": current["correlation_id"], "retry_verification": False}
            correlation_id = str(uuid.uuid4())
            job = {"correlation_id": correlation_id, "attempt_id": attempt_id,
                   "stage": "queued", "status": "queued", "started_at": db.iso()}
            self._identity_jobs[key] = job
            future = self._worker.submit(self._run_identity_operation, target, account,
                                         attempt_id, correlation_id)
            job["future"] = future
        try:
            return future.result(timeout=90)
        except FutureTimeout:
            if future.done():
                raise
            cancelled = future.cancel()
            return {"ok": False, "stage": "identity_worker_timeout", "correlation_id": correlation_id,
                    "timeout_source": "worker_queue" if cancelled else "worker_operation",
                    "operation_still_running": not cancelled, "retry_verification": False,
                    "context_preserved": True}

    def identity_operation_status(self, target: str, account: str, attempt_id: str) -> dict[str, Any]:
        with self._identity_job_lock:
            job = self._identity_jobs.get(self._key(target, account)) or {}
            if job.get("attempt_id") != attempt_id:
                return {"status": "none", "attempt_id": attempt_id}
            return {k: v for k, v in job.items() if k != "future"}

    def _run_identity_operation(self, target: str, account: str, attempt_id: str, correlation_id: str) -> dict[str, Any]:
        from .dell_identity import sanitized_traceback
        import time
        key = self._key(target, account)
        started = time.monotonic()
        attempt = login.get(attempt_id) or {}
        task_id = attempt.get("task_id")
        with self._identity_job_lock:
            self._identity_jobs.setdefault(key, {"attempt_id": attempt_id, "correlation_id": correlation_id,
                                                  "status": "running", "stage": "starting"})
        def progress(stage):
            with self._identity_job_lock:
                job = self._identity_jobs.setdefault(key, {"attempt_id": attempt_id, "correlation_id": correlation_id})
                job.update({"stage": stage, "status": "running"})
            db.db()["login_attempts"].update_one({"attempt_id": attempt_id}, {"$set": {
                "identity_operation.correlation_id": correlation_id,
                "identity_operation.stage": stage, "identity_operation.status": "running"}})
        try:
            if attempt.get("state") not in login.TERMINAL:
                attempt = login.begin_identity_verification(attempt_id, correlation_id)
                if task_id:
                    db.tasks().update_one({"task_id": task_id, "status": {"$in": ["queued", "assigned", "running", "needs_review", "waiting_for_human"]}},
                        {"$set": {"status": "running", "agent_id": attempt.get("agent_id"), "updated_at": db.utcnow(),
                                  "deadline": attempt.get("expires_at"), "identity_correlation_id": correlation_id}})
            progress("inspect_existing_context")
            result = self._verify_and_commit(target, account, attempt_id,
                                              correlation_id=correlation_id, progress=progress)
        except Exception as exc:
            result = {"ok": False, "stage": "identity_operation_error", "context_preserved": True,
                      "error": {"kind": type(exc).__name__, "traceback": sanitized_traceback()}}
        result["correlation_id"] = correlation_id
        result["elapsed_ms"] = int((time.monotonic()-started)*1000)
        if not result.get("ok") and task_id and attempt.get("state") not in login.TERMINAL:
            db.tasks().update_one({"task_id": task_id}, {"$set": {
                "status": "needs_review", "blocked_reason": result.get("reason") or result.get("stage"),
                "deadline": None, "lease_until": None, "updated_at": db.utcnow()}})
        directory = config.REPORTS / "evidence" / (task_id or attempt_id)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / ("identity-operation-" + correlation_id + ".json")
        path.write_text(__import__('json').dumps(result, ensure_ascii=False, indent=2, default=str))
        path.chmod(0o640)
        result["operation_evidence"] = str(path)
        with self._identity_job_lock:
            self._identity_jobs[key].update({"status": "completed", "stage": result.get("stage"),
                                             "elapsed_ms": result["elapsed_ms"], "operation_evidence": str(path)})
        db.db()["login_attempts"].update_one({"attempt_id": attempt_id, "identity_operation.correlation_id": correlation_id}, {"$set": {
            "identity_operation": {"correlation_id": correlation_id, "stage": result.get("stage"),
                                   "status": "completed", "evidence_path": str(path)}}})
        return result

    def checkpoint(self, target: str, account: str, attempt_id: str) -> dict[str, Any]:
        return self._worker.call(self._checkpoint, target, account, attempt_id, timeout=120)

    def _checkpoint(self, target: str, account: str, attempt_id: str) -> dict[str, Any]:
        from . import dell_recovery
        attempt = login.get(attempt_id) or {}
        acc = self._account(target, account)
        key = self._key(target, account)
        if (self._meta.get(key) or {}).get("attempt_id") != attempt_id:
            raise dell_recovery.RecoveryRefused("live_context_attempt_binding_missing")
        ctx, page = self._contexts.get(key), self._pages.get(key)
        if ctx is None or page is None or page.is_closed():
            raise dell_recovery.RecoveryRefused("existing_browser_context_not_alive")
        result = dell_recovery.save(attempt, acc, dell_recovery.capture(ctx), page.url)
        db.db()["login_attempts"].update_one({"attempt_id": attempt_id}, {"$set": {"recovery_checkpoint": result}})
        return result

    def recover(self, target: str, account: str, attempt_id: str) -> dict[str, Any]:
        return self._worker.call(self._recover, target, account, attempt_id, timeout=180)

    def _recover(self, target: str, account: str, attempt_id: str) -> dict[str, Any]:
        from . import dell_recovery
        from .dell_identity import navigation_allowed
        acc = self._account(target, account)
        key = self._key(target, account)
        ctx, page = self._contexts.get(key), self._pages.get(key)
        if ctx is not None and page is not None and not page.is_closed():
            # Never replace a live context, including one with no checkpoint.
            if (self._meta.get(key) or {}).get("attempt_id") != attempt_id:
                raise dell_recovery.RecoveryRefused("live_context_attempt_binding_missing")
            return {"ok": True, "context_alive": True, "original_context_reused": True,
                    "identity_verified": False, "requires_verify_identity": True}
        attempt = login.get(attempt_id) or {}
        record = dell_recovery.load(attempt, acc)
        # Restoring a fresh context is supported; switching persistent profiles
        # is not a recovery mechanism and must not silently discard state.
        if self._mode(acc) != "fresh":
            raise dell_recovery.RecoveryRefused("persistent_profile_recovery_requires_separate_validation")
        ctx, page = self._launch(acc, storage_state=record["storage_state"])
        self._meta[key]["attempt_id"] = attempt_id
        def guard(route, request):
            if request.method not in {"GET", "HEAD"} or (request.is_navigation_request() and
                    request.frame == page.main_frame and not navigation_allowed(request.url)):
                route.abort()
            else:
                route.fallback()
        page.route("**/*", guard)
        try:
            page.goto(record["url"], wait_until="domcontentloaded", timeout=45000)
        finally:
            page.unroute("**/*", guard)
        return {"ok": True, "context_alive": True, "original_context_reused": False,
                "recovered_state": True, "identity_verified": False,
                "requires_verify_identity": True}

    @staticmethod
    def _finish_identity_task(attempt: dict[str, Any], evidence_path: str) -> None:
        from . import tasks
        task_id = attempt.get("task_id")
        if not task_id:
            return
        task = tasks.get(task_id) or {}
        if task.get("status") != "completed":
            tasks.complete(task_id, status="completed",
                summary="Dell identity verified from account profile; existing session committed",
                confidence=1.0, evidence=[evidence_path],
                details={"output_reference": evidence_path, "identity_phase": "SESSION_COMMITTED",
                         "observed_behavior": "Full profile email exactly matched registered account",
                         "test_coverage": "Existing context, read-only profile navigation; no credentials or OTP submitted"},
                agent_id=attempt.get("agent_id") or "WATCH_AUTH_SESSION")
        db.tasks().update_one({"task_id": task_id}, {"$unset": {
            "blocked_reason": "", "human_kind": "", "human_wait_until": ""}})

    def _verify_and_commit(self, target: str, account: str,
                           attempt_id: str, *, correlation_id=None, progress=None) -> dict[str, Any]:
        from . import dell_identity
        acc = self._account(target, account)
        attempt = login.get(attempt_id) or {}
        if attempt.get("target") != target or attempt.get("account") != account:
            return {"ok": False, "stage": "attempt_account_mismatch"}
        expected = str(acc.get("username") or acc.get("identity_marker") or "").strip()
        if attempt.get("session") and attempt.get("state") == "AUTHENTICATED" and auth.session_active(target, account):
            if not dell_identity.valid_proof(attempt.get("identity_verification") or {}, expected, attempt_id):
                return {"ok": False, "stage": "identity_unconfirmed", "reason": "stored_strong_identity_proof_missing"}
            self._finish_identity_task(attempt, attempt.get("identity_evidence_path") or "")
            login._release_account(attempt, "session committed", authenticated=True)
            return {"ok": True, "stage": "authenticated", "identity_status": "verified",
                    "identity_phase": "SESSION_COMMITTED", "already_committed": True}
        expires = attempt.get("expires_at")
        if expires and expires.replace(tzinfo=None) <= db.utcnow().replace(tzinfo=None):
            return {"ok": False, "stage": "attempt_expired", "identity_status": "unconfirmed"}
        if attempt.get("state") in login.TERMINAL:
            return {"ok": False, "stage": "attempt_closed", "identity_status": "unconfirmed"}
        observed = self._inspect_current(target, account, attempt_id, False)
        if not observed.get("context_alive"):
            return {"ok": False, "stage": "context_lost",
                    "error": "existing_browser_context_not_alive",
                    "identity_status": "not_authenticated",
                    "context_alive": False}
        # Capture the unverified candidate before profile navigation. It is
        # encrypted separately and never exposed as an active session.
        try:
            if progress: progress("encrypted_checkpoint")
            self._checkpoint(target, account, attempt_id)
        except Exception as exc:
            self._meta.setdefault(self._key(target, account), {})["checkpoint_error"] = type(exc).__name__
        key = self._key(target, account)
        proof = dell_identity.inspect_profile(
            self._pages.get(key), expected, attempt_id,
            lambda: self._inspect_page(self._pages[key], None, acc),
            correlation_id=correlation_id, progress=progress,
            profile_url=dell_identity.PROFILE_URL if target == "www.dell.com" else None)
        status = proof.get("status") or "unconfirmed"
        marker = str(acc.get("identity_marker") or acc.get("username") or "")
        if status == "verified" and dell_identity.valid_proof(proof, expected, attempt_id):
            key = self._key(target, account)
            ctx = self._contexts.get(key)
            page = self._pages.get(key)
            trusted = str((self._meta.get(key) or {}).get("trusted_device") or "unknown")
            proof["verified_at"] = db.iso()
            config.ensure_dirs()
            import json
            directory = config.REPORTS / "evidence" / (attempt.get("task_id") or attempt_id)
            directory.mkdir(parents=True, exist_ok=True)
            evidence_path = directory / "dell-identity.json"
            evidence_path.write_text(json.dumps(proof, ensure_ascii=False, indent=2))
            evidence_path.chmod(0o640)
            evidence = (f"identity={expected}; source={proof['method']}; url={proof['url']}")
            try:
                if progress: progress("commit_verified_session")
                db.db()["login_attempts"].update_one({"attempt_id": attempt_id}, {"$set": {
                    "identity_verification": proof, "identity_phase": "IDENTITY_VERIFIED",
                    "observed_state": "AUTHENTICATED",
                    "identity_evidence_path": str(evidence_path)}})
                db.event(attempt.get("task_id"), "identity_verified", {
                    "attempt_id": attempt_id, "method": proof["method"],
                    "evidence_path": str(evidence_path)}, actor="authentication-broker")
                login.update_state(attempt_id, "AUTHENTICATED", evidence,
                                   trusted_device=trusted)
                from . import dell_recovery
                state = dell_recovery.capture(ctx)
                session = login.commit(
                    attempt_id, storage_state=state,
                    page_text=expected,
                    source="playwright_dell", trusted_device=trusted,
                    browser_profile_id=(acc.get("browser_profile_id") or
                                        self._key(target, account)))
            except Exception as exc:
                try:
                    login.mark_identity_unconfirmed(
                        attempt_id,
                        f"identity_status=confirmed_but_commit_failed; "
                        f"error={type(exc).__name__}", "unconfirmed")
                except Exception:
                    pass
                return {"ok": False, "stage": "commit_failed",
                        "error": type(exc).__name__,
                        "identity_status": "unconfirmed"}
            proof["commit"] = {"phase": "SESSION_COMMITTED", "at": db.iso()}
            evidence_path.write_text(json.dumps(proof, ensure_ascii=False, indent=2))
            self._finish_identity_task(attempt, str(evidence_path))
            # Only discard the quarantined candidate after the real session
            # and its completion have both been recorded successfully.
            try:
                from . import dell_recovery
                vault.delete(dell_recovery.handle(attempt_id))
            except Exception:
                pass
            self._meta.setdefault(key, {}).update({
                "stage": "authenticated", "url": proof.get("url"),
                "title": observed.get("title"), "trusted_device": trusted,
                "session_id": session.get("session_id"),
            })
            return {"ok": True, "stage": "authenticated",
                    "identity_status": "verified", "identity_phase": "SESSION_COMMITTED",
                    "identity_verification": proof, "evidence_path": str(evidence_path),
                    "identity_evidence": evidence,
                    "url": proof.get("url"),
                    "title": observed.get("title"),
                    "trusted_device": trusted,
                    "session": {"session_id": session.get("session_id"),
                                "expires_at": session.get("expires_at")},
                    "tasks_resumed": session.get("tasks_resumed", 0),
                    "context_alive": True}
        reason = (f"identity_status={status}; {proof.get('reason') or 'full_account_email_not_verified'}; "
                  f"url={dell_identity.safe_url(observed.get('url') or '')}; "
                  f"other_email_present={bool((observed.get('identity') or {}).get('other_email_present'))}")
        try:
            login.mark_identity_unconfirmed(attempt_id, reason, status)
        except Exception:
            pass
        return {"ok": False,
                "stage": "session_not_authenticated" if status == "session_not_authenticated" else
                         "identity_stage_failed" if proof.get("error") or proof.get("http_status") else
                         "identity_mismatch" if status == "mismatch" else "identity_unconfirmed",
                "identity_status": status, "reason": reason,
                "failing_stage": (proof.get("error") or {}).get("stage") or proof.get("failing_stage"),
                "timeout_source": (proof.get("error") or {}).get("source"),
                "target_http_status": proof.get("http_status"),
                "identity_verification": proof, "context_alive": True}

    def continue_login(self, target: str, account: str, attempt_id: str,
                       captcha_solution: str = "") -> dict[str, Any]:
        return self._worker.call(
            self._continue_login, target, account, attempt_id,
            captcha_solution, timeout=240)

    def _record_observation(self, attempt_id: str,
                            observed: dict[str, Any],
                            stored_state: str | None) -> None:
        if not attempt_id:
            return
        try:
            login.record_observation(attempt_id, observed, stored_state)
        except Exception:
            pass

    def _result_for(self, observed: dict[str, Any], stage: str,
                    **extra: Any) -> dict[str, Any]:
        return {
            "ok": False,
            "stage": stage,
            "observed_state": observed.get("observed_state"),
            "stored_state": observed.get("stored_state"),
            "state_match": observed.get("state_match"),
            "identity_status": observed.get("identity_status"),
            "url": observed.get("url"),
            "title": observed.get("title"),
            "http_status": observed.get("http_status"),
            "retry_after_seconds": observed.get("retry_after_seconds"),
            "error_code": observed.get("error_code") or "",
            "target_response": observed.get("target_response"),
            "target_access_events": observed.get("target_access_events") or [],
            "message": observed.get("message"),
            **extra,
        }

    def _unknown(self, attempt_id: str, observed: dict[str, Any],
                 reason: str) -> dict[str, Any]:
        try:
            login.mark_unknown_page_state(attempt_id, reason)
        except Exception:
            pass
        return self._result_for(observed, "unknown_page_state", reason=reason)

    def _handle_otp(self, acc: dict[str, Any], ctx, page,
                    attempt_id: str,
                    observed: dict[str, Any]) -> dict[str, Any]:
        key = self._key(acc["target"], acc["account"])
        meta = self._meta.setdefault(key, {})
        self._mark(attempt_id, "OTP_REQUIRED", "MFA page observed")
        meta["stage"] = "otp_required"
        meta["trusted_device"] = self._trusted_device(page)
        otp = self._fetch_otp(acc, attempt_id)
        if not otp.get("ok"):
            self._mark(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                       f"otp_unavailable: {otp.get('reason', '')}")
            return self._result_for(observed, "otp_unavailable",
                                    reason=otp.get("reason", ""))
        result = self._submit_otp(page, str(otp["code"]))
        if not result.get("ok"):
            self._mark(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                       f"otp_failed: {result.get('stage', '')}")
            return self._result_for(observed, "otp_failed",
                                    message=result.get("message", ""))
        try:
            login.record_credential_event(attempt_id, "otp",
                                          "playwright_dell")
        except Exception:
            pass
        return self._finish_login(acc, ctx, page, attempt_id)

    def _submit_password(self, acc: dict[str, Any], page,
                         attempt_id: str,
                         observed: dict[str, Any]) -> dict[str, Any]:
        secret = vault.get(str(acc.get("secret_handle") or "")) or {}
        password = str(secret.get("password") or "")
        if not password:
            return self._result_for(observed, "password_missing")
        try:
            page.fill("#userPwd_UserInputSecret", password)
            page.click("#btnSignIn", timeout=10_000)
            page.wait_for_timeout(6_000)
        except Exception as exc:
            # The click failed before a credential left the browser.
            return self._result_for(
                observed, "password_submit_failed",
                error=f"{type(exc).__name__}: {str(exc)[:160]}")
        try:
            login.record_credential_event(attempt_id, "password",
                                          "playwright_dell")
        except Exception:
            pass
        return {"ok": True, "stage": "password_submitted"}

    def _continue_login(self, target: str, account: str, attempt_id: str,
                        captcha_solution: str) -> dict[str, Any]:
        acc = self._account(target, account)
        stored = login.get(attempt_id) or {}
        if stored.get("state") in login.TERMINAL | {"IDENTITY_UNCONFIRMED"}:
            return {"ok": False, "stage": "identity_unconfirmed" if stored.get("state") == "IDENTITY_UNCONFIRMED" else "attempt_closed",
                    "retry_login": False, "retry_otp": False}
        if stored.get("expires_at") and stored["expires_at"].replace(tzinfo=None) <= db.utcnow().replace(tzinfo=None):
            return {"ok": False, "stage": "attempt_expired", "retry_login": False, "retry_otp": False}
        try:
            ctx, page = self._live(acc, create=False)
        except DellPlaywrightError:
            return {"ok": False, "stage": "context_lost", "context_alive": False,
                    "retry_login": False, "retry_otp": False}
        key = self._key(target, account)
        meta = self._meta.setdefault(key, {})
        stored_state = stored.get("state")
        observed = self._inspect_page(page, None, acc)
        self._record_observation(attempt_id, observed, stored_state)
        stage = observed.get("stage")

        # Never repeat a step merely because the stored state is old.  The
        # freshly observed page is authoritative.
        if stage in {"blocked_access", "rate_limited"}:
            reason = ("RATE_LIMITED: HTTP 429 "
                      f"retry_after_seconds={observed.get('retry_after_seconds') or 0}"
                      if stage == "rate_limited" else
                      f"BLOCKED_ACCESS: HTTP {observed.get('http_status')}")
            self._mark(attempt_id, "LOGIN_FAILED",
                       reason)
            return self._result_for(observed, stage, access_denied=True,
                                    retry_login=False, retry_otp=False)
        if stage == "login_flow_mismatch":
            self._mark(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                       "login_flow_mismatch: Premier page observed")
            return self._result_for(observed, "login_flow_mismatch")
        if stage == "authenticated":
            # This is the exact Overview case: do not click #btnContinue.
            return self._finish_login(acc, ctx, page, attempt_id)
        if stage == "otp_required":
            return self._handle_otp(acc, ctx, page, attempt_id, observed)
        if stage == "unknown_page_state":
            return self._unknown(
                attempt_id, observed,
                f"UNKNOWN_PAGE_STATE: url={observed.get('url')}; "
                f"stored={stored_state}; title={observed.get('title')}")
        if stage == "browser_error":
            self._mark(attempt_id, "LOGIN_FAILED",
                       f"browser_error: {observed.get('error') or 'unknown'}")
            return self._result_for(observed, "browser_error")

        if stage == "captcha_required":
            if not captcha_solution.strip():
                return self._result_for(
                    observed, "captcha_required",
                    captcha_image_path=observed.get("captcha_image_path") or
                    meta.get("captcha_path", ""))
            try:
                if page.locator("#SignInModel_EmailAddress").count():
                    page.fill("#SignInModel_EmailAddress",
                              str(acc.get("username") or ""))
                captcha_input = page.locator("input[name='ImageText']").first
                if captcha_input.count():
                    page.fill("input[name='ImageText']",
                              captcha_solution.strip())
                page.click("#btnContinue", timeout=10_000)
                page.wait_for_timeout(4_500)
            except Exception as exc:
                return self._result_for(
                    observed, "email_submit_failed",
                    error=f"{type(exc).__name__}: {str(exc)[:160]}")
            observed = self._inspect_page(page, None, acc)
            self._record_observation(attempt_id, observed, stored_state)
            stage = observed.get("stage")
        elif stage == "email_required":
            if stored.get("password_submitted_at"):
                return self._unknown(
                    attempt_id, observed,
                    "state_mismatch: password was already submitted but the "
                    "page regressed to the email step; refusing to resubmit")
            try:
                page.fill("#SignInModel_EmailAddress",
                          str(acc.get("username") or ""))
                page.click("#btnContinue", timeout=10_000)
                page.wait_for_timeout(4_500)
            except Exception as exc:
                return self._result_for(
                    observed, "email_submit_failed",
                    error=f"{type(exc).__name__}: {str(exc)[:160]}")
            observed = self._inspect_page(page, None, acc)
            self._record_observation(attempt_id, observed, stored_state)
            stage = observed.get("stage")

        if stage == "authenticated":
            return self._finish_login(acc, ctx, page, attempt_id)
        if stage == "otp_required":
            return self._handle_otp(acc, ctx, page, attempt_id, observed)
        if stage in {"blocked_access", "rate_limited"}:
            reason = ("RATE_LIMITED: HTTP 429 "
                      f"retry_after_seconds={observed.get('retry_after_seconds') or 0}"
                      if stage == "rate_limited" else
                      f"BLOCKED_ACCESS: HTTP {observed.get('http_status')}")
            self._mark(attempt_id, "LOGIN_FAILED",
                       reason)
            return self._result_for(observed, stage, access_denied=True,
                                    retry_login=False, retry_otp=False)
        if stage == "login_flow_mismatch":
            self._mark(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                       "login_flow_mismatch: Premier page observed")
            return self._result_for(observed, "login_flow_mismatch")
        if stage == "captcha_required":
            # The owner's answer was rejected; refresh the image, do not retry
            # the credential automatically.
            captcha_path = ""
            try:
                page.click("#btnrefresh", timeout=2_000)
                page.wait_for_timeout(1_500)
                captcha_path = self._capture_captcha(
                    page, self._profile_dir(acc))
            except Exception:
                pass
            self._mark(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                       "captcha_or_email_not_accepted")
            meta["captcha_path"] = captcha_path
            meta["captcha_required"] = bool(captcha_path)
            return self._result_for(
                observed, "captcha_or_email_failed",
                captcha_image_path=captcha_path,
                captcha_required=bool(captcha_path))
        if stage == "unknown_page_state":
            return self._unknown(
                attempt_id, observed,
                f"UNKNOWN_PAGE_STATE after email: url={observed.get('url')}; "
                f"stored={stored_state}")
        if stage != "password_required":
            return self._unknown(
                attempt_id, observed,
                f"state_mismatch: expected password, observed {stage}; "
                f"url={observed.get('url')}")

        if stored.get("password_submitted_at"):
            # Never submit the same password twice for one attempt.
            return self._unknown(
                attempt_id, observed,
                "state_mismatch: password already submitted for this attempt; "
                "refusing a second password submission")
        self._mark(attempt_id, "PASSWORD_REQUIRED", "password field observed")
        submitted = self._submit_password(acc, page, attempt_id, observed)
        if not submitted.get("ok"):
            return submitted
        observed = self._inspect_page(page, None, acc)
        self._record_observation(attempt_id, observed, "PASSWORD_REQUIRED")
        stage = observed.get("stage")
        if stage == "otp_required":
            return self._handle_otp(acc, ctx, page, attempt_id, observed)
        if stage == "authenticated":
            return self._finish_login(acc, ctx, page, attempt_id)
        if stage in {"blocked_access", "rate_limited"}:
            reason = ("RATE_LIMITED: HTTP 429 "
                      f"retry_after_seconds={observed.get('retry_after_seconds') or 0}"
                      if stage == "rate_limited" else
                      f"BLOCKED_ACCESS after password: HTTP {observed.get('http_status')}")
            self._mark(attempt_id, "LOGIN_FAILED",
                       reason)
            return self._result_for(observed, stage, access_denied=True,
                                    retry_login=False, retry_otp=False)
        if stage == "login_flow_mismatch":
            self._mark(attempt_id, "HUMAN_INTERACTION_REQUIRED",
                       "premier_store_selector_error, not a password verdict")
            return self._result_for(observed, "premier_store_selector_error")
        if stage == "password_required":
            # A real rejected password.  The credential was submitted, so this
            # attempt consumes quota; the normal failure policy applies.
            self._mark(attempt_id, "LOGIN_FAILED",
                       "password_rejected: password field still present")
            return self._result_for(observed, "password_failed")
        return self._unknown(
            attempt_id, observed,
            f"UNKNOWN_PAGE_STATE after password: url={observed.get('url')}; "
            f"stage={stage}; stored={stored_state}")

    def retry_otp(self, target: str, account: str,
                  attempt_id: str) -> dict[str, Any]:
        return self._worker.call(self._retry_otp, target, account, attempt_id,
                                 timeout=240)

    def _retry_otp(self, target: str, account: str,
                   attempt_id: str) -> dict[str, Any]:
        acc = self._account(target, account)
        attempt = login.get(attempt_id) or {}
        if attempt.get("state") in login.TERMINAL | {"IDENTITY_UNCONFIRMED"}:
            return {"ok": False, "stage": "otp_retry_prohibited"}
        ctx, page = self._live(acc, create=False)
        observed = self._inspect_page(page, None, acc)
        if observed.get("stage") == "authenticated":
            return self._finish_login(acc, ctx, page, attempt_id)
        if observed.get("stage") != "otp_required":
            return self._result_for(observed, "not_on_otp_step")
        otp = self._fetch_otp(acc, attempt_id)
        if not otp.get("ok"):
            return self._result_for(observed, "otp_unavailable",
                                    reason=otp.get("reason", ""))
        result = self._submit_otp(page, str(otp["code"]))
        if not result.get("ok"):
            return self._result_for(observed, "otp_failed",
                                    message=result.get("message", ""))
        try:
            login.record_credential_event(attempt_id, "otp", "playwright_dell")
        except Exception:
            pass
        return self._finish_login(acc, ctx, page, attempt_id)

    def _submit_otp(self, page, code: str) -> dict[str, Any]:
        boxes = [f"#otpBoxmfaOtpBox{n}" for n in range(1, 7)]
        try:
            for index, selector in enumerate(boxes):
                page.fill(selector, code[index] if index < len(code) else "")
                page.wait_for_timeout(300)
            page.click("#btnVerify", timeout=10_000)
            page.wait_for_timeout(8_000)
        except Exception as exc:
            return {"ok": False, "stage": "otp_submit_failed",
                    "message": f"{type(exc).__name__}: {str(exc)[:160]}"}
        body = self._page_text(page)
        low = body.lower()
        if "match" in low or "correspondance" in low or "incorrect" in low:
            return {"ok": False, "stage": "otp_rejected",
                    "message": self._short(body)}
        return {"ok": True}

    def _finish_login(self, acc: dict[str, Any], ctx, page,
                      attempt_id: str) -> dict[str, Any]:
        # Post-login onboarding from the proven Hermes flow.
        for _ in range(3):
            url = page.url.lower()
            if "addpasskey" in url:
                try:
                    link = page.get_by_role(
                        "link", name=re.compile(
                            r"(mot de passe|password|maybe later|skip|plus tard)",
                            re.I)).first
                    if link.count():
                        link.click(timeout=5_000)
                        page.wait_for_timeout(4_000)
                        continue
                except Exception:
                    pass
            if "addmobile" in url:
                try:
                    page.click("#btnSkip_AddMobilePage", timeout=5_000)
                    page.wait_for_timeout(5_000)
                    continue
                except Exception:
                    pass
            break

        # Give the post-onboarding page a moment to render the account menu.
        try:
            page.wait_for_timeout(1_500)
        except Exception:
            pass
        key = self._key(acc["target"], acc["account"])
        trusted = str((self._meta.get(key) or {}).get("trusted_device") or "")
        after = self._trusted_device(page)
        if after == "checked" or not trusted or trusted == "not_present":
            trusted = after
        elif after == "unknown" and trusted == "checked":
            pass
        self._meta.setdefault(key, {})["trusted_device"] = trusted
        # Identity is proven from the visible page or a GET-only account probe.
        # A title, URL, first name or HTTP 200 is never accepted on its own.
        import uuid
        return self._run_identity_operation(acc["target"], acc["account"],
                                            attempt_id, str(uuid.uuid4()))

    # -- OTP -------------------------------------------------------------

    def _fetch_otp(self, acc: dict[str, Any],
                   attempt_id: str) -> dict[str, Any]:
        attempt = login.get(attempt_id) or {}
        source = str(acc.get("otp_source") or acc.get("otp_mode") or "").lower()
        if source == "fixture" or attempt.get("test_mode"):
            code = login._fixture_code(acc["target"], acc["account"])
            if code:
                return {"ok": True, "code": code, "source": "fixture"}
            return {"ok": False, "reason": "fixture OTP not available"}
        mailbox_id = (attempt.get("gmail_mailbox_id") or
                      acc.get("gmail_mailbox_id") or "primary")
        mailbox = gmail_otp.get_mailbox(mailbox_id) or {}
        allow = (acc.get("gmail_allowlist") or mailbox.get("allowlist") or
                 gmail_otp.allowlist())
        hints = (acc.get("gmail_subject_hints") or
                 mailbox.get("subject_hints") or None)
        deadline = time.time() + int(config.get("BUGHUNT_OTP_WAIT_SECONDS", "90"))
        last = "no OTP"
        while time.time() < deadline:
            found = gmail_otp.fetch_code(
                since=attempt.get("created_at") or db.utcnow(),
                attempt_id=attempt_id, mailbox_id=mailbox_id,
                allow=allow, subject_hints=hints)
            if found.get("ok"):
                return {"ok": True, "code": found["code"],
                        "source": f"gmail:{mailbox_id}"}
            last = found.get("reason", "no OTP")
            time.sleep(4)
        return {"ok": False, "reason": last}

    # -- authenticated requests / status --------------------------------

    def request(self, target: str, account: str, method: str, url: str,
                headers: dict[str, str] | None = None, body: str | None = None,
                max_bytes: int = 60_000) -> dict[str, Any]:
        return self._worker.call(
            self._request, target, account, method, url, headers or {}, body,
            max_bytes, timeout=120)

    def _request(self, target: str, account: str, method: str, url: str,
                 headers: dict[str, str], body: str | None,
                 max_bytes: int) -> dict[str, Any]:
        if method.upper() not in {"GET", "HEAD"}:
            raise DellPlaywrightError("dell_request_method_not_admitted")
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or (parsed.hostname or "").lower() != "www.dell.com"
                or parsed.port not in (None, 443) or parsed.username or parsed.password):
            raise DellPlaywrightError("dell_request_outside_approved_origin")
        acc = self._account(target, account)
        key = self._key(target, account)
        ctx, page = self._live(acc)
        navigation_used = False
        if not page.url.startswith("https://"):
            page.goto(str(acc.get("login_url") or DEFAULT_LOGIN_URL),
                      wait_until="domcontentloaded", timeout=45_000)
            page.wait_for_timeout(1_000)
            navigation_used = True
        limit = max(1_000, min(int(max_bytes), MAX_TEXT_BYTES))
        try:
            result = page.evaluate(
                """async ({url, method, headers, body, limit}) => {
                    const options = {method, headers, credentials: 'include',
                                     redirect: 'manual'};
                    if (body !== null && body !== undefined) options.body = body;
                    const response = await fetch(url, options);
                    const buffer = await response.arrayBuffer();
                    const bytes = new Uint8Array(buffer).slice(0, limit);
                    const decoder = new TextDecoder('utf-8');
                    const headerMap = {};
                    response.headers.forEach((value, key) => { headerMap[key] = value; });
                    return {status: response.status, url: response.url,
                            headers: headerMap, body: decoder.decode(bytes),
                            length: buffer.byteLength};
                }""",
                {"url": url, "method": method, "headers": headers, "body": body,
                 "limit": limit},
            )
        except Exception as exc:
            raise DellPlaywrightError(
                f"request_failed: {type(exc).__name__}") from exc
        requested_url = urlsplit(url)
        response_url = urlsplit(str(result.get("url") or ""))
        expected = str(acc.get("identity_marker") or acc.get("username") or "").strip().lower()
        observed_emails = {item.lower() for item in EMAIL_RE.findall(
            str(result.get("body") or ""))}
        identity_match = bool(expected and expected in observed_emails)
        profile_path = "/myaccount/en-us/account-settings/profile"
        verified_profile_response = bool(
            method.upper() == "GET" and
            requested_url.scheme == "https" and
            requested_url.hostname == "www.dell.com" and
            requested_url.path.lower() == profile_path and
            not requested_url.query and not requested_url.fragment and
            200 <= int(result.get("status") or 0) < 300 and identity_match and
            response_url.scheme == "https" and
            response_url.hostname == "www.dell.com" and
            response_url.path.lower() == profile_path and
            not response_url.query and not response_url.fragment)
        state_writeback = {"state_persist_attempted": False,
                           "state_persisted": False}
        if verified_profile_response:
            state_writeback = self._persist_identity_verified_state(
                acc, ctx, identity_verified=True, verified_url=str(result.get("url") or ""))
        elif (200 <= int(result.get("status") or 0) < 300 and
              urlsplit(page.url).hostname == "www.dell.com" and
              401 not in {int(result.get("status") or 0)}):
            # A successful authenticated read may have rotated first-party
            # cookies.  Re-encrypt the same account-bound context; this is
            # rotation of existing session material, never a new identity.
            state_writeback = self._persist_identity_verified_state(
                acc, ctx, identity_verified=True, verified_url=page.url)
        result.update(state_writeback)
        result.update({"context_alive": True, "context_reused": not navigation_used,
                       "navigation_used": navigation_used,
                       "profile_dir": str(self._profile_dir(acc)),
                       "browser_profile_id": str(acc.get("browser_profile_id") or "")})
        result["resource_evidence"] = self._request_resource_evidence(
            target, account, key, url, method, int(result.get("status") or 0),
            str(result.get("body") or ""),
            str((result.get("headers") or {}).get("content-type") or ""),
            identity_match)
        return result

    def maintain(self, target: str, account: str) -> dict[str, Any]:
        """One bounded first-party page load in the account's live context.

        This is the Dell lifecycle renewal: the signed-in SPA rotates its DI
        session cookies while the page is active.  It never submits a form,
        credential or OTP and never opens another account's context.
        """
        return self._worker.call(self._maintain, target, account, timeout=120)

    def _maintain(self, target: str, account: str) -> dict[str, Any]:
        acc = self._account(target, account)
        ctx, page = self._live(acc)
        if not page.url.startswith("https://"):
            page.goto(str(acc.get("login_url") or DEFAULT_LOGIN_URL),
                      wait_until="domcontentloaded", timeout=45_000)
            page.wait_for_timeout(1_000)
        from . import dell_identity
        status = None
        try:
            response = page.goto(dell_identity.PROFILE_URL,
                                 wait_until="domcontentloaded", timeout=60_000)
            status = response.status if response is not None else None
            page.wait_for_timeout(4_000)
        except Exception as exc:
            return {"ok": False, "stage": "maintenance_navigation_failed",
                    "reason": type(exc).__name__,
                    "url": _safe_response_url(page.url)}
        observed = self._inspect_page(page, status, acc)
        stage = str(observed.get("stage") or "")
        if stage != "authenticated" or not dell_identity.navigation_allowed(page.url):
            return {"ok": False, "stage": stage or "maintenance_not_authenticated",
                    "url": _safe_response_url(page.url),
                    "title": str(observed.get("title") or "")[:120],
                    "http_status": status}
        writeback = self._persist_identity_verified_state(
            acc, ctx, identity_verified=True, verified_url=page.url)
        try:
            cookies = {item.get("name"): item.get("expires")
                       for item in (ctx.cookies() or [])}
        except Exception:
            cookies = {}
        return {"ok": True, "stage": "authenticated",
                "http_status": status, "url": _safe_response_url(page.url),
                "cookie_count": len(cookies),
                "di_te_sid_expires": cookies.get("di_te_sid"),
                **writeback}

    def browser_surface(self, target: str, account: str, url: str,
                        wait_ms: int = 1000) -> dict[str, Any]:
        """Render one read-only Dell account page in its Broker context.

        Unlike the generic OpenBot CDP route, this reuses the account-bound
        Dell Playwright context and never exports HTML, cookies, or raw response
        values. After exact Profile identity verification, allowlisted resource
        IDs are encrypted in the account Vault; agents receive only stable
        account-scoped HMAC references plus response structure and ownership
        correlation metadata.
        """
        raise DellPlaywrightError('authenticated_browser_not_task_metered; route_disabled')
        return self._worker.call(self._browser_surface, target, account, url,
                                 wait_ms, timeout=90)

    @staticmethod
    def _api_reference(url: str) -> dict[str, Any] | None:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() != "www.dell.com":
            return None
        path = EMAIL_RE.sub("{email}", parsed.path)
        if re.match(r"^/(?:u-[^/]+|akam(?:/|$))", path, re.I):
            # Opaque bot telemetry paths are neither account APIs nor useful
            # evidence; do not retain their per-request identifiers.
            return None
        path = re.sub(r"(?i)(?<=/)[0-9a-f]{8}-[0-9a-f-]{27,}(?=/|$)", "{id}", path)
        path = re.sub(r"(?<=/)\d{4,}(?=/|$)", "{id}", path)
        path_parts = []
        for part in path.split("/"):
            if (len(part) >= 18 and re.fullmatch(r"[A-Za-z0-9_-]+", part)
                    and re.search(r"\d", part)):
                part = "{id}"
            path_parts.append(part)
        path = "/".join(path_parts)
        return {"path": path[:500],
                "query_names": sorted({DellPlaywrightBackend._safe_json_key(k)
                                        for k, _ in parse_qsl(parsed.query,
                                                              keep_blank_values=True)})[:40]}

    @staticmethod
    def _safe_json_key(value: Any) -> str:
        key = EMAIL_RE.sub("{email}", str(value))
        if (re.fullmatch(r"[0-9a-fA-F-]{8,}", key) or
                re.fullmatch(r"\d{4,}", key) or
                not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,99}", key)):
            return "{dynamic_key}"
        if (len(key) >= 18 and re.fullmatch(r"[A-Za-z0-9_-]+", key)
                and re.search(r"\d", key)):
            return "{dynamic_key}"
        return key[:100]

    @staticmethod
    def _json_shape(value: Any, depth: int = 0) -> Any:
        if depth >= 4:
            return type(value).__name__
        if isinstance(value, dict):
            return {DellPlaywrightBackend._safe_json_key(key): DellPlaywrightBackend._json_shape(item, depth + 1)
                    for key, item in list(value.items())[:40]}
        if isinstance(value, list):
            return {"type": "array", "count": len(value),
                    "item": (DellPlaywrightBackend._json_shape(value[0], depth + 1)
                             if value else None)}
        return type(value).__name__

    @staticmethod
    def _response_identifiers(value: Any, endpoint: str) -> tuple[list[dict[str, Any]], list[Any]]:
        """Collect allowlisted identifiers in memory, without exporting values."""
        resources: list[dict[str, Any]] = []
        principal_subjects: list[Any] = []
        identity_endpoint = endpoint.rstrip("/").lower().endswith("/getusercontext")
        nodes = 0

        def safe_id(raw: Any) -> Any | None:
            if isinstance(raw, bool) or not isinstance(raw, (str, int)):
                return None
            text = str(raw).strip()
            if (not text or len(text) > 256 or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._~:+-]{0,255}", text) or
                    "@" in text or "://" in text):
                return None
            return raw

        def walk(node: Any, path: str = "", resource_context: str = "",
                 inherited_owners: list[dict[str, Any]] | None = None) -> None:
            nonlocal nodes
            nodes += 1
            if nodes > 2500 or len(resources) >= 500:
                return
            if isinstance(node, list):
                for item in node[:200]:
                    walk(item, path + "/[]", resource_context, inherited_owners)
                return
            if not isinstance(node, dict):
                return

            owners: list[dict[str, Any]] = list(inherited_owners or [])
            for key, raw in list(node.items())[:250]:
                normalized = str(key).lower()
                value_id = safe_id(raw)
                if normalized in SUBJECT_ID_FIELDS and value_id is not None:
                    safe_field = DellPlaywrightBackend._safe_json_key(key)
                    field_path = path + "/" + safe_field.replace("~", "~0").replace("/", "~1")
                    owners.append({"field": str(key)[:80], "field_path": field_path[:400],
                                   "node_path": path[:400], "value": value_id})
                    if identity_endpoint and normalized in SUBJECT_ID_FIELDS:
                        principal_subjects.append({"identifier": value_id,
                                                   "field_path": field_path[:400]})

            for key, child in list(node.items())[:250]:
                normalized = str(key).lower()
                safe_key = DellPlaywrightBackend._safe_json_key(key)
                child_path = path + "/" + safe_key.replace("~", "~0").replace("/", "~1")
                kind = RESOURCE_ID_FIELDS.get(normalized)
                if normalized == "id" and resource_context:
                    kind = resource_context
                if kind:
                    value_id = safe_id(child)
                    if value_id is not None:
                        resources.append({
                            "kind": kind, "identifier": value_id,
                            "field_path": child_path[:400],
                            "node_path": path[:400],
                            "owner_values": owners[:8],
                        })
                nested_context = RESOURCE_LIST_FIELDS.get(normalized, resource_context)
                walk(child, child_path, nested_context, owners[:8])

        walk(value)
        return resources, principal_subjects

    def _request_resource_evidence(self, target: str, account: str, key: str,
                                   url: str, method: str, status: int,
                                   body: str, content_type: str,
                                   identity_match: bool) -> dict[str, Any]:
        """Task-bound mirror of the browser_surface resource-evidence flow.

        One admitted read may carry the account's identity marker (identity
        verified) plus principal subject fields and ownership-correlated
        resource IDs in the same JSON body.  Nothing is stored unless the
        response was identity-verified, and only pseudonymous refs leave the
        Vault: the raw identifiers stay encrypted, and a pseudonym alone is
        never ownership proof.  Evidence acquisition must never fail the
        metered request itself.
        """
        evidence: dict[str, Any] = {
            "version": RESOURCE_EVIDENCE_VERSION,
            "principal_ref": None,
            "principal_subject_refs": [],
            "resource_count": 0,
            "stored_count": 0,
            "storage_status": "withheld_identity_not_verified",
            "pseudonym_is_ownership_proof": False,
        }
        try:
            if not identity_match or not (200 <= int(status or 0) < 300):
                return evidence
            if "json" not in str(content_type or "").lower():
                stripped = str(body or "").lstrip()
                if not stripped.startswith(("{", "[")):
                    evidence["storage_status"] = "body_not_json"
                    return evidence
            parsed_body = json.loads(str(body or "")[:100_000])
            path = urlsplit(url).path
            resources, principal_subjects = self._response_identifiers(
                parsed_body, path)
            principal_ref = vault.principal_ref(
                target, account,
                str(self._account(target, account).get("identity_marker") or
                    self._account(target, account).get("username") or ""))
            principal_subject_refs: set[str] = set()
            principal_subject_paths: dict[str, set[str]] = {}
            for subject in principal_subjects[:100]:
                ref = vault.subject_ref(target, account, subject["identifier"])
                if not ref:
                    continue
                principal_subject_refs.add(ref)
                principal_subject_paths.setdefault(ref, set()).add(
                    str(subject.get("field_path") or ""))
            records: list[dict[str, Any]] = []
            unique_refs: set[str] = set()
            for item in resources[:500]:
                ref = vault.resource_ref(target, account, item["kind"],
                                         item["identifier"])
                if not ref or ref in unique_refs:
                    continue
                unique_refs.add(ref)
                owner_refs: list[str] = []
                owner_evidence: list[dict[str, Any]] = []
                matched_owner: dict[str, Any] | None = None
                for owner in item.get("owner_values") or []:
                    owner_ref = vault.subject_ref(target, account,
                                                  owner.get("value"))
                    if not owner_ref:
                        continue
                    owner_refs.append(owner_ref)
                    matching_principal_paths = sorted(
                        path_ for path_ in
                        principal_subject_paths.get(owner_ref, set()) if path_)
                    owner_evidence.append({
                        "subject_ref": owner_ref,
                        "owner_field_path": owner.get("field_path"),
                        "principal_field_paths": matching_principal_paths,
                        "same_object": owner.get("node_path") == item.get("node_path"),
                    })
                    if (owner.get("node_path") == item.get("node_path") and
                            matching_principal_paths and matched_owner is None):
                        matched_owner = {
                            "subject_ref": owner_ref,
                            "owner_field_path": owner.get("field_path"),
                            "principal_field_path": matching_principal_paths[0],
                        }
                matched_owner_ref = (matched_owner or {}).get("subject_ref")
                owner_match = matched_owner is not None
                records.append({
                    "resource_ref": ref, "kind": item["kind"],
                    "identifier": item["identifier"],
                    "field_path": item["field_path"],
                    "endpoint": path, "method": str(method or "").upper(),
                    "status": int(status), "observed_at": db.iso(),
                    "principal_ref": principal_ref,
                    "principal_subject_ref": matched_owner_ref or
                    (next(iter(owner_refs), None)),
                    "owner_field_path": (matched_owner or {}).get("owner_field_path"),
                    "principal_field_path": (matched_owner or {}).get("principal_field_path"),
                    "ownership_status": (
                        "explicit_owner_reference_matches_principal_response"
                        if owner_match else "authenticated_context_only"),
                    "ownership_basis": (
                        "same_object_owner_field_matches_profile_subject_field"
                        if owner_match else "no_same_object_owner_field_match"),
                })
            stored = 0
            if records:
                stored = vault.store_resource_identifiers(
                    target, account, key, records)
            if stored and stored == len(unique_refs):
                try:
                    resource_evidence_log.record(
                        program=str(db.resolve_watch_program(target) or "dell"),
                        target=target, account=account,
                        principal_ref=principal_ref, host="www.dell.com",
                        records=records)
                except Exception:
                    # Visibility must never invalidate the protected Vault
                    # commit or hide the refs from this response.
                    pass
            evidence.update({
                "principal_ref": principal_ref,
                "principal_subject_refs": sorted(principal_subject_refs)[:40],
                "resource_refs": sorted(unique_refs)[:50],
                "resource_count": len(unique_refs),
                "stored_count": stored,
                "storage_status": ("no_resources" if not unique_refs else
                                   "stored" if stored == len(unique_refs) else
                                   "partial" if stored else "storage_failed"),
            })
        except Exception as exc:
            evidence["storage_status"] = type(exc).__name__
        return evidence

    def _browser_surface(self, target: str, account: str, url: str,
                         wait_ms: int) -> dict[str, Any]:
        from .dell_identity import navigation_allowed, safe_url

        acc = self._account(target, account)
        parsed_url = urlsplit(url)
        if not navigation_allowed(url) or parsed_url.query or parsed_url.fragment:
            raise DellPlaywrightError("navigation_outside_read_only_account_pages")
        ctx, page = self._live(acc)
        requests: list[dict[str, Any]] = []
        responses: list[dict[str, Any]] = []
        pending_identifiers: list[dict[str, Any]] = []
        pending_principal_subjects: list[Any] = []

        def on_request(req: Any) -> None:
            if req.resource_type not in {"xhr", "fetch"}:
                return
            ref = self._api_reference(req.url)
            if not ref:
                return
            content_type = (req.headers or {}).get("content-type", "")
            requests.append({"method": req.method, **ref,
                             "content_type": str(content_type)[:120],
                             "observed_at": db.iso()})

        def on_response(resp: Any) -> None:
            req = resp.request
            if req.resource_type not in {"xhr", "fetch"}:
                return
            ref = self._api_reference(resp.url)
            if not ref:
                return
            try:
                content_type = resp.header_value("content-type") or ""
            except Exception:
                content_type = ""
            row: dict[str, Any] = {"method": req.method, **ref,
                                   "status": int(resp.status),
                                   "content_type": str(content_type)[:120],
                                   "observed_at": db.iso()}
            if "json" in content_type.lower():
                try:
                    raw = resp.body()[:100_000]
                    parsed_body = json.loads(raw)
                    row["response_shape"] = self._json_shape(parsed_body)
                    identifiers, subject_ids = self._response_identifiers(
                        parsed_body, str(row.get("path") or ""))
                    if len(pending_principal_subjects) < 100:
                        pending_principal_subjects.extend(
                            {**value, "response": row}
                            for value in subject_ids[
                                :100 - len(pending_principal_subjects)])
                    for item in identifiers:
                        if len(pending_identifiers) >= 500:
                            break
                        item.update({"response": row, "endpoint": row["path"],
                                     "method": row["method"],
                                     "status": row["status"]})
                        pending_identifiers.append(item)
                except Exception:
                    row["response_shape"] = "unavailable"
            responses.append(row)

        page.on("request", on_request)
        page.on("response", on_response)
        status = None
        error = ""
        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=45_000)
            status = int(response.status) if response else None
            page.wait_for_timeout(max(0, min(int(wait_ms), 5000)))
        except Exception as exc:
            error = type(exc).__name__

        try:
            final_url = safe_url(page.url or "")
            title = config.redact(page.title() or "")[:200]
            body = (page.inner_text("body", timeout=3000) or "")[:50_000]
            html = (page.content() or "")[:200_000]
        except Exception as exc:
            final_url, title, body, html = safe_url(page.url or ""), "", "", ""
            error = error or type(exc).__name__

        expected = str(acc.get("identity_marker") or acc.get("username") or "").strip().lower()
        observed_emails = {item.lower() for item in EMAIL_RE.findall(body + "\n" + html)}
        identity_match = bool(expected and expected in observed_emails)
        low = body.lower()
        blocked = (status in (401, 403, 429) or "access denied" in low or
                   "request unsuccessful" in low and "access" in low)
        low_final_url = final_url.lower()
        login_redirect = any(marker in low_final_url for marker in
                             ("/login", "/signin", "/di/idp/", "/authorize"))
        authenticated = bool(status and 200 <= status < 300 and identity_match and
                             not blocked and not login_redirect)
        if authenticated:
            auth_observation = "identity_verified"
        elif blocked:
            auth_observation = "target_rejected_or_blocked"
        elif login_redirect:
            auth_observation = "authentication_redirect"
        else:
            auth_observation = "unconfirmed"
        state_writeback = {"state_persist_attempted": False,
                           "state_persisted": False}
        resource_evidence = {
            "version": RESOURCE_EVIDENCE_VERSION,
            "principal_ref": None,
            "principal_subject_refs": [],
            "resource_count": 0,
            "stored_count": 0,
            "storage_status": "withheld_identity_not_verified",
            "pseudonym_is_ownership_proof": False,
        }
        if authenticated:
            state_writeback = self._persist_identity_verified_state(
                acc, ctx, identity_verified=True, verified_url=page.url or "")
            principal_ref = vault.principal_ref(target, account, expected)
            principal_subject_refs: set[str] = set()
            principal_subject_paths: dict[str, set[str]] = {}
            for subject in pending_principal_subjects:
                ref = vault.subject_ref(target, account, subject["identifier"])
                if ref:
                    principal_subject_refs.add(ref)
                    principal_subject_paths.setdefault(ref, set()).add(
                        str(subject.get("field_path") or ""))
                    subject["response"].setdefault(
                        "principal_subject_refs", []).append({
                            "subject_ref": ref,
                            "field_path": subject.get("field_path"),
                        })
            records: list[dict[str, Any]] = []
            unique_refs: set[str] = set()
            for item in pending_identifiers:
                ref = vault.resource_ref(target, account, item["kind"],
                                         item["identifier"])
                if not ref or ref in unique_refs:
                    continue
                unique_refs.add(ref)
                owner_refs: list[str] = []
                owner_evidence: list[dict[str, Any]] = []
                matched_owner: dict[str, Any] | None = None
                for owner in item.get("owner_values") or []:
                    owner_ref = vault.subject_ref(target, account, owner.get("value"))
                    if owner_ref:
                        owner_refs.append(owner_ref)
                        matching_principal_paths = sorted(
                            path for path in principal_subject_paths.get(owner_ref, set())
                            if path)
                        owner_evidence.append({
                            "subject_ref": owner_ref,
                            "owner_field_path": owner.get("field_path"),
                            "principal_field_paths": matching_principal_paths,
                            "same_object": owner.get("node_path") == item.get("node_path"),
                        })
                        if (owner.get("node_path") == item.get("node_path") and
                                matching_principal_paths and matched_owner is None):
                            matched_owner = {
                                "subject_ref": owner_ref,
                                "owner_field_path": owner.get("field_path"),
                                "principal_field_path": matching_principal_paths[0],
                            }
                matched_owner_ref = (matched_owner or {}).get("subject_ref")
                owner_match = matched_owner is not None
                ownership_status = (
                    "explicit_owner_reference_matches_principal_response"
                    if owner_match else "authenticated_context_only")
                ownership_basis = (
                    "same_object_owner_field_matches_profile_subject_field"
                    if owner_match else
                    "no_same_object_owner_field_match")
                observed_at = db.iso()
                records.append({
                    "resource_ref": ref, "kind": item["kind"],
                    "identifier": item["identifier"],
                    "field_path": item["field_path"],
                    "endpoint": item["endpoint"], "method": item["method"],
                    "status": item["status"], "observed_at": observed_at,
                    "principal_ref": principal_ref,
                    "principal_subject_ref": matched_owner_ref or
                    (next(iter(owner_refs), None)),
                    "owner_field_path": (matched_owner or {}).get("owner_field_path"),
                    "principal_field_path": (matched_owner or {}).get("principal_field_path"),
                    "ownership_status": ownership_status,
                    "ownership_basis": ownership_basis,
                })
                item["response"].setdefault("resource_refs", []).append({
                    "resource_ref": ref, "kind": item["kind"],
                    "field_path": item["field_path"],
                    "principal_ref": principal_ref,
                    "owner_refs": owner_refs,
                    "owner_evidence": owner_evidence,
                    "ownership_status": ownership_status,
                    "ownership_basis": ownership_basis,
                    "pseudonym_is_ownership_proof": False,
                })
            try:
                stored = vault.store_resource_identifiers(
                    target, account, self._key(target, account), records)
                resource_evidence = {
                    "version": RESOURCE_EVIDENCE_VERSION,
                    "principal_ref": principal_ref,
                    "principal_subject_refs": sorted(principal_subject_refs)[:40],
                    "resource_count": len(unique_refs),
                    "stored_count": stored,
                    "storage_status": ("no_resources" if not unique_refs else
                                       "stored" if stored == len(unique_refs) else
                                       "partial" if stored else "storage_failed"),
                    "pseudonym_is_ownership_proof": False,
                }
                if stored and stored == len(unique_refs):
                    # Publish only pseudonymous provenance.  Raw identifiers
                    # stay encrypted in the Vault.  This is what lets the
                    # scheduler distinguish RESOURCE_NOT_OBSERVED from an
                    # ownership-verified resource without receiving secrets.
                    try:
                        resource_evidence_log.record(
                            program=str(db.resolve_watch_program(target) or "dell"),
                            target=target,
                            account=account,
                            principal_ref=principal_ref,
                            host="www.dell.com",
                            records=records,
                        )
                    except Exception:
                        # Visibility must never invalidate the protected Vault
                        # commit or hide the refs from this capture.
                        pass
                if stored != len(unique_refs):
                    for response_row in responses:
                        response_row.pop("resource_refs", None)
            except Exception as exc:
                resource_evidence["storage_status"] = type(exc).__name__
                for response_row in responses:
                    response_row.pop("resource_refs", None)
        lock = db.auth_login_locks().find_one(
            {"target": target, "account": account}) or {}
        if not lock.get("active_attempt_id"):
            # These Dell accounts are committed sessions, and their state is
            # encrypted in Vault. Release the temporary restored context after
            # this read-only surface capture to keep renderer memory bounded.
            self._close_ctx(acc)
        return {
            "status": status,
            "final_url": final_url,
            "title": title,
            "identity_match": identity_match,
            "authenticated": authenticated,
            "auth_observation": auth_observation,
            "blocked": blocked,
            "error": error,
            **state_writeback,
            "resource_evidence": resource_evidence,
            "requests": requests[:200],
            "responses": responses[:200],
            "request_count": len(requests),
            "api_request_count": len(requests),
            "browser": "Playwright-Dell",
        }

    def status(self, target: str, account: str) -> dict[str, Any]:
        return self._worker.call(self._status, target, account, timeout=30)

    def _status(self, target: str, account: str) -> dict[str, Any]:
        acc = self._account(target, account)
        key = self._key(target, account)
        ctx = self._contexts.get(key)
        page = self._pages.get(key)
        meta = dict(self._meta.get(key) or {})
        alive = bool(ctx is not None and page is not None and not page.is_closed())
        if not alive:
            return {
                "context_alive": False,
                "url": "",
                "title": "",
                "stage": "context_lost",
                "observed_state": None,
                "identity_status": "not_authenticated",
                "auth_required": True,
                "captcha_required": bool(meta.get("captcha_required")),
                "captcha_image_path": meta.get("captcha_path", ""),
                "trusted_device": meta.get("trusted_device", "unknown"),
                "profile_dir": meta.get("profile_dir",
                                        str(self._profile_dir(acc))),
                "profile_mode": meta.get("profile_mode", self._mode(acc)),
                "http_status": meta.get("http_status"),
                "browser": meta.get("browser", ""),
            }
        # The observed page is authoritative; meta.get("stage") may be stale
        # (for example, "otp_required" after the browser reached Overview).
        observed = self._inspect_page(page, None, acc)
        observed.update({
            "context_alive": True,
            "captcha_required": bool(observed.get("captcha_required") or
                                     meta.get("captcha_required")),
            "captcha_image_path": (observed.get("captcha_image_path") or
                                   meta.get("captcha_path", "")),
            "trusted_device": meta.get("trusted_device", "unknown"),
            "profile_dir": meta.get("profile_dir", str(self._profile_dir(acc))),
            "profile_mode": meta.get("profile_mode", self._mode(acc)),
            "browser": meta.get("browser", ""),
        })
        observed["identity_status"] = self._identity_status(observed)
        observed["auth_required"] = observed.get("stage") in {
            "email_required", "password_required", "captcha_required",
            "otp_required", "context_lost"}
        return observed

    def captcha_path(self, target: str, account: str) -> str:
        return str((self._meta.get(self._key(target, account)) or {}).get(
            "captcha_path") or "")

    def close(self, target: str, account: str) -> dict[str, Any]:
        return self._worker.call(self._close, target, account, timeout=60)

    def _close(self, target: str, account: str) -> dict[str, Any]:
        acc = self._account(target, account)
        self._close_ctx(acc)
        return {"ok": True, "closed": True}

    def shutdown(self) -> None:
        try:
            self._worker.call(self._shutdown, timeout=60)
        finally:
            self._worker.stop()

    def _shutdown(self) -> None:
        # Future controlled shutdowns retain unfinished, bound attempts before
        # closing their contexts. A failed checkpoint never becomes a session.
        for key, meta in list(self._meta.items()):
            attempt_id = meta.get("attempt_id")
            attempt = login.get(attempt_id) if attempt_id else None
            if attempt and attempt.get("state") not in login.TERMINAL:
                try:
                    self._checkpoint(attempt["target"], attempt["account"], attempt_id)
                except Exception as exc:
                    meta["checkpoint_error"] = type(exc).__name__
        for acc in list(self._contexts.values()):
            try:
                acc.close()
            except Exception:
                pass
        self._contexts.clear()
        self._pages.clear()
        if self._browser is not None:
            try:
                self._browser.close()
            except Exception:
                pass
            self._browser = None


_BACKEND: DellPlaywrightBackend | None = None
_BACKEND_LOCK = threading.Lock()


def backend() -> DellPlaywrightBackend:
    global _BACKEND
    with _BACKEND_LOCK:
        if _BACKEND is None:
            _BACKEND = DellPlaywrightBackend()
        return _BACKEND


def close_if_started(target: str, account: str) -> None:
    """Close one account's live context without starting a new backend."""
    with _BACKEND_LOCK:
        current = _BACKEND
    if current is not None:
        try:
            current.close(target, account)
        except Exception:
            pass


def shutdown() -> None:
    """Stop the optional backend if it was started; used on broker shutdown."""
    global _BACKEND
    with _BACKEND_LOCK:
        current, _BACKEND = _BACKEND, None
    if current is not None:
        current.shutdown()
