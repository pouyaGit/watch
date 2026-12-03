"""Bridge to the *running* OpenBot browser over its local DevTools endpoint.

This is deliberately not a second browser runtime.  The broker connects to the
OpenBot/Electron browser that already owns the tabs and the persistent profile,
reads its runtime snapshot, and answers OpenBot's secure secret card through the
renderer IPC.  The password/OTP never enters a model context and never appears
in a log.

Architecture note (verified against the installed OpenBot 0.59.0 runtime):
agent web tabs are real Chromium webContents of the one Electron app and are
listed on the DevTools endpoint (``/json/list``) as ordinary ``page`` targets.
They use OpenBot's persistent ``persist:openbot-browser*`` session partitions,
which are *separate* CDP browser contexts from the ``openbot-app://`` UI
windows.  Playwright's ``connect_over_cdp`` only reliably exposes the default
context's pages, so the tab pages the agent opens stay invisible to
``browser.contexts[*].pages`` — the original production defect.  Every
page-observation and cookie operation here therefore goes through the raw CDP
target list and a per-target CDP session, which is partition-exact by
construction: cookies read (or cleared) through a tab's own session belong to
that tab's OpenBot session and to nothing else.

The DevTools endpoint listens on 127.0.0.1 only.  `cdp_available()` fails
closed: if the endpoint is absent, the agent-driven login reports a clear
blocker and the broker never launches a browser of its own.
"""
from __future__ import annotations

import os

import json
import os
import re
import time
from contextlib import contextmanager
from typing import Any, Iterator
from urllib.parse import urlparse

from . import config

CDP_URL = os.environ.get("BUGHUNT_OPENBOT_CDP", "http://127.0.0.1:9223")
APP_URL_PREFIX = "openbot-app://app/index.html"
_APP_SCHEME = "openbot-app://"


def _httpx_get_json(url: str, timeout: float = 3.0) -> Any:
    import urllib.request

    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def cdp_available() -> bool:
    try:
        data = _httpx_get_json(CDP_URL + "/json/version")
        return bool(data.get("webSocketDebuggerUrl"))
    except Exception:
        return False


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return config.redact(value)[:400]
    return value


@contextmanager
def _connected() -> Iterator[Any]:
    from playwright.sync_api import sync_playwright

    pw = sync_playwright().start()
    browser = None
    try:
        browser = pw.chromium.connect_over_cdp(CDP_URL)
        yield browser
    finally:
        # Never call browser.close(): it can close contexts of the live app.
        # Stopping Playwright only drops this client connection.
        try:
            pw.stop()
        except Exception:
            pass


def _app_page(browser: Any) -> Any | None:
    for context in browser.contexts:
        for page in context.pages:
            if page.url.startswith(APP_URL_PREFIX):
                return page
    return None


def _context(browser: Any) -> Any:
    if not browser.contexts:
        raise RuntimeError("OpenBot browser has no context")
    return browser.contexts[0]


# ---------------------------------------------------------------------------
# Raw CDP target access.
#
# Agent tabs live in their own CDP browser contexts (the OpenBot session
# partitions) which Playwright does not surface, so page observation anchors
# on the DevTools target list and per-target CDP sessions instead.
# ---------------------------------------------------------------------------

class _CDPError(RuntimeError):
    pass


class _TargetSession:
    """A raw CDP session to one page target.

    Every domain call (Runtime, Network, Storage) operates inside the target's
    own browser context — the OpenBot partition that tab belongs to.
    """

    def __init__(self, target: dict[str, Any]):
        self._ws_url = target.get("webSocketDebuggerUrl") or ""
        if not self._ws_url:
            raise _CDPError("cdp_target_without_socket")
        self._ws: Any = None
        self._seq = 0

    def __enter__(self) -> "_TargetSession":
        import time
        from websockets.sync.client import connect

        last = None
        for attempt in range(3):
            try:
                self._ws = connect(self._ws_url, max_size=None,
                                   open_timeout=5, close_timeout=3)
                return self
            except Exception as exc:
                last = exc
                if attempt < 2:
                    time.sleep(0.25)
        raise _CDPError("cdp_target_connect_failed") from last

    def __exit__(self, *exc: Any) -> bool:
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass
            self._ws = None
        return False

    def send(self, method: str, params: dict[str, Any] | None = None,
             timeout: float = 15.0) -> dict[str, Any]:
        if self._ws is None:
            raise _CDPError("cdp_session_not_open")
        self._seq += 1
        mid = self._seq
        self._ws.send(json.dumps({"id": mid, "method": method,
                                  "params": params or {}}))
        while True:
            try:
                frame = json.loads(self._ws.recv(timeout=timeout))
            except TimeoutError as exc:
                raise _CDPError("cdp_target_unresponsive") from exc
            if not isinstance(frame, dict) or frame.get("id") != mid:
                continue  # domain event; not the answer
            if "error" in frame:
                raise _CDPError("cdp_call_failed")
            return frame.get("result") or {}

    def evaluate_json(self, expression: str) -> Any:
        result = self.send("Runtime.evaluate", {
            "expression": expression, "returnByValue": True,
            "awaitPromise": False})
        return (result.get("result") or {}).get("value")

    def cookies(self) -> list[dict[str, Any]]:
        return self.send("Network.getAllCookies").get("cookies") or []

    def delete_cookie(self, cookie: dict[str, Any]) -> None:
        self.send("Network.deleteCookies", {
            "name": cookie.get("name", ""),
            "domain": cookie.get("domain", ""),
            "path": cookie.get("path") or "/",
        })

    def clear_origin(self, host: str) -> None:
        for scheme in ("https", "http"):
            self.send("Storage.clearDataForOrigin", {
                "origin": f"{scheme}://{host}",
                "storageTypes": ("cookies,local_storage,indexeddb,"
                                 "cache_storage,service_workers"),
            })


def _page_targets(host: str | None = None) -> list[dict[str, Any]]:
    """Live web page targets; ``openbot-app://`` UI windows are never tabs."""
    targets = _httpx_get_json(CDP_URL + "/json/list", timeout=5.0)
    if not isinstance(targets, list):
        raise _CDPError("cdp_target_list_invalid")
    out = []
    for target in targets:
        if not isinstance(target, dict) or target.get("type") != "page":
            continue
        url = target.get("url") or ""
        if url.startswith(_APP_SCHEME):
            continue
        if host and (urlparse(url).hostname or "").lower() != host:
            continue
        out.append(target)
    return out


def _page_state(session: _TargetSession) -> dict[str, Any]:
    """Read the live page URL/title/body text through its own CDP session."""
    value = session.evaluate_json(
        "JSON.stringify({"
        "url: location.href, "
        "title: document.title || '', "
        "text: (document.body && document.body.innerText) || ''})")
    if isinstance(value, str):
        try:
            state = json.loads(value)
        except json.JSONDecodeError:
            state = None
        if isinstance(state, dict):
            return state
    raise _CDPError("cdp_page_state_unreadable")


def _origin_ok(parsed: Any) -> bool:
    return (parsed.scheme == "https" and parsed.port in (None, 443) and
            parsed.username is None and parsed.password is None)


def _portal_host() -> str:
    """The one approved DigiCert account-portal host."""
    from . import auth_material

    return auth_material.DIGICERT_PORTAL


def _application_host() -> str:
    """The one approved DigiCert application host."""
    from . import auth_material

    return auth_material.DIGICERT_APPLICATION


# ---------------------------------------------------------------------------
# Renderer-bridge helpers (OpenBot's own registry of tabs/profiles).
# ---------------------------------------------------------------------------

def _app_eval(expression: str, arg: Any = None) -> Any:
    with _connected() as browser:
        app = _app_page(browser)
        if app is None:
            raise RuntimeError("OpenBot app renderer is not reachable over CDP")
        return app.evaluate(expression, arg)


def browser_tabs() -> list[dict[str, Any]]:
    try:
        value = _app_eval("async ()=>{ return await window.openbot.browser.listTabs(); }")
    except Exception:
        return []
    if isinstance(value, dict):
        value = value.get("tabs") or []
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _registry_rows_on_host(host: str) -> list[dict[str, Any]]:
    rows = []
    for tab in browser_tabs():
        try:
            if (urlparse(tab.get("url") or "").hostname or "").lower() == host:
                rows.append(tab)
        except Exception:
            continue
    return rows


def close_tab(tab_id: str) -> bool:
    if not tab_id:
        return False
    try:
        _app_eval("async (id)=>{ await window.openbot.browser.close(id); return true; }",
                  tab_id)
        return True
    except Exception:
        return False


def close_tabs_for_host(host: str) -> int:
    host = (host or "").lower()
    closed = 0
    for tab in browser_tabs():
        url = tab.get("url") or ""
        try:
            if urlparse(url).hostname == host:
                if close_tab(tab.get("id") or tab.get("tabId") or ""):
                    closed += 1
        except Exception:
            continue
    return closed


def _wait_for_page_target(host: str, timeout_s: float = 10.0) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            targets = _page_targets(host)
        except Exception:
            targets = []
        if targets:
            return targets[0]
        time.sleep(0.5)
    return None


def _open_temp_tab(url: str) -> dict[str, Any]:
    """Open a dock tab through OpenBot's own bridge (shared partition)."""
    row = _app_eval(
        "async (u) => { const tab = await window.openbot.browser.open({ url: u });"
        " return tab && tab.id ? { id: tab.id, url: tab.url } : null; }",
        url)
    if not isinstance(row, dict) or not row.get("id"):
        raise RuntimeError("cdp_temp_tab_open_failed")
    return row


# ---------------------------------------------------------------------------
# Observation surface.
# ---------------------------------------------------------------------------

def tabs() -> list[dict[str, Any]]:
    try:
        targets = _page_targets()
    except Exception:
        return []
    out = []
    for target in targets:
        url = target.get("url") or ""
        out.append({"title": _redact(target.get("title") or ""),
                    "url": _redact(url)})
    return out


def runtime_snapshot() -> dict[str, Any]:
    with _connected() as browser:
        app = _app_page(browser)
        if app is None:
            raise RuntimeError("OpenBot app renderer is not reachable over CDP")
        value = app.evaluate(
            "async () => await window.openbot.agent.getRuntimeSnapshot()")
        if not isinstance(value, dict):
            raise RuntimeError("OpenBot returned an invalid runtime snapshot")
        return value


def pending_takeovers() -> list[dict[str, Any]]:
    snapshot = runtime_snapshot()
    rows = snapshot.get("pendingBrowserTakeovers") or []
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        secret = row.get("secret") or {}
        if not secret:
            continue
        out.append({
            "request_id": row.get("requestId"),
            "agent_id": row.get("agentId"),
            "tab_id": row.get("tabId"),
            "thread_id": row.get("threadId"),
            "turn_id": row.get("turnId"),
            "method": secret.get("method"),
            "origin": secret.get("origin"),
            "digits": secret.get("digits"),
            "requires_reload": bool(secret.get("requiresReload")),
            "takeover_reason": row.get("reason"),
        })
    return out


def respond_secret(request_id: str, agent_id: str, secret: str,
                   decision: str = "submit") -> dict[str, Any]:
    """Answer OpenBot's secure card.  Returns only the outcome, never the secret."""
    if decision not in ("submit", "cancel", "takeover"):
        raise ValueError("invalid decision")
    if decision == "submit" and (not secret or len(secret) > 4096):
        raise ValueError("invalid secret")
    with _connected() as browser:
        app = _app_page(browser)
        if app is None:
            raise RuntimeError("OpenBot app renderer is not reachable over CDP")
        payload = {
            "requestId": request_id,
            "agentId": agent_id,
            "decision": decision,
        }
        if decision == "submit":
            payload["secret"] = secret
        app.evaluate(
            "async (p) => { await window.openbot.agent.respondToBrowserSecret(p); return true; }",
            payload,
        )
    return {"ok": True, "decision": decision}


def respond_takeover(request_id: str, agent_id: str, decision: str) -> dict[str, Any]:
    if decision not in ("takeover", "cancel"):
        raise ValueError("invalid decision")
    with _connected() as browser:
        app = _app_page(browser)
        if app is None:
            raise RuntimeError("OpenBot app renderer is not reachable over CDP")
        app.evaluate(
            "async (p) => { await window.openbot.agent.respondToBrowserTakeover(p); return true; }",
            {"requestId": request_id, "agentId": agent_id, "decision": decision},
        )
    return {"ok": True, "decision": decision}


def _cookie_domain_matches(domain: str, host: str) -> bool:
    domain = (domain or "").lstrip(".").lower()
    host = (host or "").lower()
    return host == domain or host.endswith("." + domain)


def _all_cookies(host: str) -> list[dict[str, Any]]:
    """Cookies of the OpenBot session partition that hosts a live tab on `host`.

    Reads through a matching tab's own CDP session, so the values always come
    from the exact partition the observed page uses.  With no tab on the host
    there is no reachable partition and the answer is [] — a foreign partition
    is never consulted.
    """
    for target in _page_targets(host):
        try:
            with _TargetSession(target) as session:
                return session.cookies()
        except _CDPError:
            continue
    return []


def _normalise_cookie(cookie: dict[str, Any]) -> dict[str, Any]:
    same_site = cookie.get("sameSite")
    if same_site not in ("Strict", "Lax", "None"):
        same_site = "Lax"
    expires = cookie.get("expires")
    return {
        "name": cookie.get("name", ""),
        "value": cookie.get("value", ""),
        "domain": cookie.get("domain", ""),
        "path": cookie.get("path", "/"),
        "expires": float(expires) if expires is not None and float(expires) >= 0 else -1,
        "httpOnly": bool(cookie.get("httpOnly")),
        "secure": bool(cookie.get("secure")),
        "sameSite": same_site,
    }


def cookies_for(host: str) -> list[dict[str, Any]]:
    try:
        raw = _all_cookies((host or "").lower())
    except Exception:
        return []
    return [_normalise_cookie(c) for c in raw
            if _cookie_domain_matches(c.get("domain", ""), host)]


def storage_state_for(host: str, allowed_hosts: list[str] | None = None) -> dict[str, Any]:
    """Export the live OpenBot cookies for one scope as a Playwright state.

    The cookies come from the tab partition of `host` (see `_all_cookies`);
    localStorage is already persisted by the OpenBot profile, and the broker's
    HTTP proxy needs only cookies.
    """
    raw = _all_cookies((host or "").lower())
    allowed = [h.lower().lstrip(".") for h in (allowed_hosts or []) if h]

    def allowed_host(domain: str) -> bool:
        domain = (domain or "").lower()
        if _cookie_domain_matches(domain, host):
            return True
        return any(_cookie_domain_matches(domain, item) for item in allowed)

    cookies = [_normalise_cookie(c) for c in raw
               if allowed_host(c.get("domain", ""))]
    return {"cookies": cookies, "origins": []}


def _bound_tab_binding(host: str, owner_agent_id: str | None,
                       live_url: str) -> dict[str, Any]:
    """Cross-check the live CDP target against OpenBot's own tab registry.

    The registry is what OpenBot itself reports as an open tab (and who owns
    it).  Requiring exactly one registry row on the host whose URL equals the
    live page binds the observation to the tab the authorized agent opened and
    fails closed when the two views disagree.
    """
    rows = _registry_rows_on_host(host)
    if len(rows) != 1:
        raise RuntimeError("AUTH_PORTAL_PAGE_AMBIGUOUS_OR_ABSENT")
    row = rows[0]
    # Compare at the scope the commit path uses (host + path): the exact same
    # page, independent of fragment or query noise.
    def _scope(value: str) -> tuple[str, str]:
        parsed = urlparse(value or "")
        return ((parsed.hostname or "").lower(), (parsed.path or "/").lower())

    if _scope(row.get("url") or "") != _scope(live_url):
        raise RuntimeError("AUTH_PORTAL_PAGE_CHANGED_REOBSERVE")
    if owner_agent_id and (row.get("ownerAgentId") or None) != owner_agent_id:
        raise PortalObservationError("AUTH_PORTAL_TAB_OWNER_MISMATCH", "registry_binding", {
            "registry_id": row.get("id"), "owner_agent_id": row.get("ownerAgentId"),
            "owner_thread_id": row.get("ownerThreadId"), "expected_owner_agent_id": owner_agent_id})
    return {"registry_id": row.get("id"),
            "owner_agent_id": row.get("ownerAgentId"),
            "owner_thread_id": row.get("ownerThreadId")}


# Specific authentication/MFA failure text.  These are the only page strings
# that may turn a completed credential/OTP submission into a login failure.
_AUTH_REJECT_MARKERS = (
    "invalid email or password", "invalid username or password",
    "incorrect email or password", "incorrect password", "wrong password",
    "password is incorrect", "password incorrect", "invalid credentials",
    "authentication failed", "login failed", "sign-in failed",
    "invalid verification code", "incorrect verification code",
    "verification code is incorrect", "verification code is invalid",
    "the code you entered is incorrect", "the code you entered is invalid",
    "invalid code", "code is invalid", "code has expired",
    "verification code has expired", "too many failed attempts",
    "too many attempts", "account is locked", "account has been locked",
    "your account has been locked", "user_not_valid", "authorization_error",
)
_BLOCKED_PAGE_MARKERS = (
    "link your account", "service is not available", "access denied",
    "your access is denied", "request access",
)
_LOGIN_CHROME_MARKERS = (
    "forgot password", "reset password", "create an account",
    "create account", "enter your password", "continue with email",
    "sign in to your account", "log in to your account",
    "enter the code", "we sent a code", "check your email for",
    "verify your identity", "two-factor authentication", "2-step verification",
)


def _visible_auth_fields(session: _TargetSession) -> dict[str, bool]:
    """Detect a still-present password/OTP prompt without reading its value.

    This is structural state, not UI identity.  Hidden login markup left in an
    SPA after authentication must not count, so only rendered fields are used.
    """
    value = session.evaluate_json(
        "JSON.stringify((()=>{"
        "const vis=e=>!!(e&&(e.offsetWidth||e.offsetHeight||e.getClientRects().length));"
        "const inputs=[...document.querySelectorAll('input')];"
        "return {"
        "password:inputs.some(e=>vis(e)&&String(e.type||'').toLowerCase()==='password'),"
        "otp:inputs.some(e=>vis(e)&&("
        "(String(e.autocomplete||'').toLowerCase()==='one-time-code')||"
        "/otp|one[-_ ]?time|verification[-_ ]?code|passcode|security[-_ ]?code|auth[-_ ]?code/i.test("
        "String(e.name||'')+' '+String(e.id||'')+' '+String(e.placeholder||''))))};"
        "})())")
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return {"password": bool(parsed.get("password")),
                    "otp": bool(parsed.get("otp"))}
    raise _CDPError("cdp_page_auth_fields_unreadable")


def _page_auth_classification(text: str, parsed: Any,
                              login_url: str | None) -> tuple[str | None, bool]:
    """Return (terminal code, still_on_login_form) for a post-login page.

    No expected email/username is compared.  Authentication completion is
    structural: an observed post-login page on the exact origin, with no
    password/OTP prompt, no explicit credential/MFA rejection and no login
    chrome.  A public login page or error page is therefore never accepted.
    """
    low = (text or "").lower()
    if any(marker in low for marker in _AUTH_REJECT_MARKERS):
        if any(marker in low for marker in (
                "verification code", "code is invalid", "code has expired",
                "the code you entered", "invalid code", "too many attempts",
                "too many failed attempts")):
            return "AUTH_FINALIZE_MFA_REJECTED", False
        return "AUTH_FINALIZE_CREDENTIAL_REJECTED", False
    if any(marker in low for marker in _BLOCKED_PAGE_MARKERS):
        return "AUTH_FINALIZE_BLOCKED_PAGE", False
    path = (parsed.path or "/").lower()
    login_path = (urlparse(login_url or "").path or "/").lower()
    loginish = any(part in path for part in (
        "/login", "/signin", "/sign-in", "/auth/login", "/imauth/",
        "/session/new", "/account/login"))
    if path in {"/login", "/signin", "/sign-in", "/auth/login"}:
        loginish = True
    if login_path not in {"", "/"} and path == login_path and any(
            part in login_path for part in ("login", "signin", "sign-in", "auth")):
        loginish = True
    if loginish or any(marker in low for marker in _LOGIN_CHROME_MARKERS):
        return None, True
    return None, False


def authenticated_snapshot(host: str, owner_agent_id: str | None,
                           profile_id: str, login_url: str | None = None) -> dict[str, Any]:
    """Read the bound post-login tab for a generic OpenBot login workflow.

    Only the exact target host, the owning Agent's registry tab and that tab's
    named Browser Profile are read.  Page text is used solely for failure/login
    chrome classification; it is never compared with the configured account or
    returned to a caller.
    """
    host = (host or "").lower()
    if not host:
        raise RuntimeError("AUTH_FINALIZE_ORIGIN_MISSING")
    targets = _page_targets(host)
    if len(targets) != 1:
        raise RuntimeError("AUTH_FINALIZE_PAGE_AMBIGUOUS_OR_ABSENT")
    try:
        with _TargetSession(targets[0]) as session:
            page = _page_state(session)
            parsed = urlparse(page.get("url") or "")
            if not _origin_ok(parsed) or (parsed.hostname or "").lower() != host:
                raise RuntimeError("AUTH_FINALIZE_ORIGIN_MISMATCH")
            fields = _visible_auth_fields(session)
            code, login_form = _page_auth_classification(
                page.get("text") or "", parsed, login_url)
            if code:
                raise RuntimeError(code)
            if fields.get("password") or fields.get("otp") or login_form:
                raise RuntimeError("AUTH_FINALIZE_PENDING")
            binding = _bound_tab_binding(host, owner_agent_id, page.get("url") or "")
            if profile_id:
                _verify_tab_profile(binding["registry_id"], owner_agent_id, profile_id)
            raw = session.cookies()
    except _CDPError:
        raise RuntimeError("AUTH_FINALIZE_PAGE_UNAVAILABLE") from None
    cookies = [_normalise_cookie(c) for c in raw
               if _cookie_domain_matches(c.get("domain", ""), host)]
    return {"scope_url": f"{parsed.scheme}://{host}{parsed.path or '/'}",
            "state": {"cookies": cookies, "origins": []},
            "tab": binding,
            "page": {"has_password_field": False, "has_otp_field": False,
                     "login_chrome": False},
            "cookie_metadata": [{k: c.get(k) for k in
                ("name", "domain", "path", "expires", "httpOnly", "secure")}
                for c in raw]}


def application_snapshot(host: str, login_host: str, marker: str | None,
                         owner_agent_id: str | None = None,
                         profile_id: str | None = None) -> dict[str, Any]:
    """Read an already-open application page; never navigate or return to an agent.

    Authentication is established by the configured account and the successful
    credential/OTP flow.  The page is not required to render an email, username
    or profile menu.  Page text is used only to reject login/error/entitlement
    pages, and cookie values stay inside the Broker.
    """
    host = (host or "").lower()
    if host != _application_host():
        raise RuntimeError("AUTH_APPLICATION_ORIGIN_NOT_APPROVED")
    targets = _page_targets(host)
    if len(targets) != 1:
        raise RuntimeError("AUTH_APPLICATION_PAGE_AMBIGUOUS_OR_ABSENT")
    try:
        with _TargetSession(targets[0]) as session:
            page = _page_state(session)
            parsed = urlparse(page.get("url") or "")
            if not _origin_ok(parsed) or (parsed.hostname or "").lower() != host:
                raise RuntimeError("AUTH_APPLICATION_ORIGIN_NOT_APPROVED")
            fields = _visible_auth_fields(session)
            code, login_form = _page_auth_classification(
                page.get("text") or "", parsed, login_host)
            if code:
                raise RuntimeError("AUTH_APPLICATION_LOGIN_OR_ENTITLEMENT_BLOCKED")
            if fields.get("password") or fields.get("otp") or login_form:
                raise RuntimeError("AUTH_APPLICATION_FINALIZE_PENDING")
            if owner_agent_id:
                binding = _bound_tab_binding(host, owner_agent_id, page.get("url") or "")
                if profile_id:
                    _verify_tab_profile(binding["registry_id"], owner_agent_id, profile_id)
            else:
                binding = {"registry_id": None, "owner_agent_id": None,
                           "owner_thread_id": None}
            raw = session.cookies()
    except _CDPError:
        raise RuntimeError("AUTH_APPLICATION_PAGE_AMBIGUOUS_OR_ABSENT") from None
    cookies = [_normalise_cookie(c) for c in raw if
               _cookie_domain_matches(c.get("domain", ""), host) or
               _cookie_domain_matches(c.get("domain", ""), login_host)]
    return {"scope_url": f"{parsed.scheme}://{host}{parsed.path or '/'}",
            "state": {"cookies": cookies, "origins": []},
            "tab": binding}


_PORTAL_PREAUTH_PATHS = (
    "/app/account/setup-license", "/app/account/setup-user",
    "/app/account/enrollment", "/app/account/create-user-account",
    "/app/account/verify", "/app/account/certificate-pickup",
    "/app/account/login", "/app/account/agreement",
    "/app/account/samlverificationerror",
    "/app/account/clientauthloginverificationerror",
    "/app/account/accountexpirederror",
)


class PortalObservationError(RuntimeError):
    """Fixed error code and allowlisted metadata; never raw CDP errors or text."""
    def __init__(self, code: str, stage: str, metadata: dict):
        super().__init__(code)
        self.diagnostic = {"code": code, "stage": stage, **metadata}


def portal_snapshot(host: str, marker: str | None,
                    owner_agent_id: str | None = None,
                    profile_id: str | None = None) -> dict[str, Any]:
    """Read an already-open account-portal page; never navigate.

    The page must be an authenticated ``/app/account/...`` page on the exact
    portal host, open as a live CDP target of the running OpenBot, and bound to
    OpenBot's own tab registry (optionally to the owning agent and Browser
    Profile).  It is not required to display the account email, username or an
    account menu: the configured account and successful credential/OTP flow
    establish which account is being authenticated.  Login/error pages are
    rejected structurally.  Cookie values and page text stay inside the Broker.
    """
    host = (host or "").lower()
    if host != _portal_host():
        raise RuntimeError("AUTH_PORTAL_ORIGIN_NOT_APPROVED")
    stage = "target_lookup"
    metadata = {"expected_owner_agent_id": owner_agent_id}
    try:
        targets = _page_targets(host)
    except Exception:
        raise PortalObservationError("AUTH_PORTAL_TARGET_LOOKUP_FAILED", stage, metadata) from None
    if len(targets) != 1:
        raise PortalObservationError("AUTH_PORTAL_PAGE_AMBIGUOUS_OR_ABSENT", stage, {**metadata, "target_count": len(targets)})
    metadata["target_id"] = targets[0].get("id")
    stage = "cdp_attachment"
    try:
        with _TargetSession(targets[0]) as session:
            stage = "page_read"
            page = _page_state(session)
            stage = "route_verification"
            parsed = urlparse(page.get("url") or "")
            if not _origin_ok(parsed) or parsed.hostname != host:
                raise RuntimeError("AUTH_PORTAL_ORIGIN_NOT_APPROVED")
            path = (parsed.path or "/").lower()
            if (not path.startswith("/app/account/") or
                    path.startswith("/app/account/ui-api/") or
                    path.startswith("/app/account/api/") or
                    path.startswith("/app/imauth/") or
                    any(path == item or path.startswith(item + "/")
                        for item in _PORTAL_PREAUTH_PATHS)):
                raise RuntimeError("AUTH_PORTAL_ROUTE_NOT_ACCOUNT_PORTAL")
            stage = "completion_verification"
            text = (page.get("text") or "").lower()
            fields = _visible_auth_fields(session)
            code, login_form = _page_auth_classification(
                page.get("text") or "", parsed, None)
            metadata.update({"page_text_length": len(text),
                             "has_password_field": bool(fields.get("password")),
                             "has_otp_field": bool(fields.get("otp")),
                             "login_chrome": bool(login_form)})
            if code == "AUTH_FINALIZE_CREDENTIAL_REJECTED":
                raise RuntimeError("AUTH_PORTAL_CREDENTIAL_REJECTED")
            if code == "AUTH_FINALIZE_MFA_REJECTED":
                raise RuntimeError("AUTH_PORTAL_MFA_REJECTED")
            if code == "AUTH_FINALIZE_BLOCKED_PAGE":
                raise RuntimeError("AUTH_PORTAL_LOGIN_OR_ENTITLEMENT_BLOCKED")
            if fields.get("password") or fields.get("otp") or login_form:
                raise RuntimeError("AUTH_PORTAL_FINALIZE_PENDING")
            stage = "registry_binding"
            binding = _bound_tab_binding(host, owner_agent_id, page.get("url") or "")
            binding["target_id"] = targets[0].get("id")
            metadata.update(binding)
            if owner_agent_id and profile_id:
                stage = "profile_binding"
                _verify_tab_profile(binding["registry_id"], owner_agent_id, profile_id)
            stage = "cookie_retrieval"
            raw = session.cookies()
    except _CDPError:
        code = {"cdp_attachment": "AUTH_PORTAL_CDP_ATTACHMENT_FAILED",
                "cookie_retrieval": "AUTH_PORTAL_COOKIE_RETRIEVAL_FAILED"}.get(stage, "AUTH_PORTAL_PAGE_READ_FAILED")
        raise PortalObservationError(code, stage, metadata) from None
    except PortalObservationError as exc:
        raise PortalObservationError(str(exc), exc.diagnostic['stage'], {**metadata, **exc.diagnostic}) from None
    except RuntimeError as exc:
        raise PortalObservationError(str(exc), stage, metadata) from None
    except Exception:
        code = ('AUTH_PORTAL_COOKIE_RETRIEVAL_FAILED' if stage == 'cookie_retrieval' else
                'AUTH_PORTAL_CDP_ATTACHMENT_FAILED' if stage == 'cdp_attachment' else
                'AUTH_PORTAL_PAGE_READ_FAILED')
        raise PortalObservationError(code, stage, metadata) from None
    try:
        cookies = [_normalise_cookie(c) for c in raw if
                   _cookie_domain_matches(c.get("domain", ""), host)]
    except Exception:
        raise PortalObservationError('AUTH_PORTAL_COOKIE_METADATA_INVALID', 'cookie_normalization', metadata) from None
    return {"scope_url": f"https://{host}{parsed.path or '/'}",
            "state": {"cookies": cookies, "origins": []},
            "tab": binding,
            "cookie_metadata": [{k: c.get(k) for k in
                ('name', 'domain', 'path', 'expires', 'httpOnly', 'secure')} for c in raw]}


def retire_authenticated_origins(hosts: list[str]) -> None:
    """Stop all approved tabs before removing their shared/native state."""
    hosts = list(dict.fromkeys(hosts))
    for host in hosts:
        retire_authenticated_origin(host)


def has_authenticated_cookie(host: str, known_cookie_names: set[str] | None = None) -> bool:
    cookies = cookies_for(host)
    named = known_cookie_names or set()
    for cookie in cookies:
        name = (cookie.get("name") or "").lower()
        if named and name not in named:
            continue
        if cookie.get("value"):
            return True
    return bool(cookies)


def interrupt_turn(agent_id: str, turn_id: str) -> bool:
    if not agent_id or not turn_id:
        return False
    try:
        _app_eval("async (p)=>{ await window.openbot.agent.interrupt(p); return true; }",
                  {"agentId": agent_id, "turnId": turn_id})
        return True
    except Exception:
        return False


def clear_cookies_for_host(host: str) -> int:
    """Delete every cookie of `host` from the partitions that have a live tab.

    Clearing goes through each matching tab's own session, so only partitions
    actually holding one of the host's tabs are touched, and each pass verifies
    an empty read-back before returning.
    """
    host = (host or "").lower()
    deleted = 0
    for target in _page_targets(host):
        with _TargetSession(target) as session:
            for cookie in session.cookies():
                if not _cookie_domain_matches(cookie.get("domain", ""), host):
                    continue
                session.delete_cookie(cookie)
                deleted += 1
            remaining = [c for c in session.cookies()
                         if _cookie_domain_matches(c.get("domain", ""), host)]
            if remaining:
                raise RuntimeError("login_origin_cookie_clear_unverified")
    return deleted


def retire_authenticated_origin(host: str) -> None:
    """After Vault commit, remove native state so Browser tools cannot reuse it.

    This is a local CDP operation, never a logout or target request. Failure
    prevents the new session from becoming active or resuming specialists.

    The host's cookies and origin storage live in the OpenBot session partition
    of its tab, so the cleanup runs through that tab's own CDP session *before*
    the tab is closed; once no tab on the host remains, its partition is no
    longer reachable and a clean read-back while it is open is the verification.
    """
    host = host.strip().lower()
    if not host or not re.fullmatch(r"[a-z0-9.-]+", host):
        raise RuntimeError("invalid_authentication_origin")
    targets = _page_targets(host)
    if not targets:
        # Nothing reachable: a stale cookie jar could survive in its partition.
        raise RuntimeError("native_state_retirement_unverified")
    for target in targets:
        with _TargetSession(target) as session:
            session.clear_origin(host)
            for cookie in session.cookies():
                if _cookie_domain_matches(cookie.get("domain", ""), host):
                    session.delete_cookie(cookie)
            remaining = [c for c in session.cookies()
                         if _cookie_domain_matches(c.get("domain", ""), host)]
            if remaining:
                raise RuntimeError("native_state_retirement_unverified")
    close_tabs_for_host(host)
    if _page_targets(host):
        raise RuntimeError("native_authentication_tab_not_closed")
    if _registry_rows_on_host(host):
        raise RuntimeError("native_authentication_tab_not_closed")


def list_browser_profiles() -> list[dict[str, Any]]:
    """OpenBot browser profiles (per-agent persistent partitions)."""
    try:
        value = _app_eval(
            "async ()=>{ return await window.openbot.agent.listBrowserProfiles(); }")
    except Exception:
        return []
    if isinstance(value, dict):
        value = value.get("profiles") or []
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def create_browser_profile(name: str) -> dict[str, Any]:
    """Create an OpenBot browser profile; its partition is `openbot-browser-profile-<id>`."""
    if not name or len(name) > 80:
        raise ValueError("profile name required")
    value = _app_eval(
        "async (n) => { return await window.openbot.agent.createBrowserProfile(n); }",
        name)
    if isinstance(value, dict) and isinstance(value.get("profile"), dict):
        value = value["profile"]
    if not isinstance(value, dict) or not value.get("id"):
        raise RuntimeError("browser_profile_create_failed")
    return value


def browser_profile_exists(profile_id: str) -> bool:
    if not profile_id:
        return False
    for row in list_browser_profiles():
        if row.get("id") == profile_id:
            return True
    return False


def set_agent_browser_profile(agent_id: str, profile_id: str | None) -> dict[str, Any]:
    """Switch one agent to a named persistent browser profile (or shared).

    The profile is an OpenBot browser partition: its cookies and localStorage
    survive restarts and are separate from every other profile.  The caller is
    the Broker, before it dispatches a login, so a Dell account's trusted-device
    cookie is never mixed with another account's.
    """
    if not agent_id:
        raise ValueError("agent_id is required")
    if profile_id and not browser_profile_exists(profile_id):
        raise RuntimeError("browser_profile_missing")
    profile = ({"kind": "profile", "profileId": profile_id}
               if profile_id else {"kind": "shared"})
    result = _app_eval(
        "async (p) => await window.openbot.agent.updateAgentBrowserProfile(p)",
        {"agentId": agent_id, "profile": profile},
    )
    selected = _app_eval(
        "async (id) => await window.openbot.agent.getAgentBrowserProfile(id)", agent_id)
    if selected != profile:
        raise RuntimeError("AUTH_PORTAL_BROWSER_PROFILE_BINDING_MISMATCH")
    return result


def prepare_login_origin(origin: str, clear_cookies: bool = True) -> dict[str, int]:
    """Close stale tabs and clear host cookies before a login.

    Shared-profile accounts need the cookies cleared so account B cannot
    inherit A's session.  An account with its own persistent browser profile
    must keep its cookies: those are the trusted-device state.

    Clearing is partition-exact and verified: when no live tab of the host
    exists, a temporary dock tab on the origin (the same shared partition the
    agent's tab will use) is opened through OpenBot's own bridge, the cookies
    are cleared through it, and it is closed again.
    """
    host = (urlparse(origin).hostname or "").lower()
    if not host:
        return {"tabs": 0, "cookies": 0}
    tabs_closed = close_tabs_for_host(host)
    cleared = 0
    if clear_cookies:
        cleared = clear_cookies_for_host(host)
        if not _page_targets(host):
            # No live page in that partition: open one through the dock so the
            # clear is real and verified instead of a no-op against the wrong
            # (app) context.
            temp = _open_temp_tab(origin)
            try:
                target = _wait_for_page_target(host)
                if target is None:
                    raise RuntimeError("cdp_temp_tab_target_absent")
                cleared += clear_cookies_for_host(host)
            finally:
                close_tab(temp.get("id") or "")
    return {"tabs": tabs_closed, "cookies": cleared}


def page_text_for_origin(origin: str) -> str:
    host = (urlparse(origin).hostname or "").lower()
    if not host:
        return ""
    for target in _page_targets(host):
        try:
            with _TargetSession(target) as session:
                page = _page_state(session)
                return (page.get("text") or "")[:20000]
        except _CDPError:
            continue
    return ""


def page_for_origin(origin: str) -> dict[str, Any] | None:
    try:
        host = urlparse(origin).hostname or ""
    except Exception:
        return None
    try:
        for target in _page_targets(host.lower()):
            return {"title": _redact(target.get("title") or ""),
                    "url": _redact(target.get("url") or "")}
    except Exception:
        return None
    return None


def browser_surface(storage_state: dict[str, Any], url: str, *, wait_ms: int = 1500,
                    script: str | None = None, max_html: int = 120_000) -> dict[str, Any]:
    raise RuntimeError("authenticated_browser_not_task_metered; route_disabled")


def _verify_tab_profile(registry_id: str, agent_id: str, profile_id: str) -> None:
    """Read the native selection AND the actual tab's named partition mapping."""
    result = _app_eval('''async p=>({
      selected: await window.openbot.agent.getAgentBrowserProfile(p.agent),
      profiles: await window.openbot.agent.listBrowserProfiles(),
      tabs: await window.openbot.agent.listBrowserTabProfiles()
    })''', {'agent': agent_id})
    profiles = result.get('profiles', {})
    if isinstance(profiles, dict):
        profiles = profiles.get('profiles', [])
    expected = next((p for p in profiles if p.get('id') == profile_id), None)
    if (not profile_id or not expected or result.get('selected') !=
            {'kind': 'profile', 'profileId': profile_id}):
        raise RuntimeError('AUTH_PORTAL_BROWSER_PROFILE_BINDING_MISMATCH')
    if not any(t.get('tabId') == registry_id and t.get('name') == expected.get('name')
               for t in result.get('tabs', [])):
        raise RuntimeError('AUTH_PORTAL_TAB_PROFILE_MISMATCH')
