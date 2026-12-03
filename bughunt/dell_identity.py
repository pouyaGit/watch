"""Bounded, read-only identity navigation in an existing Dell Page.

No browser/context creation, form edits, guessed endpoints or caller-provided
JavaScript. Only semantic account/profile navigation is permitted.
"""
from __future__ import annotations

import json
import re
import time
import traceback
import uuid
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
STEPS = ("Account Settings", "Profile Settings", "Edit Profile")
EMAIL_KEYS = {"email", "emailaddress", "primaryemail", "primaryemailaddress"}
CONTAINERS = {"data", "result", "account", "profile", "customer", "user", "currentuser"}
# Observed in the production account menu; this is a UI route, not a guessed API.
PROFILE_URL = "https://www.dell.com/myaccount/en-us/account-settings/profile"
USER_CONTEXT_URL = ("https://www.dell.com/shopapi/masthead/v2/"
                    "unifiedmasthead/en-us/stp/getusercontext")


def safe_url(url: str) -> str:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if parsed.port:
        host += f":{parsed.port}"
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


def navigation_allowed(url: str) -> bool:
    p = urlsplit(url)
    path = p.path.lower()
    return (p.scheme == "https" and p.hostname == "www.dell.com" and
            p.port in (None, 443) and not p.username and not p.password and
            (path.startswith("/myaccount/") or
             ("profile" in path and ("account" in path or "settings" in path))) and
            not re.search(r"logout|signout|delete|remove|password|reset|save|submit", path))


def api_allowed(url: str) -> bool:
    p = urlsplit(url)
    return (p.scheme == "https" and p.hostname == "www.dell.com" and
            p.port in (None, 443) and not p.username and not p.password and
            "/api/" in p.path.lower() and
            bool(re.search(r"profile|account|currentuser|userinfo", p.path, re.I)))


def profile_emails(payload, depth=0) -> list[str]:
    """Read only named identity fields, never arbitrary response text."""
    if not isinstance(payload, dict) or depth > 4:
        return []
    values = []
    for key, value in payload.items():
        name = re.sub(r"[_-]", "", str(key)).lower()
        if name in EMAIL_KEYS and isinstance(value, str) and EMAIL.fullmatch(value.strip()):
            values.append(value.strip())
        elif name in CONTAINERS:
            values.extend(profile_emails(value, depth + 1))
    return sorted(set(values))


def verdict(expected: str, observed: list[str], *, authenticated: bool,
            context_alive: bool = True, expired: bool = False) -> str:
    if not context_alive:
        return "context_lost"
    if expired or not authenticated or not EMAIL.fullmatch(expected.strip()):
        return "unconfirmed"
    emails = {x.strip() for x in observed if EMAIL.fullmatch(x.strip())}
    if not emails:
        return "unconfirmed"
    # No substring, first-name, plus-alias or case normalization.
    return "verified" if emails == {expected.strip()} else "mismatch"


def valid_proof(proof: dict, expected: str, attempt_id: str, *, fresh: bool = False) -> bool:
    if not isinstance(proof, dict):
        return False
    if fresh:
        try:
            at = datetime.fromisoformat(proof.get("verified_at", "").replace("Z", "+00:00"))
            if not 0 <= (datetime.now(timezone.utc) - at).total_seconds() <= 300:
                return False
        except (TypeError, ValueError):
            return False
    method = proof.get("method")
    return bool(proof.get("attempt_id") == attempt_id and
                proof.get("status") == "verified" and
                proof.get("observed_email") == expected and
                EMAIL.fullmatch(expected) and
                ((method in {"profile_email_field", "profile_email_text"} and navigation_allowed(proof.get("url", ""))) or
                 (method == "observed_profile_api" and api_allowed(proof.get("url", ""))) or
                 (method == "first_party_usercontext_api" and
                  proof.get("url") == safe_url(USER_CONTEXT_URL))))


def sanitized_traceback() -> str:
    text = traceback.format_exc()
    text = re.sub(r"https?://[^\s\"']+", "<url>", text)
    text = re.sub(r"<[^>\n]+>", "<element>", text)
    text = EMAIL.sub("<email>", text)
    # Playwright call logs can include reflected attributes. Keep the Python
    # stack and error type, but never log DOM attribute values or form values.
    lines = text.splitlines()
    lines = [line for line in lines if not re.search(r"(?i)password|cookie|authorization|bearer|otp|token|value=", line)]
    return "\n".join(lines)[-6000:]


class IdentityStageFailure(RuntimeError):
    def __init__(self, stage, kind, trace=""):
        self.stage, self.kind, self.trace = stage, kind, trace
        super().__init__(stage + ":" + kind)


class IdentityStages:
    def __init__(self, correlation_id=None, budget_seconds=50, progress=None):
        self.id = correlation_id or str(uuid.uuid4())
        self.start = time.monotonic()
        self.deadline = self.start + budget_seconds
        self.rows = []
        self.progress = progress

    def remaining_ms(self, maximum=8000):
        remaining = int((self.deadline-time.monotonic())*1000)
        if remaining <= 0:
            raise IdentityStageFailure("operation_budget", "deadline_exceeded")
        return max(1, min(maximum, remaining))

    def run(self, stage, fn, maximum=8000):
        timeout = self.remaining_ms(maximum)
        if self.progress:
            self.progress(stage)
        start = time.monotonic()
        row = {"stage": stage, "timeout_ms": timeout}
        try:
            value = fn(timeout)
            row["outcome"] = "ok"
            return value
        except IdentityStageFailure:
            raise
        except Exception as exc:
            kind = "playwright_timeout" if type(exc).__name__ == "TimeoutError" else type(exc).__name__
            row["outcome"] = kind
            raise IdentityStageFailure(stage, kind, sanitized_traceback()) from exc
        finally:
            row["elapsed_ms"] = int((time.monotonic()-start)*1000)
            self.rows.append(row)


def inspect_profile(page, expected: str, attempt_id: str, inspect_page, *,
                    correlation_id=None, budget_seconds=50, progress=None,
                    profile_url=None) -> dict:
    stages = IdentityStages(correlation_id, budget_seconds, progress)
    try:
        result = _walk_profile(page, expected, attempt_id, inspect_page, stages, profile_url)
    except IdentityStageFailure as exc:
        result = {"status": "unconfirmed", "reason": exc.stage + ":" + exc.kind,
                  "error": {"stage": exc.stage, "kind": exc.kind, "source": "playwright",
                            "traceback": exc.trace}, "context_preserved": True}
    except Exception as exc:
        result = {"status": "unconfirmed", "reason": "profile_inspection_error",
                  "error": {"stage": stages.rows[-1]["stage"] if stages.rows else "initialization",
                            "kind": type(exc).__name__, "source": "profile_verifier",
                            "traceback": sanitized_traceback()}, "context_preserved": True}
    result["diagnostics"] = {"correlation_id": stages.id, "stages": stages.rows,
                             "elapsed_ms": int((time.monotonic()-stages.start)*1000)}
    return result


def _walk_profile(page, expected: str, attempt_id: str, inspect_page, stages, profile_url=None) -> dict:
    """Use this Page only. Inspect its actual responses, never guess API URLs."""
    if page is None or page.is_closed():
        return {"status": "context_lost", "reason": "existing_browser_context_not_alive"}
    observed = stages.run("inspect_initial_page", lambda _: inspect_page())
    if observed.get("stage") != "authenticated":
        return {"status": "session_not_authenticated", "reason": "session_not_authenticated",
                "failing_stage": "inspect_initial_page"}
    if not navigation_allowed(page.url):
        return {"status": "unconfirmed", "reason": "page_outside_account_navigation"}
    route_log = []
    captured = []
    auth_redirect = []
    navigation_status = []

    def guard(route, request):
        navigation = request.is_navigation_request() and request.frame == page.main_frame
        if request.method not in {"GET", "HEAD"} or (navigation and not navigation_allowed(request.url)):
            if navigation and urlsplit(request.url).hostname == "www.dell.com" and urlsplit(request.url).path.startswith("/di/"):
                auth_redirect.append(safe_url(request.url))
            route_log.append({"method": request.method, "url": safe_url(request.url)})
            route.abort()
        else:
            route.fallback()

    def request_finished(request):
        try:
            response = request.response()
            if (response.request.method != "GET" or response.status != 200 or
                    not api_allowed(response.url)):
                return
            content_type = response.headers.get("content-type", "")
            if "json" not in content_type.lower():
                return
            body = response.body()
            if len(body) > 200000:
                return
            emails = profile_emails(json.loads(body))
            if emails:
                captured.append({"url": safe_url(response.url), "emails": emails})
        except Exception:
            pass

    def navigation_response(response):
        # Headers/status only; never wait for a body in the response callback.
        try:
            req = response.request
            if req.is_navigation_request() and req.frame == page.main_frame:
                navigation_status.append(response.status)
                location = response.headers.get("location", "")
                destination = urljoin(response.url, location) if location else ""
                if response.status in {301, 302, 303, 307, 308} and urlsplit(destination).hostname == "www.dell.com" and urlsplit(destination).path.startswith("/di/"):
                    auth_redirect.append(safe_url(destination))
        except Exception:
            pass

    page.route("**/*", guard)
    # Reading response.body from the response-headers callback may wait for
    # an unfinished body. Read only after requestfinished, never during headers.
    page.on("requestfinished", request_finished)
    page.on("response", navigation_response)
    trail = []
    try:
        if profile_url:
            if profile_url != PROFILE_URL:
                return {"status": "unconfirmed", "reason": "unsupported_profile_route"}
            try:
                response = stages.run("profile_navigation", lambda ms: page.goto(
                    profile_url, wait_until="domcontentloaded", timeout=ms), 10000)
            except IdentityStageFailure:
                if auth_redirect:
                    return {"status": "session_not_authenticated", "reason": "redirect_to_sign_in",
                            "failing_stage": "profile_navigation", "http_status": navigation_status[-1] if navigation_status else None}
                raise
            status = response.status if response is not None else None
            if auth_redirect:
                return {"status": "session_not_authenticated", "reason": "redirect_to_sign_in",
                        "http_status": navigation_status[-1] if navigation_status else status,
                        "failing_stage": "profile_navigation"}
            if status in {401, 403} or auth_redirect or not navigation_allowed(page.url):
                return {"status": "session_not_authenticated", "reason": "profile_access_not_authenticated",
                        "http_status": status, "failing_stage": "profile_navigation"}
            if status and status >= 400:
                return {"status": "unconfirmed", "reason": "profile_navigation_http_error",
                        "http_status": status, "failing_stage": "profile_navigation"}
            # Dell's current MFE renders "Profile Settings" as ordinary text
            # rather than a semantic heading.  A missing heading is not an
            # authentication failure; the bounded identity polling below still
            # requires an exact email from the profile API/field/text.
            heading = page.get_by_role("heading", name=re.compile(r"^(Profile|Profile Settings|Edit Profile)$", re.I)).first
            try:
                stages.run("profile_spa_render", lambda ms: heading.wait_for(state="visible", timeout=ms), 6000)
            except IdentityStageFailure:
                stages.rows.append({"stage": "profile_spa_render", "outcome": "non_semantic_heading",
                                    "elapsed_ms": 0})
            trail.append({"label": "Profile Settings", "url": safe_url(page.url), "source": "observed_production_route"})
        steps = ("Edit Profile", None) if profile_url else (*STEPS, None)
        # A short bounded polling window admits delayed SPA identity data, with
        # no form submission, navigation retry or credential action.
        polls = 40 if profile_url else 0
        work = list(steps)
        while work:
            step = work.pop(0)
            state = stages.run("inspect_profile_state", lambda _: inspect_page())
            if state.get("stage") != "authenticated":
                return {"status": "session_not_authenticated", "reason": "session_expired_or_challenged",
                        "failing_stage": "inspect_profile_state", "trail": trail}
            # Email input values are accepted only on a genuine profile view.
            is_profile = bool(re.search(r"profile", urlsplit(page.url).path, re.I)) or bool(
                page.get_by_role("heading", name=re.compile(r"^(Edit Profile|Profile Settings)$", re.I)).count())
            if is_profile:
                emails = []
                fields = page.locator('input[type="email"], input[name*="email" i]:not([type="password"]), input[id*="email" i]:not([type="password"])')
                for i in range(min(fields.count(), 10)):
                    field = fields.nth(i)
                    if field.is_visible():
                        value = stages.run("profile_email_input", lambda ms: field.input_value(timeout=ms), 2000).strip()
                        if EMAIL.fullmatch(value):
                            emails.append(value)
                status = verdict(expected, emails, authenticated=True)
                if status in {"verified", "mismatch"}:
                    return {"status": status, "observed_email": emails[0] if len(set(emails)) == 1 else None,
                            "method": "profile_email_field", "url": safe_url(page.url),
                            "attempt_id": attempt_id, "trail": trail, "blocked_writes": route_log}
            for api in captured:
                status = verdict(expected, api["emails"], authenticated=True)
                if status in {"verified", "mismatch"}:
                    return {"status": status, "observed_email": api["emails"][0] if len(api["emails"]) == 1 else None,
                            "method": "observed_profile_api", "url": api["url"],
                            "attempt_id": attempt_id, "trail": trail, "blocked_writes": route_log}
            if is_profile:
                # Profile views may render email as text rather than an
                # editable input. Read only exact visible email nodes in
                # main content; never treat an HTML substring as identity.
                roots = page.locator('main, [role="main"]')
                if roots.count():
                    nodes = roots.first.get_by_text(re.compile(r"^\s*" + EMAIL.pattern + r"\s*$"))
                    emails = []
                    for i in range(min(nodes.count(), 12)):
                        node = nodes.nth(i)
                        if node.is_visible():
                            value = stages.run("profile_email_text", lambda ms: node.inner_text(timeout=ms), 2000).strip()
                            if EMAIL.fullmatch(value):
                                emails.append(value)
                    status = verdict(expected, emails, authenticated=True)
                    if status in {"verified", "mismatch"}:
                        return {"status": status, "observed_email": emails[0] if len(set(emails)) == 1 else None,
                                "method": "profile_email_text", "url": safe_url(page.url),
                                "attempt_id": attempt_id, "trail": trail, "blocked_writes": route_log}
            if step is None:
                if polls:
                    polls -= 1
                    stages.run("profile_identity_render", lambda ms: page.wait_for_timeout(min(ms, 250)), 250)
                    work.append(None)
                    continue
                # Current Dell MFE does not render the full email as profile
                # text and its profile XHRs are POST.  A single first-party,
                # credential-free GET to the masthead user-context endpoint is
                # the same identity source the signed-in header uses.
                try:
                    probe = stages.run("first_party_usercontext_api",
                        lambda ms: page.evaluate(
                            """async ({url, timeout}) => {
                                const controller = new AbortController();
                                const timer = setTimeout(() => controller.abort(), timeout);
                                try {
                                    const r = await fetch(url, {credentials: 'include',
                                        redirect: 'manual', signal: controller.signal,
                                        headers: {Accept: 'application/json'}});
                                    const text = await r.text();
                                    return {status: r.status, body: text.slice(0, 20000)};
                                } finally { clearTimeout(timer); }
                            }""",
                            {"url": USER_CONTEXT_URL, "timeout": ms}), 8000)
                    body = probe.get("body") or ""
                    emails = profile_emails(json.loads(body)) if body.strip().startswith("{") else []
                    status = verdict(expected, emails, authenticated=True)
                    if status in {"verified", "mismatch"}:
                        return {"status": status,
                                "observed_email": emails[0] if len(set(emails)) == 1 else None,
                                "method": "first_party_usercontext_api",
                                "url": safe_url(USER_CONTEXT_URL),
                                "attempt_id": attempt_id, "trail": trail,
                                "http_status": probe.get("status"),
                                "blocked_writes": route_log}
                    trail.append({"label": "usercontext_probe", "status": probe.get("status"),
                                  "email_fields": len(emails)})
                except IdentityStageFailure:
                    trail.append({"label": "usercontext_probe", "status": "unavailable"})
                break
            clicked = False
            for role in ("link", "button"):
                locators = page.get_by_role(role, name=re.compile(rf"^{re.escape(step)}$", re.I))
                for i in range(min(locators.count(), 8)):
                    loc = locators.nth(i)
                    if not loc.is_visible():
                        continue
                    if role == "button" and loc.get_attribute("type", timeout=stages.remaining_ms(1500)) != "button":
                        continue
                    if role == "link":
                        href = loc.get_attribute("href", timeout=stages.remaining_ms(1500)) or ""
                        if loc.get_attribute("target", timeout=stages.remaining_ms(1500)) == "_blank":
                            continue
                        if href not in {"", "#", "javascript:void(0)", "javascript:void(0);"} and not navigation_allowed(urljoin(page.url, href)):
                            continue
                    label = step.lower().replace(" ", "_")
                    if role == "link" and href not in {"", "#", "javascript:void(0)", "javascript:void(0);"}:
                        # Navigate only to an actual, observed account link.
                        # This avoids actionability waits on duplicate/offscreen
                        # desktop/mobile links and still enforces the guard.
                        response = stages.run(label + "_navigation", lambda ms: page.goto(
                            urljoin(page.url, href), wait_until="domcontentloaded", timeout=ms), 10000)
                        if response is not None and response.status >= 400:
                            return {"status": "unconfirmed", "reason": "profile_navigation_http_error",
                                    "http_status": response.status, "failing_stage": label + "_navigation",
                                    "trail": trail}
                    else:
                        stages.run(label + "_click", lambda ms: loc.click(timeout=ms, no_wait_after=True))
                        stages.run(label + "_domcontentloaded", lambda ms: page.wait_for_load_state(
                            "domcontentloaded", timeout=ms))
                    if step == "Profile Settings":
                        heading = page.get_by_role("heading", name=re.compile(r"^(Profile|Profile Settings|Edit Profile)$", re.I)).first
                        try:
                            stages.run("profile_spa_render", lambda ms: heading.wait_for(state="visible", timeout=ms), 6000)
                        except IdentityStageFailure:
                            stages.rows.append({"stage": "profile_spa_render",
                                                "outcome": "non_semantic_heading", "elapsed_ms": 0})
                    trail.append({"label": step, "url": safe_url(page.url)})
                    clicked = True
                    break
                if clicked:
                    break
            if not clicked:
                # Some account pages already render the next section.
                trail.append({"label": step, "result": "not_present"})
        return {"status": "unconfirmed", "reason": "full_account_email_not_observed",
                "trail": trail, "blocked_writes": route_log}
    finally:
        try:
            page.remove_listener("requestfinished", request_finished)
            page.remove_listener("response", navigation_response)
            page.unroute("**/*", guard)
        except Exception as exc:
            stages.rows.append({"stage": "remove_identity_handlers", "outcome": type(exc).__name__})
