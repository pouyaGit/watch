"""Bounded, isolated Chromium capture of browser-generated API traffic.

This is a short-lived Playwright context, not a new browser service.  It uses a
fresh incognito profile, never an authenticated Dell profile, and never connects
to OpenBot's CDP endpoint.  Only same-origin XHR/fetch JSON traffic is retained;
static assets, analytics, auth redirects and challenge endpoints are excluded.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from . import auth, config, coverage, db, http_policy, intel, resource_guard

# An explicit operator override remains supported.  Otherwise Playwright's
# executable_path selects its matching full Chromium in the caller's cache;
# launch's implicit headless-shell default may not be installed there.
CHROMIUM = os.environ.get("BUGHUNT_CHROMIUM", "").strip()
_EXCLUDE = re.compile(
    r"(analytics|doubleclick|googletagmanager|google-analytics|adobedc|"
    r"demdex|sentry|newrelic|datadog|/cdn-cgi/|captcha|challenge|"
    r"/ctn6z/|akamai|botman|/collect|/beacon|/telemetry)", re.I)


def _mem_available_kib() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def _resource_block(before_kib: int) -> dict | None:
    """A new browser requires a current, healthy Resource Guard sample."""
    resource = {}
    reason = "current Resource Guard sample unavailable; browser capture skipped"
    try:
        resource = db.get_state("resource_guard", {})
        sampled_at = resource.get("at")
        if not isinstance(sampled_at, datetime):
            raise ValueError("missing sample timestamp")
        sampled_at = sampled_at.replace(tzinfo=sampled_at.tzinfo or timezone.utc)
        age = (datetime.now(timezone.utc) - sampled_at).total_seconds()
        if not 0 <= age < 600:
            reason = "Resource Guard sample stale; browser capture skipped"
        else:
            ceiling = min(int(resource["dispatch_ceiling"]),
                          resource_guard.dispatch_ceiling(resource),
                          resource_guard.dispatch_ceiling({"mem_available_kib": before_kib}))
            if ceiling >= 2:
                return None
            return {"ok": False, "result": "RESOURCE_GUARD",
                    "reason": "Resource Guard dispatch ceiling below 2; browser capture skipped",
                    "dispatch_ceiling": ceiling, "resource_at": sampled_at.isoformat(),
                    "mem_available_kib": before_kib}
    except Exception:
        # Admission must not become permissive when telemetry cannot be read.
        pass
    return {"ok": False, "result": "RESOURCE_GUARD", "reason": reason,
            "mem_available_kib": before_kib}


def _blocking_diagnosis(diagnosis: dict, resource_type: str) -> bool:
    """Only a real block should end a page capture.

    A 401/403 XHR/fetch is an ordinary application auth response.  For an
    unauthenticated SPA it is expected (for example the initial /api/me call)
    and must not stop discovery of public pages.  WAF, rate-limit and challenge
    diagnoses still stop immediately.
    """
    if not diagnosis.get("stop"):
        return False
    if diagnosis.get("kind") == "AUTH_DENIED" and resource_type in {"xhr", "fetch"}:
        return False
    return True


def _redact_text(text: str, limit: int = 500) -> str:
    text = config.redact(text or "")
    text = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "<email>", text)
    text = re.sub(r"\b[A-Za-z0-9_+/=-]{40,}\b", "<opaque-value>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _response_headers(headers: dict) -> dict:
    return {key: _redact_text(value, 500)
            for key, value in headers.items()
            if key.lower() in {"content-type", "server", "cf-mitigated", "cf-ray",
                               "x-amzn-waf-action", "retry-after", "www-authenticate",
                               "x-iinfo", "x-cdn"}}


def _schema(value):
    if isinstance(value, dict):
        return {"type": "object", "keys": sorted(value.keys())[:40]}
    if isinstance(value, list):
        return {"type": "array", "len": len(value),
                "first": _schema(value[0]) if value else None}
    return {"type": type(value).__name__}


def _semantic_summary(data):
    if not isinstance(data, dict):
        return None
    out = {}
    for key in ("total", "totalPages", "count", "resultCount"):
        if key in data:
            out[key] = data[key]
    for key in ("searchData", "results", "items", "products", "data"):
        value = data.get(key)
        if isinstance(value, list):
            out[f"{key}_length"] = len(value)
            break
    return out or None


def _body_keys(body: str, content_type: str = "") -> list[str]:
    if "application/x-www-form-urlencoded" in content_type.lower():
        return list(dict.fromkeys(name for name, _ in parse_qsl(body, keep_blank_values=True)))
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    keys = list(data.keys())
    for value in data.values():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            keys.extend(f"{value[0].get('key', '')}" for _ in [0]
                        if value[0].get("key"))
    return list(dict.fromkeys(str(key) for key in keys if key))


def _capture_session(program: str, host: str, account: str, task_id: str) -> dict:
    """Resolve one seeded session for an authenticated capture, without exports.

    Mirrors the Broker's identity resolution and the Dell playwright backend's
    isolated-context seeding: the stored Vault state seeds a fresh isolated
    capture context, is never written back, and only non-secret metadata is
    returned for evidence provenance.
    """
    if not task_id:
        return {"problem": "authenticated_capture_requires_task"}
    from . import guard
    if not guard.enabled():
        return {"problem": "authenticated_capture_requires_guard"}
    identity = auth.resolve_identity(host, account)
    if not identity or identity.get("program") != program \
            or (identity.get("origin") or "").lower() != host:
        return {"problem": "NO_USABLE_SESSION",
                "reason": "account not bound to this program/target"}
    if not auth.session_active(host, account):
        return {"problem": "NO_USABLE_SESSION", "reason": "session_not_usable"}
    doc = db.auth_sessions().find_one({"target": host, "account": account}) or {}
    handle = str(doc.get("storage_state_handle") or "")
    if not handle:
        return {"problem": "NO_USABLE_SESSION", "reason": "session_handle_missing"}
    from . import vault, dell_recovery
    try:
        state = vault.get_state(handle)
    except (Exception, SystemExit):
        # Fail closed like auth.session_active: an unreadable Vault (rotated
        # key, unprivileged runtime) is never a reason to navigate unseeded.
        state = None
    if not isinstance(state, dict) or not (state.get("cookies") or state.get("origins")):
        return {"problem": "SESSION_MATERIAL_UNAVAILABLE"}
    provenance = {"account": account, "handle": handle,
                  "session_id": str(doc.get("session_id") or ""),
                  "status": str(doc.get("status") or ""),
                  "source": str(doc.get("source") or "")}
    if doc.get("identity_verified") is not None:
        provenance["identity_verified"] = bool(doc.get("identity_verified"))
    return {"state": state, "provenance": provenance,
            "storage_key": dell_recovery.STORAGE_KEY}


def _perform_interaction(page, selector: str) -> dict:
    """One bounded in-page interaction; the application generates its own traffic.

    The capture never injects a request. The single click only lets the page's
    own handlers run (facet, pagination, sort, view-type), so any resulting
    XHR/fetch POST is application-generated and passes the same route-level
    admission and Guard proxy as every other browser request.
    """
    selector = (selector or "").strip()
    result = {"selector": _redact_text(selector, 200), "performed": False}
    if not selector or len(selector) > 200 or any(c in selector for c in "\r\n\x00"):
        result["error"] = "interaction_selector_invalid"
        return result
    try:
        page.click(selector, timeout=5000)
        result["performed"] = True
        # Bounded settle window for the application's own request/response
        # round-trip; the response listener retains it while it arrives.
        page.wait_for_timeout(5000)
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return result


def capture(program: str, host: str, url: str, *, wait_ms: int = 10000,
            max_api: int = 30, capture_id: str | None = None,
            max_requests: int = 60, task_id: str = "", account: str = "",
            interaction: str = "") -> dict:
    """Navigate once in an isolated context and retain same-origin API evidence."""
    host = (host or "").strip().lower()
    parsed = urlparse(url if "://" in url else f"https://{host}")
    if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() != host:
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "URL host mismatch"}
    if not auth.host_in_program_scope(program, host):
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "host outside program scope"}
    from . import lab_scope
    if lab_scope.enabled():
        problem = lab_scope.url_problem(url, task_id=task_id, program=program)
        if problem:
            return {"ok": False, "result": "OUT_OF_SCOPE", "reason": problem,
                    "request_count": 0, "network_requests_admitted": 0}
    try:
        cooldown = coverage.host_blocked(program, host)
    except Exception:
        return {"ok": False, "result": "NOT_SENT", "reason": "host_cooldown_unavailable",
                "request_count": 0}
    if cooldown:
        return {"ok": False, "result": "NOT_SENT", "reason": "active_host_cooldown",
                "request_count": 0}
    # Session seeding is opt-in, task-bound and admission-checked before any
    # browser launch or evidence file. The stored Vault state only seeds the
    # isolated capture context; it is never written back or exported.
    session = None
    if account:
        session = _capture_session(program, host, account.strip().lower(), task_id)
        if "problem" in session:
            return {"ok": False, "result": session["problem"],
                    "reason": session.get("reason", ""),
                    "request_count": 0, "network_requests_admitted": 0}
    request_limit = min(200, int(max_requests))
    if request_limit <= 0:
        return {"ok": False, "result": "NOT_SENT", "reason": "request_budget_unavailable",
                "request_count": 0, "network_requests_admitted": 0}
    before_kib = _mem_available_kib()
    if before_kib and before_kib < 1_500_000:
        return {"ok": False, "result": "RESOURCE_GUARD",
                "reason": "MemAvailable below 1.5 GiB; browser capture skipped",
                "mem_available_kib": before_kib}
    resource_block = _resource_block(before_kib)
    if resource_block:
        return resource_block
    capture_id = capture_id or (f"browser-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-"
                                f"{secrets.token_hex(3)}")
    started = datetime.now(timezone.utc)
    captures: list[dict] = []
    page_error = ""
    title = ""
    body_text = ""
    interaction_result: dict = {}
    blocking: dict = {}
    main_response: dict = {}
    network_requests = 0
    network_responses = 0
    budget_exhausted = False
    reference_denied: list[dict] = []
    scope_denied: list[dict] = []
    evidence_dir = config.REPORTS / "evidence" / "browser"
    evidence_path = evidence_dir / f"{capture_id}.json"

    def evidence_failure(exc: OSError, after_kib: int) -> dict:
        return {"ok": False, "result": "TOOL_ERROR", "capture_id": capture_id,
                "evidence_path": None, "request_count": len(captures),
                "api_paths": [], "mem_available_before_kib": before_kib,
                "mem_available_after_kib": after_kib,
                "error": f"evidence_unavailable: {_redact_text(str(exc), 300)}",
                "capture_error": page_error}

    # Refuse to navigate when durable evidence cannot be created.  Reserve a
    # private file before launch rather than discovering a permissions failure
    # after target traffic, and never replace an earlier capture's evidence.
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(evidence_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        os.close(descriptor)
    except OSError as exc:
        return evidence_failure(exc, before_kib)
    try:
        from playwright.sync_api import sync_playwright
        from . import guard
        proxy = None
        if task_id and guard.enabled():
            proxy = {"server": f"http://{guard.PROXY_HOST}:{guard.PROXY_PORT}",
                     "username": task_id, "password": guard.role(),
                     "bypass": "127.0.0.1,localhost"}
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                executable_path=CHROMIUM or playwright.chromium.executable_path,
                **( {"proxy": proxy} if proxy else {} ),
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                      "--disable-extensions", "--disable-background-networking",
                      "--js-flags=--max-old-space-size=256"])
            context_options = {"viewport": {"width": 1280, "height": 720},
                               "service_workers": "block"}
            if session:
                state = session["state"]
                context_options["storage_state"] = {
                    key: value for key, value in state.items()
                    if key != session["storage_key"]}
            context = browser.new_context(**context_options)
            if session:
                from . import dell_recovery
                dell_recovery.restore_session_storage(
                    context, session["state"].get(session["storage_key"]) or {})
            def admit_request(route):
                nonlocal network_requests, budget_exhausted
                request_url = route.request.url
                parsed_request = urlparse(request_url)
                # WebSocket/EventSource and browser-internal schemes are not
                # HTTP targets; abort them without treating them as a scope
                # violation by the page under test.
                if parsed_request.scheme not in ("http", "https"):
                    route.abort()
                    return
                if blocking or route.request.resource_type in ("image", "media", "font"):
                    route.abort()
                elif network_requests >= request_limit:
                    budget_exhausted = True
                    route.abort()
                elif lab_scope.enabled() and (
                        (parsed_request.hostname or "").lower() != host):
                    # Background browser traffic (autofill, analytics) is not
                    # part of the lab Task.  Abort it quietly; the Task is not
                    # blocked because of the browser's own dependencies.
                    route.abort()
                elif lab_scope.enabled() and lab_scope.url_problem(
                        request_url, task_id=task_id, program=program):
                    reason = lab_scope.url_problem(
                        request_url, task_id=task_id, program=program) or ""
                    # Answer-bearing/reference paths (including the SPA's
                    # automatic application-configuration bootstrap) are
                    # aborted without admitting or storing them.  They are not
                    # evidence that the whole application is out of scope, so
                    # they must not end the capture and hide unrelated API
                    # traffic.  Any other scope/origin denial still stops the
                    # capture.
                    if "reference" in reason.lower():
                        reference_denied.append({"url": request_url,
                                                 "reason": reason})
                        route.abort()
                    else:
                        scope_denied.append({"url": request_url,
                                             "reason": reason})
                        blocking.update({"kind": "LAB_SCOPE_DENIED", "stop": True,
                                         "url": request_url, "reason": reason})
                        route.abort()
                elif lab_scope.enabled() and not lab_scope.reserve(task_id):
                    budget_exhausted = True
                    route.abort()
                else:
                    network_requests += 1
                    route.continue_()
            # Context routing also bounds resources and popups, not only XHRs
            # retained by max_api. Blocked media never consumes network budget.
            context.route("**/*", admit_request)
            page = context.new_page()

            def on_response(response):
                nonlocal network_responses
                network_responses += 1
                if blocking or len(captures) >= max_api:
                    return
                request = response.request
                if request.resource_type not in ("xhr", "fetch"):
                    return
                target = urlparse(response.url)
                if (target.hostname or "").lower() != host:
                    return
                if _EXCLUDE.search(response.url):
                    return
                try:
                    content_type = (response.headers.get("content-type") or "").lower()
                    if "json" not in content_type and "/api/" not in target.path.lower():
                        return
                    raw = response.body()
                    text = raw.decode("utf-8", "replace")
                    headers = _response_headers(response.headers)
                    diagnosis = http_policy.classify(response.status, headers, text[:120000])
                    if _blocking_diagnosis(diagnosis, request.resource_type) and not blocking:
                        blocking.update(diagnosis)
                    request_type = request.headers.get("content-type", "")
                    body_keys = _body_keys(request.post_data or "", request_type)
                    try:
                        request_schema = _schema(json.loads(request.post_data or ""))
                    except (TypeError, ValueError):
                        request_schema = ({"type": "form", "keys": body_keys}
                                          if "application/x-www-form-urlencoded" in request_type.lower()
                                          else None)
                    try:
                        data = json.loads(text)
                    except (TypeError, ValueError):
                        data = None
                    captures.append({
                        "method": request.method,
                        "url": response.url,
                        "path": target.path,
                        "query_parameters": [name for name, _ in
                                             parse_qsl(target.query, keep_blank_values=True)],
                        "request_body": _redact_text(request.post_data or "", 2000),
                        "request_body_keys": body_keys,
                        "request_body_schema": request_schema,
                        "request_content_type": request_type,
                        "status": response.status,
                        "content_type": content_type,
                        "response_headers": headers,
                        "diagnosis": diagnosis,
                        "response_sha256": hashlib.sha256(raw).hexdigest()[:32],
                        "response_schema": _schema(data) if data is not None else None,
                        "semantic": _semantic_summary(data),
                        # API responses (not the main document) keep a larger
                        # bounded window: reflection/encoding conclusions need
                        # component HTML context, and a 500-char excerpt can
                        # neither show it nor distinguish absence from
                        # truncation (the validity layer already treats
                        # excerpt-absence as INCONCLUSIVE, not a negative).
                        "excerpt": _redact_text(text, 4000),
                    })
                except Exception as exc:
                    captures.append({"method": request.method, "url": response.url,
                                     "error": type(exc).__name__})

            context.on("response", on_response)
            response = page.goto(url, wait_until="domcontentloaded", timeout=30000)
            if response and not blocking:
                headers = _response_headers(response.headers)
                # Playwright buffers text() before this slice; the classifier
                # and retained evidence are bounded, not the transport read.
                main_text = response.text()[:120000]
                diagnosis = http_policy.classify(response.status, headers, main_text)
                main_response = {"url": response.url, "status": response.status,
                                 "response_headers": headers,
                                 "excerpt": _redact_text(main_text[:2000], 500),
                                 "diagnosis": diagnosis}
                if diagnosis.get("stop"):
                    blocking.update(diagnosis)
            if not blocking:
                page.wait_for_timeout(max(0, min(int(wait_ms), 20000)))
                if interaction:
                    interaction_result = _perform_interaction(page, interaction)
            title = page.title()
            body_text = page.evaluate(
                "document.body ? document.body.innerText.slice(0,1200) : ''")[:1200]
            page_error = "" if response else "no_response"
            context.close()
            browser.close()
    except Exception as exc:
        page_error = f"{type(exc).__name__}: {str(exc)[:300]}"
    after_kib = _mem_available_kib()
    captured_at = datetime.now(timezone.utc)
    evidence = {
        "capture_id": capture_id, "program": program, "host": host,
        "task_id": task_id,
        "agent_role": os.environ.get("WATCH_AGENT_ROLE", ""),
        "authenticated_session": (session or {}).get("provenance"),
        "url": url, "started_at": started.isoformat(),
        "captured_at": captured_at.isoformat(),
        "mem_available_before_kib": before_kib,
        "mem_available_after_kib": after_kib,
        "request_count": len(captures), "captures": captures,
        "request_count_kind": "captured_same_origin_apis",
        "network_requests_admitted": network_requests,
        "network_responses": network_responses,
        "http_request_budget": request_limit, "budget_exhausted": budget_exhausted,
        "title": title, "body_excerpt": _redact_text(body_text, 500),
        "error": page_error,
        "interaction": interaction_result,
        "blocking": blocking,
        "reference_denied": reference_denied[:20],
        "scope_denied": scope_denied[:20],
        "main_response": main_response,
    }
    try:
        evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    except OSError as exc:
        # No intel may claim durable browser evidence when the write failed.
        return evidence_failure(exc, after_kib)

    # Persist one intel record per observed API path/method.  Different bodies
    # with different semantic totals are the only justification for an oracle.
    by_key: dict[tuple[str, str], list[dict]] = {}
    for row in captures:
        if (blocking or row.get("error") or not row.get("status") or
                (row.get("diagnosis") or {}).get("stop")):
            continue
        by_key.setdefault((row["method"], row["path"]), []).append(row)
    records = []
    for (method, path), rows in by_key.items():
        filtered = [row for row in rows
                    if "filters" in (row.get("request_body_keys") or [])
                    or "filters" in (row.get("request_body") or "")]
        base = filtered[0] if filtered else rows[0]
        bodies = {row.get("request_body") for row in rows if row.get("request_body")}
        semantics = [row.get("semantic") for row in rows if row.get("semantic")]
        oracle = False
        reason = ""
        if len(bodies) >= 2 and len({json.dumps(item, sort_keys=True) for item in semantics}) >= 2:
            oracle = True
            reason = "same API path returned different semantic summaries for different legitimate request bodies"
        query_names = list(dict.fromkeys(name for row in rows for name in row["query_parameters"]))
        body_names = list(dict.fromkeys(name for row in rows for name in row["request_body_keys"]))
        record = intel.build_record(
            program=program, host=host, endpoint=base["url"], method=method,
            discovery_source="browser.capture", observed_status=base["status"],
            content_type=base["content_type"], title=title,
            observed_parameters=query_names,
            observed_body_parameters=body_names,
            supporting_evidence=[f"browser.capture:{capture_id}",
                                 f"status={base['status']}",
                                 f"semantic={base.get('semantic')}"],
            url_kind="observed", http_verified=True,
            final_status=base["status"], endpoint_valid=base["status"] < 400,
            waf_blocked=base.get("diagnosis", {}).get("kind") == "BLOCKED_WAF",
            confidence_score=0.9)
        record.update({
            "observation": {
                **{key: record.get(key) for key in ("observed_status", "final_status", "content_type",
                    "endpoint_valid", "waf_blocked", "authentication_required")},
                "role": "baseline", "at": captured_at, "evidence_path": str(evidence_path),
                "provenance": "browser.capture", "method": method, "url": base["url"],
                "request_body_sha256": hashlib.sha256((base.get("request_body") or "").encode()).hexdigest(),
                "blocking": {},
            },
            "browser_capture_id": capture_id,
            "browser_evidence_path": str(evidence_path),
            "request_body_template": base.get("request_body") or "",
            "request_body_schema": base.get("request_body_schema"),
            "semantic_oracle": oracle,
            "semantic_oracle_reason": reason,
            "semantic_oracle_evidence": [str(evidence_path)] if oracle else [],
            "semantic_oracle_at": captured_at if oracle else None,
            "semantic_oracle_detail": semantics if oracle else [],
        })
        intel.attach_request_metadata(
            record, body=base.get("request_body") or "",
            request_content_type=base.get("request_content_type") or "",
            response_body=base.get("excerpt") or "",
            request_evidence=[str(evidence_path)],
            response_evidence=[str(evidence_path)], role="baseline")
        intel.upsert(record)
        records.append({"method": method, "path": path,
                        "observed_body_parameters": body_names,
                        "semantic_oracle": oracle, "reason": reason,
                        "status": base["status"]})
    api_auth_only = bool(captures and not records and not blocking and all(
        (row.get("diagnosis") or {}).get("kind") == "AUTH_DENIED" for row in captures))
    return {"ok": not page_error and not blocking and not api_auth_only,
            "result": blocking.get("kind") or ("AUTH_DENIED" if api_auth_only else
                                                "OBSERVED" if not page_error else "TOOL_ERROR"),
            "capture_id": capture_id, "task_id": task_id,
            "agent_role": os.environ.get("WATCH_AGENT_ROLE", ""),
            "authenticated_session": (session or {}).get("provenance"),
            "evidence_path": str(evidence_path),
            "request_count": len(captures), "api_paths": records,
            "request_count_kind": "captured_same_origin_apis",
            "network_requests_admitted": network_requests,
            "network_responses": network_responses,
            "http_request_budget": request_limit, "budget_exhausted": budget_exhausted,
            "mem_available_before_kib": before_kib,
            "mem_available_after_kib": after_kib, "error": page_error,
            "blocking": blocking,
            "interaction": interaction_result,
            "reference_denied": reference_denied[:20],
            "scope_denied": scope_denied[:20]}
