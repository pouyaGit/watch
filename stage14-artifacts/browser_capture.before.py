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

from . import auth, config, db, intel

CHROMIUM = os.environ.get(
    "BUGHUNT_CHROMIUM",
    "/root/.cache/ms-playwright/chromium-1234/chrome-linux64/chrome")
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


def _redact_text(text: str, limit: int = 500) -> str:
    text = config.redact(text or "")
    text = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "<email>", text)
    text = re.sub(r"\b[A-Za-z0-9_+/=-]{40,}\b", "<opaque-value>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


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


def _body_keys(body: str) -> list[str]:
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


def capture(program: str, host: str, url: str, *, wait_ms: int = 10000,
            max_api: int = 30, capture_id: str | None = None) -> dict:
    """Navigate once in an isolated context and retain same-origin API evidence."""
    host = (host or "").strip().lower()
    parsed = urlparse(url if "://" in url else f"https://{host}")
    if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() != host:
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "URL host mismatch"}
    if not auth.host_in_program_scope(program, host):
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "host outside program scope"}
    before_kib = _mem_available_kib()
    if before_kib and before_kib < 1_500_000:
        return {"ok": False, "result": "RESOURCE_GUARD",
                "reason": "MemAvailable below 1.5 GiB; browser capture skipped",
                "mem_available_kib": before_kib}
    capture_id = capture_id or (f"browser-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-"
                                f"{secrets.token_hex(3)}")
    started = datetime.now(timezone.utc)
    captures: list[dict] = []
    page_error = ""
    title = ""
    body_text = ""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=CHROMIUM,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                      "--disable-extensions", "--disable-background-networking",
                      "--js-flags=--max-old-space-size=256"])
            context = browser.new_context(viewport={"width": 1280, "height": 720},
                                          service_workers="block")
            page = context.new_page()
            page.route("**/*", lambda route: route.abort()
                       if route.request.resource_type in ("image", "media", "font")
                       else route.continue_())

            def on_response(response):
                if len(captures) >= max_api:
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
                        "request_body_keys": _body_keys(request.post_data or ""),
                        "request_content_type": request.headers.get("content-type", ""),
                        "status": response.status,
                        "content_type": content_type,
                        "response_sha256": hashlib.sha256(raw).hexdigest()[:32],
                        "response_schema": _schema(data) if data is not None else None,
                        "semantic": _semantic_summary(data),
                        "excerpt": _redact_text(text, 500),
                    })
                except Exception as exc:
                    captures.append({"method": request.method, "url": response.url,
                                     "error": type(exc).__name__})

            page.on("response", on_response)
            response = page.goto(url, wait_until="domcontentloaded", timeout=30000)
            page.wait_for_timeout(max(0, min(int(wait_ms), 20000)))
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
    evidence_dir = config.REPORTS / "evidence" / "browser"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = evidence_dir / f"{capture_id}.json"
    evidence = {
        "capture_id": capture_id, "program": program, "host": host,
        "url": url, "started_at": started.isoformat(),
        "captured_at": captured_at.isoformat(),
        "mem_available_before_kib": before_kib,
        "mem_available_after_kib": after_kib,
        "request_count": len(captures), "captures": captures,
        "title": title, "body_excerpt": _redact_text(body_text, 500),
        "error": page_error,
    }
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    evidence_path.chmod(0o640)

    # Persist one intel record per observed API path/method.  Different bodies
    # with different semantic totals are the only justification for an oracle.
    by_key: dict[tuple[str, str], list[dict]] = {}
    for row in captures:
        if row.get("error") or not row.get("status"):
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
            waf_blocked=False, confidence_score=0.9)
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
            "request_body_schema": base.get("response_schema"),
            "semantic_oracle": oracle,
            "semantic_oracle_reason": reason,
            "semantic_oracle_evidence": [str(evidence_path)] if oracle else [],
            "semantic_oracle_at": captured_at if oracle else None,
            "semantic_oracle_detail": semantics if oracle else [],
        })
        intel.upsert(record)
        records.append({"method": method, "path": path,
                        "observed_body_parameters": body_names,
                        "semantic_oracle": oracle, "reason": reason,
                        "status": base["status"]})
    return {"ok": not page_error, "result": "OBSERVED" if not page_error else "TOOL_ERROR",
            "capture_id": capture_id, "evidence_path": str(evidence_path),
            "request_count": len(captures), "api_paths": records,
            "mem_available_before_kib": before_kib,
            "mem_available_after_kib": after_kib, "error": page_error}
