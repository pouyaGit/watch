"""Coverage and test-evidence accounting.

The task collection is mutable: a deleted task must not erase the fact that a
target was already tested, and a task's ``completed`` status must not imply
that a real request was made.  This module keeps an append-only coverage record
and audits evidence files for HTTP request markers.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlparse

from . import config, db

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_LONGHEX = re.compile(r"/[0-9a-f]{16,}(?=/|$)", re.I)
_NUMBER = re.compile(r"/\d+(?=/|$)")


def normalize_path(path: str) -> str:
    """Collapse object identifiers so /user/1 and /user/2 are one target."""
    value = (path or "/").strip()
    if "://" in value:
        value = urlparse(value).path or "/"
    value = value.split("?", 1)[0].lower()
    value = _UUID.sub("/{id}", value)
    value = _LONGHEX.sub("/{id}", value)
    value = _NUMBER.sub("/{id}", value)
    value = re.sub(r"/{2,}", "/", value)
    return value.rstrip("/") or "/"


def coverage_key(program: str, host: str, path: str, category: str,
                 parameter: str = "", behavior: str = "", *, method: str = "",
                 location: str = "", context: str = "") -> str:
    """Identity for one tested input *and* one tested behavior.

    Both fields are optional so existing rows keep their key and legacy
    path/parameter coverage remains readable.
    """
    raw = "|".join((program or "", host or "", normalize_path(path),
                    category or "", (parameter or "").strip().lower(),
                    (behavior or "").strip().lower())).lower()
    if method or location:
        raw += "|" + method.lower() + "|" + location.lower()
    if context:
        raw += "|context=" + context
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def context_key(task: dict) -> str:
    """Principals/boundaries are distinct; observation timestamps are not."""
    metadata = task.get("metadata") or {}
    values = [task.get("authenticated_account") or task.get("auth_account") or "",
              task.get("owner_account") or "", metadata.get("security_boundary") or "",
              metadata.get("behavior_revision") if metadata.get("behavior_revision_evidence") else ""]
    return hashlib.sha256(repr(values).encode()).hexdigest()[:24] if any(values) else ""


def behavior_key(task: dict[str, Any]) -> str:
    """Normalize the security behavior a task actually exercised.

    This is deliberately conservative: it labels the *test class* recorded in
    the result contract, not a new vulnerability claim.
    """
    explicit = str(task.get("test_behavior") or "").strip().lower()
    if explicit:
        return explicit
    category = str(task.get("category") or task.get("agent_role") or "").upper()
    details = (task.get("result") or {}).get("details") or {}
    text = " ".join(str(details.get(key) or "") for key in
                    ("test_coverage", "observed_behavior", "actual_response"))
    text += " " + str((task.get("result") or {}).get("summary") or "")
    low = text.lower()
    if category == "WATCH_INJECTION":
        tested = {str(value).lower() for value in tested_parameters(task)}
        if tested & {"pfilter", "filter"}:
            return "injection_json_quote"
        if "json" in low and ("quote" in low or "quoting" in low)                 and not tested:
            return "injection_json_quote"
        if "quote" in low or "quoting" in low:
            return "injection_quote"
        if "boolean" in low:
            return "injection_boolean"
        if "timing" in low or "delay" in low or "time-based" in low:
            return "injection_timing"
        if "ssti" in low or "template" in low or "arithmetic" in low:
            return "injection_template"
        if "nosql" in low or "operator" in low:
            return "injection_nosql"
        if "error" in low:
            return "injection_error"
        return "injection_generic"
    if category == "WATCH_SSRF":
        if "redirect" in low:
            return "ssrf_redirect_control"
        if "callback" in low or "oob" in low:
            return "ssrf_callback"
        if "fetch" in low:
            return "ssrf_fetch_control"
        return "ssrf_generic"
    if category == "WATCH_XSS":
        from . import evidence
        scopes = evidence.test_scopes(task)
        if scopes:
            return ("xss_input_validation" if all(evidence.xss_observation(s)["input_rejected"]
                                                for s in scopes) else "xss_reflection")
        return "xss_generic"
    if category == "WATCH_IDOR_BAC":
        return "idor_cross_account"
    return (category.lower() or "unknown") + "_generic"


_REQUEST_URL = re.compile(
    r"(?im)^\s*(?:REQUEST:\s*)?(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(https?://[^\s]+)")
_REQUEST_TARGET = re.compile(
    r"(?im)^\s*(?:REQUEST:\s*)?(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(https?://[^\s]+|/[^\s]*)")
_URL_IN_TEXT = re.compile(r"https?://[^\s\)\]>]+")
_PARAM_CACHE: dict[str, list[str]] = {}
_SEARCH_INPUTS = {
    "q", "query", "search", "searchterm", "term", "terms", "keyword",
    "keywords", "filter", "pfilter", "sort", "sortby", "orderby",
}
_URL_NAME = re.compile(
    r"(?:url|uri|redirect|return|returnto|callback|webhook|dest|destination|"
    r"target|proxy|fetch|link|next|continue)", re.I)
_URL_VALUE = re.compile(r"^(?:https?://|//|/\S)", re.I)


def _endpoint_url_parameters(endpoint: str) -> list[str]:
    out = []
    for name, value in parse_qsl(urlparse(endpoint).query, keep_blank_values=True):
        if _URL_NAME.search(name) and _URL_VALUE.match(str(value or "").strip()):
            if name not in out:
                out.append(name)
    return out


def _text_urls(text: str) -> list[str]:
    found = (_REQUEST_TARGET.findall(str(text or "")) or
             _URL_IN_TEXT.findall(str(text or "")))
    return [value.rstrip(".,;") for value in found]


def _request_pair(task: dict[str, Any]) -> tuple[str, str] | None:
    """Return the baseline/test pair that belongs to this task's result."""
    details = (task.get("result") or {}).get("details") or {}
    base = _text_urls(details.get("baseline_request") or "")
    test = _text_urls(details.get("test_request") or "")
    if base and test:
        return base[0], test[0]
    evidence: list[str] = []
    for path in (task.get("result") or {}).get("evidence") or []:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for value in _REQUEST_URL.findall(text):
            value = value.rstrip(".,;")
            if value not in evidence:
                evidence.append(value)
    if len(evidence) >= 2:
        return evidence[0], evidence[1]
    if base and evidence:
        return base[0], evidence[0]
    return None


def _query_values(url: str) -> dict[str, str]:
    return {name: value for name, value in
            parse_qsl(urlparse(url).query, keep_blank_values=True)}


def tested_parameters(task: dict[str, Any]) -> list[str]:
    """Return the concrete inputs a task actually exercised, when provable.

    Primary evidence is the pair of real request URLs in the result/evidence;
    the changed query names identify the tested input.  A parameter name from
    crawl or target_intel is not enough on its own.
    """
    from . import evidence
    scopes = evidence.test_scopes(task)
    if scopes:
        return list(dict.fromkeys(scope["parameter"] for scope in scopes))
    if str(task.get("category") or "").upper() == "WATCH_XSS":
        return []
    explicit = str(task.get("parameter") or task.get("test_parameter") or "").strip()
    if explicit:
        return [explicit.lower()]
    task_id = str(task.get("task_id") or "")
    pair = _request_pair(task)
    if pair:
        base = _query_values(pair[0])
        values = _query_values(pair[1])
        result = sorted(name for name in set(base) | set(values)
                        if base.get(name) != values.get(name))[:8]
    else:
        intel = task.get("target_intel") or {}
        category = str(task.get("category") or "").upper()
        if category == "WATCH_SSRF":
            result = (list(intel.get("observed_url_parameters") or []) or
                      _endpoint_url_parameters(task.get("endpoint") or ""))
            if not result:
                text = " ".join(str(x or "") for x in (
                    (task.get("result") or {}).get("summary"),
                    (task.get("result") or {}).get("observed_behavior")))
                for name in ("redirect_uri", "redirect_url", "sysparm_url",
                             "os_destination", "callurl", "returnurl",
                             "return_url", "callback", "webhook",
                             "destination", "target"):
                    if re.search(rf"\b{re.escape(name)}\b", text, re.I):
                        result.append(name)
        elif category == "WATCH_INJECTION":
            names = [name for name, _value in parse_qsl(
                urlparse(task.get("endpoint") or "").query,
                keep_blank_values=True)]
            result = [name for name in names
                      if name.lower() in _SEARCH_INPUTS]
        else:
            result = []
    result = [str(item).strip().lower() for item in result if str(item).strip()]
    return result


NON_COVERAGE_OUTCOMES = {
    "blocked", "auth_required", "waf_block", "rate_limited", "access_denied",
    "auth_origin_mismatch", "inconclusive", "insufficient", "no_evidence",
    "untested", "not_applicable", "unknown", "out_of_scope",
    "superseded_scope", "feature_not_discovered", "discovery_incomplete",
}


def _coverage_row_counts(row: dict[str, Any]) -> bool:
    """Only a meaningful, eligible negative may suppress a future hypothesis."""
    if row.get("coverage_eligible") is False:
        return False
    if row.get("tested") is False:
        return False
    return str(row.get("outcome") or "") not in NON_COVERAGE_OUTCOMES


def record(task: dict[str, Any], *, tested: bool, outcome: str,
           at=None, retry_after_seconds: int = 0,
           validity: dict[str, Any] | None = None) -> None:
    """Remember one tested behavior and its concrete input when provable.

    ``tested`` is the request-execution fact.  ``coverage_eligible`` is the
    stricter question of whether the claimed security behavior was reached.
    Blocked/insufficient/inconclusive results keep a row for audit/dedup but
    never become vulnerability-class negative coverage.
    """
    host = (task.get("asset") or "").lower()
    # Each measured input/behavior gets its own durable row. Independent
    # outcomes are preserved even when a different input was inconclusive.
    parameter_results = (validity or {}).get("parameter_results") or []
    if parameter_results and not task.get("_coverage_scope"):
        for scope in parameter_results:
            scoped_task = {**task, "_coverage_scope": scope, "parameter": scope["parameter"],
                           "test_behavior": scope["behavior"], "method": scope["method"]}
            scoped_validity = {**(validity or {}), "parameter_results": [],
                               "status": scope["status"], "reasons": scope["reasons"],
                               "coverage_eligible": scope["coverage_eligible"],
                               "coverage_outcome": "tested" if scope["coverage_eligible"] else "inconclusive"}
            record(scoped_task, tested=tested, outcome=outcome, at=at,
                   retry_after_seconds=retry_after_seconds, validity=scoped_validity)
        return
    program = task.get("program_name") or ""
    category = task.get("category") or task.get("agent_role") or ""
    path = normalize_path(task.get("endpoint") or "/")
    scope = task.get("_coverage_scope") or {}
    parameters = [scope["parameter"]] if scope else tested_parameters(task)
    parameter = str(task.get("parameter") or (parameters[0] if len(parameters) == 1 else ""))
    parameter = parameter.strip().lower()
    behavior = behavior_key(task)
    intel = task.get("target_intel") or {}
    details = (task.get("result") or {}).get("details") or {}
    method = str(task.get("test_method") or task.get("method") or intel.get("method") or "GET").upper()
    location = scope.get("location") or task.get("test_location") or task.get("input_location") or ("body" if parameter and parameter in
               [str(p).lower() for p in intel.get("observed_body_parameters") or []] else "query")
    scoped = bool(scope or (parameter and (task.get("test_location") or task.get("input_location"))))
    behavior_text = str(details.get("test_coverage") or details.get("observed_behavior") or
                        (task.get("result") or {}).get("summary") or "")[:500]
    now = at or db.utcnow()
    until = now + timedelta(hours=72 if outcome not in ("waf_block", "auth_required")
                            else 24)
    # Execution alone never creates security coverage, including callers that
    # have no specialty decision (passive tools and observation adapters).
    coverage_eligible = False
    validity_status = "EXECUTED" if tested else "NOT_EXECUTED"
    validity_reasons: list[str] = []
    if isinstance(validity, dict):
        coverage_eligible = bool(tested and validity.get("coverage_eligible") and
                                 validity.get("status") == "VALID_NEGATIVE")
        validity_status = str(validity.get("status") or validity_status)
        validity_reasons = list(validity.get("reasons") or [])
        outcome = str(validity.get("coverage_outcome") or outcome)
        until = now + timedelta(hours=72 if coverage_eligible else
                                (24 if outcome in ("waf_block", "auth_required", "blocked")
                                 else 12))
    db.coverage().update_one(
        {"key": coverage_key(program, host, path, category, parameter, behavior,
                             method=method if scoped else "", location=location if scoped else "",
                             context=context_key(task))},
        {"$set": {"program": program, "host": host, "path": path,
                  "category": category, "parameter": parameter,
                  "parameters": parameters, "method": method,
                  "location": location, "behavior_key": behavior,
                  "behavior": behavior_text,
                  "scope_version": 2 if scoped else 1,
                  "scope_evidence": scope.get("evidence") or [],
                  "exchange_id": scope.get("exchange_id") or "",
                  "candidate_id": task.get("candidate_id") or "",
                  "context_key": context_key(task),
                  "evidence": list((task.get("result") or {}).get("evidence") or [])[:10],
                  "tested": bool(tested),
                  "coverage_eligible": coverage_eligible,
                  "outcome": outcome,
                  "validity_status": validity_status,
                  "validity_reasons": validity_reasons,
                  "task_id": task.get("task_id"),
                  "at": now, "until": until}},
        upsert=True)
    lab_access_denial = False
    if outcome == "access_denied":
        # In an isolated lab, an application 401/403 is a test result, not a
        # transport/WAF block.  A duplicate-signup 403 must not freeze every
        # unrelated path for an hour; production keeps the conservative rule.
        from . import lab_scope
        lab_access_denial = lab_scope.enabled()
    if (outcome in ("waf_block", "rate_limited", "access_denied", "auth_origin_mismatch")
            and not lab_access_denial):
        # Conservatively back off the host after an observed denial. This is
        # admission policy, not proof that every path has the same behavior.
        hours = 24 if outcome == "waf_block" else (1 if outcome in ('rate_limited','access_denied') else 12)
        until = now + timedelta(seconds=max(hours*3600, retry_after_seconds))
        db.coverage().update_one(
            {"key": coverage_key(program, host, "*", "*")},
            {"$set": {"program": program, "host": host, "path": "*",
                      "category": "*", "tested": False, "outcome": outcome,
                      "task_id": task.get("task_id"), "at": now,
                      "until": until}},
            upsert=True)
        record_zone_block(program, host, outcome, until=until,
                          reason=outcome, source_host=host)


def snapshot(program: str, at=None, *, context: str = "") -> dict[str, Any]:
    """All still-active coverage, split into path-wide and input-specific.

    Rows with ``parameters`` cover only those inputs.  Rows without it are
    legacy path/category coverage and are not silently expanded to every
    parameter on the endpoint.
    """
    now = at or db.utcnow()
    hosts: dict[str, Any] = {}
    paths: set[tuple[str, str, str]] = set()
    path_rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    parameters: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    behaviors: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    scoped_behaviors: dict[tuple, dict[str, Any]] = {}
    blocking = {"waf_block", "rate_limited", "access_denied", "auth_origin_mismatch"}
    for row in db.coverage().find({"program": program, "until": {"$gt": now}}):
        if row.get("path") == "*":
            if row.get("outcome") in blocking:
                hosts[row.get("host")] = row
            continue
        # Only a meaningful, eligible negative suppresses a future hypothesis.
        # Blocked/inconclusive/insufficient rows remain for audit and task-level
        # execution dedup, but not as vulnerability-class coverage.
        if not _coverage_row_counts(row):
            continue
        if str(row.get("context_key") or "") != context:
            continue
        key = (row.get("host") or "", row.get("path") or "/",
               row.get("category") or "")
        names = [str(item).strip().lower() for item in
                 (row.get("parameters") or []) if str(item).strip()]
        if row.get("parameter"):
            names.append(str(row["parameter"]).strip().lower())
        names = list(dict.fromkeys(names))
        path_rows[key] = row
        behavior = str(row.get("behavior_key") or "").strip().lower()
        if (not names or not behavior) and row.get("task_id"):
            task = db.tasks().find_one(
                {"task_id": row.get("task_id")},
                {"_id": 0, "task_id": 1, "category": 1, "endpoint": 1,
                 "parameter": 1, "result": 1, "target_intel": 1})
            if task:
                if not names:
                    names = [str(item).strip().lower() for item in
                             tested_parameters(task) if str(item).strip()]
                if not behavior:
                    candidate = behavior_key(task)
                    if not candidate.endswith("_generic") and candidate != "unknown_generic":
                        behavior = candidate
        if names and behavior:
            for name in names:
                if row.get("scope_version") == 2:
                    scoped_behaviors[(*key, name, behavior, row.get("method"), row.get("location"))] = row
                else:
                    behaviors[(*key, name, behavior)] = row
        elif names:
            for name in names:
                parameters[(key[0], key[1], key[2], name)] = row
        elif row.get("category") not in {"WATCH_XSS", "WATCH_INJECTION", "WATCH_SSRF"}:
            paths.add(key)
    return {"hosts": hosts, "paths": paths, "path_rows": path_rows,
            "parameters": parameters, "behaviors": behaviors,
            "scoped_behaviors": scoped_behaviors,
            "snapshot_at": now}


ZONE_BLOCK_OUTCOMES = {"waf_block", "rate_limited", "access_denied"}


def record_zone_block(program: str, host: str, outcome: str, *, until,
                      reason: str = "", source_host: str = "") -> dict[str, Any] | None:
    """Apply a parent-zone cooldown for a shared gateway/WAF decision.

    A Wien school host returns the same ``MA 01`` gateway 403 for every
    subdomain.  Host-level cooldown alone let the scheduler create one useless
    enrichment Task per school host forever.  The parent zone (one label up,
    never the registrable domain alone) is the correct admission unit when the
    denial is a shared gateway.
    """
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) < 4 or outcome not in ZONE_BLOCK_OUTCOMES:
        return None
    # Never let one blocked 4-label host freeze a whole program apex
    # (stadtrechnungshof.wien.gv.at must not block wien.gv.at).  A 4-label
    # host may only name a shared gateway zone such as schule.wien.at or
    # qa.indeed.net; deeper hosts may use their immediate parent.
    if len(parts) == 4 and parts[1] not in {"schule", "qa"}:
        return None
    zone = ".".join(parts[1:])
    row = {"_id": f"{program}|{zone}", "program": program, "zone": zone,
           "outcome": outcome, "reason": str(reason or outcome)[:500],
           "source_host": source_host or host, "at": db.utcnow(),
           "until": until}
    db.db()["waf_zones"].update_one({"_id": row["_id"]}, {"$set": row},
                                    upsert=True)
    return row


def zone_blocked(program: str, host: str, at=None) -> dict[str, Any] | None:
    now = at or db.utcnow()
    if getattr(now, "tzinfo", None):
        now = now.replace(tzinfo=None)
    parts = (host or "").lower().strip(".").split(".")
    for index in range(1, max(1, len(parts) - 1)):
        zone = ".".join(parts[index:])
        row = db.db()["waf_zones"].find_one({"_id": f"{program}|{zone}"})
        if not row:
            continue
        until = row.get("until")
        if getattr(until, "tzinfo", None):
            until = until.replace(tzinfo=None)
        if until and until > now:
            return row
    return None


def host_blocked(program: str, host: str, at=None) -> dict[str, Any] | None:
    now = at or db.utcnow()
    row = db.coverage().find_one({
        "program": program, "host": host, "path": "*",
        "outcome": {"$in": ["waf_block", "rate_limited", "access_denied", "auth_origin_mismatch"]},
        "until": {"$gt": now}})
    if row:
        return row
    zone = zone_blocked(program, host, at=now)
    if zone:
        return {"program": program, "host": zone.get("zone"), "path": "*",
                "outcome": zone.get("outcome"), "until": zone.get("until"),
                "zone_cooldown": True, "source_host": zone.get("source_host"),
                "reason": zone.get("reason")}
    return None


_TRANSPORT_FAILURE_MARKERS = (
    "ssl", "tls", "handshake", "proxyerror", "proxy error", "timeout",
    "timed out", "connection reset", "connection refused", "name or service",
    "nodename nor servname", "temporary failure in name resolution",
    "unreachable", "no route to host", "network is down",
)


def record_transport_failure(program: str, host: str, reason: str, *,
                             task_id: str = "", hours: int = 6) -> dict[str, Any]:
    """Remember a host-level transport failure so Discovery does not loop.

    A TLS/timeout failure is not a negative and not a WAF block: it is an
    operational dependency.  Record it once per host with a short TTL and let
    the Scheduler skip new work until the transport recovers.  The row is
    overwritten by the next failure; success does not need to delete it (the
    TTL does) but a verified observation clears it.
    """
    now = db.utcnow()
    key = f"{program}|{host}".lower()
    existing = db.db()["transport_failures"].find_one({"_id": key}) or {}
    # Escalating cooldown. A host that keeps failing transport with no verified
    # success in between (a success calls clear_transport_failure, which deletes
    # the row and resets the count) must not burn one task every `hours` window
    # forever: a permanently-dead/internal host (e.g. connection-refused infra)
    # backs off 6h -> 12h -> 24h -> 48h -> 96h -> 7d cap and effectively drops
    # out, while a one-off failure or a recovering host is unaffected.
    base = max(1, int(hours))
    count = int(existing.get("failure_count") or 0) + 1
    escalated = min(base * (2 ** min(count - 1, 5)), 24 * 7)
    row = {"_id": key, "program": program, "host": host,
           "reason": str(reason or "")[:500], "task_id": task_id,
           "at": now, "failure_count": count, "base_hours": base,
           "until": now + timedelta(hours=escalated)}
    db.db()["transport_failures"].update_one({"_id": key}, {"$set": row},
                                             upsert=True)
    return row


def clear_transport_failure(program: str, host: str) -> None:
    db.db()["transport_failures"].delete_one(
        {"_id": f"{program}|{host}".lower()})


def host_transport_blocked(program: str, host: str,
                           at=None) -> dict[str, Any] | None:
    now = at or db.utcnow()
    if getattr(now, "tzinfo", None):
        now = now.replace(tzinfo=None)
    row = db.db()["transport_failures"].find_one(
        {"_id": f"{program}|{host}".lower()})
    until = row.get("until") if row else None
    if getattr(until, "tzinfo", None):
        until = until.replace(tzinfo=None)
    if row and until and until > now:
        return row
    return None


def covered(program: str, host: str, path: str, category: str,
            at=None, parameter: str = "", behavior: str = "",
            method: str = "", location: str = "", context: str = "") -> dict[str, Any] | None:
    now = at or db.utcnow()
    parameter = (parameter or "").strip().lower()
    behavior = (behavior or "").strip().lower()
    common = {
        "until": {"$gt": now},
        "coverage_eligible": {"$ne": False},
        "tested": {"$ne": False},
        "outcome": {"$nin": list(NON_COVERAGE_OUTCOMES)},
    }
    common["context_key"] = context if context else {"$in": ["", None]}
    if method:
        common["method"] = method.upper()
    if location:
        common["location"] = location.lower()
    if parameter and behavior:
        return db.coverage().find_one({
            **common,
            "program": program, "host": host,
            "path": normalize_path(path), "category": category,
            "parameter": parameter, "behavior_key": behavior})
    if parameter:
        return db.coverage().find_one({
            **common,
            "program": program, "host": host,
            "path": normalize_path(path), "category": category,
            "$or": [{"parameter": parameter}, {"parameters": parameter}]})
    return db.coverage().find_one({
        **common,
        "program": program, "host": host,
        "path": normalize_path(path), "category": category})


_REQUEST_LINE = re.compile(
    r"(?im)(?:^|\s)(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(?:https?://|/|\.\.\.|->|→)")
_HTTP_STATUS = re.compile(r"(?im)(?:HTTP/\d(?:\.\d)?\s+\d{3}|HTTP\s+[1-5]\d\d|"
                          r"status\s*[:=]\s*\d{3}|->\s*\d{3}|"
                          r"\b\d{3}\s+(?:OK|Created|Found|Forbidden|"
                          r"Unauthorized|Not Found))")
_REQUEST_WORD = re.compile(r"(?im)\b\d+\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"
                           r"\b|\brequests?\s+used\b|\brequest\s+count\b")

TESTED_WITH_EVIDENCE = "TESTED_WITH_EVIDENCE"
NOT_TESTED = "NOT_TESTED"

CONCLUSIONS = (
    "CONFIRMED_VULNERABILITY", "CANDIDATE", "TESTED_NEGATIVE", "INCONCLUSIVE",
    "BLOCKED_AUTH", "BLOCKED_WAF", "RATE_LIMITED", "ACCESS_DENIED_UNCLASSIFIED",
    "NOT_SENT", "DISCOVERY_COMPLETE", "FEATURE_NOT_DISCOVERED",
    "ENDPOINT_NOT_FOUND", "OUT_OF_SCOPE", "TOOL_ERROR",
)
RESULT_FIELDS = (
    "baseline_request", "test_request", "actual_response", "expected_behavior",
    "observed_behavior", "test_coverage", "conclusion", "confidence",
)


def result_contract_missing(details: dict[str, Any] | None) -> list[str]:
    details = details or {}
    missing = []
    for field in RESULT_FIELDS:
        value = details.get(field)
        if value is None or str(value).strip() == "":
            missing.append(field)
    conclusion = str(details.get("conclusion") or "").upper()
    if conclusion and conclusion not in CONCLUSIONS:
        missing.append("conclusion_invalid")
    return missing


_WAF_MARKERS = ("waf", "incapsula", "cloudflare", "imperva", "ma 01",
                "wien digital", "request blocked", "access denied",
                "هر دو درخواست را بلاک", "بلاک شد", "دسترسی مسدود")


def _blocked_egress(summary: str) -> bool:
    low = (summary or "").lower()
    # A report that explicitly says "no WAF signal / none present / WAF absent"
    # is a negative result, not a block.  This keeps policy discussion from
    # creating a host-wide cooldown.
    if any(phrase in low for phrase in (
            "none present", "no waf", "waf absent", "without waf",
            "no signal", "بدون waf", "هیچ سیگنال", "سیگنالی نداشت")):
        return False
    return (any(marker in low for marker in _WAF_MARKERS)
            and any(word in low for word in ('blocked','denied','challenge','بلاک','مسدود','اجازه نداد')))


def conclusion_for(task: dict[str, Any], *, status: str, summary: str,
                   audit: dict[str, Any], details: dict[str, Any] | None = None) -> str:
    details = details or {}
    explicit = str(details.get("conclusion") or "").upper()
    if audit.get("target_host_mismatch") or audit.get("historical_evidence_only"):
        # A denial or successful exchange on another host is context, never
        # proof of execution/admission on the concrete task target.
        return "NOT_SENT"
    if audit.get('blocked_waf'):
        return 'BLOCKED_WAF'
    if audit.get('rate_limited'):
        return 'RATE_LIMITED'
    category = str(task.get("category") or "").upper()
    if category in {"WATCH_DISCOVERY", "WATCH_INVESTIGATION"}:
        # Discovery/mapping is not a vulnerability test.  A normal negative is
        # not a valid conclusion; require an explicit discovery/stop result.
        if explicit == "TESTED_NEGATIVE" or explicit == "CONFIRMED_VULNERABILITY":
            return "INCONCLUSIVE"
        if not explicit:
            return "INCONCLUSIVE"
    if explicit in CONCLUSIONS:
        # The evidence audit owns WAF classification.  A report that merely
        # *discusses* WAF policy ("no WAF signal here") must not turn a valid
        # negative result into a host-wide cooldown.
        if explicit == "TESTED_NEGATIVE" and (
                audit.get("blocked_waf") or _blocked_egress(summary)):
            return "BLOCKED_WAF"
        return explicit
    low = (summary or "").lower()
    if status == "blocked_auth":
        return "BLOCKED_AUTH"
    if any(word in low for word in ("out of scope", "خارج از scope", "ooscope")):
        return "OUT_OF_SCOPE"
    if any(word in low for word in ("nxdomain", "404", "not found", "endpoint not found",
                                    "صفحه 404", "هاست مرده")):
        return "ENDPOINT_NOT_FOUND"
    if status in {"failed", "timeout"}:
        return "TOOL_ERROR"
    if audit.get("tested_with_evidence"):
        return "TESTED_NEGATIVE"
    return "INCONCLUSIVE"


def audit_evidence(evidence: Iterable[str] | None,
                   details: dict[str, Any] | None = None, *,
                   expected_host: str = "", not_before: datetime | None = None) -> dict[str, Any]:
    """Inspect evidence files for a real request/response exchange.

    A status line or an agent's claimed request count is not enough. The
    evidence must contain both a concrete HTTP request and a response marker.
    """
    evidence = list(evidence or [])
    files: list[Path] = []
    for raw in evidence or []:
        path = Path(str(raw))
        if not path.is_absolute() and not path.exists():
            # Historical agent evidence paths are relative to the agent
            # workspace.  The same artifact is mirrored under the reports root.
            report_copy = config.REPORTS / str(raw)
            if report_copy.exists():
                path = report_copy
        if path.is_dir():
            files.extend(p for p in path.rglob("*") if p.is_file())
        elif path.is_file():
            files.append(path)
    text = ""
    measured_at: list[datetime] = []
    unknown_time = False
    for path in files[:50]:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")[:200000]
            text += "\n" + content
            if not_before and _REQUEST_LINE.search(content):
                stamps = re.findall(r"(?im)^TIMESTAMP:\s*([^\n]+)", content)
                if not stamps:
                    unknown_time = True
                for stamp in stamps:
                    try:
                        when = datetime.fromisoformat(stamp.strip().replace("Z", "+00:00"))
                        measured_at.append(when.astimezone(timezone.utc).replace(tzinfo=None)
                                           if when.tzinfo else when)
                    except ValueError:
                        unknown_time = True
        except OSError:
            continue
    boundary = (not_before.astimezone(timezone.utc).replace(tzinfo=None)
                if isinstance(not_before, datetime) and not_before.tzinfo else not_before)
    no_current_request = ((details or {}).get("request_count") == 0 or
                          str((details or {}).get("conclusion") or "").upper() == "NOT_SENT")
    historical_only = bool(no_current_request and measured_at and not unknown_time
                           and isinstance(boundary, datetime) and max(measured_at) < boundary)
    observed_hosts: set[str] = set()
    mismatch = False
    if expected_host:
        # Keep legacy relative transcripts readable. Absolute request blocks
        # bind transport results and denial signals to their measured host.
        blocks = list(re.finditer(
            r"(?im)^\s*(?:REQUEST:\s*)?(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://\S+|/\S*)", text))
        local_blocks = []
        for i, match in enumerate(blocks):
            host = urlparse(match.group(1)).hostname
            if host:
                observed_hosts.add(host.lower())
            if not host or host.lower() == expected_host.lower():
                local_blocks.append(text[match.start():blocks[i + 1].start()
                                         if i + 1 < len(blocks) else len(text)])
        mismatch = bool(observed_hosts and expected_host.lower() not in observed_hosts)
        if observed_hosts:
            text = "\n".join(local_blocks) if not mismatch else ""
    # A local proxy denial proves that the target request was not admitted.
    blocks = re.split(r"(?im)(?=^(?:REQUEST:\s*)?(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+)", text)
    text = "\n".join(block for block in blocks if not re.search(
        r"(?im)^TRANSPORT:\s*not_sent\b", block))
    requests = len(_REQUEST_LINE.findall(text))
    statuses = len(_HTTP_STATUS.findall(text))
    words = len(_REQUEST_WORD.findall(text))
    try:
        structured = int((details or {}).get("requests") or 0)
    except (ValueError, TypeError):
        structured = 0
    tested = bool(files and requests > 0 and statuses > 0)
    request_count = requests
    if structured and requests:
        request_count = max(requests, structured)
    historical_request_count = request_count if historical_only else 0
    if historical_only:
        tested = False
        request_count = 0
    return {
        "files": len(files),
        "bytes": len(text),
        "request_lines": requests,
        "status_lines": statuses,
        "request_words": words,
        "structured_requests": structured,
        "request_count": request_count,
        "request_count_kind": "retained_evidence_exchanges",
        "historical_request_count": historical_request_count,
        "historical_evidence_only": historical_only,
        "tested": tested,
        "tested_with_evidence": tested,
        "criterion": TESTED_WITH_EVIDENCE if tested else NOT_TESTED,
        "evidence_paths": [str(path) for path in files[:50]],
        "target_host_mismatch": mismatch,
        "observed_request_hosts": sorted(observed_hosts),
        "blocked_waf": not historical_only and bool(re.search(r'(?im)^(?:DIAGNOSIS:.*"kind":\s*"BLOCKED_WAF"|STOP_REASON:\s*BLOCKED_WAF)', text)),
        "rate_limited": not historical_only and bool(re.search(r'(?im)^(?:DIAGNOSIS:.*"kind":\s*"RATE_LIMITED"|STOP_REASON:\s*RATE_LIMITED)', text)),
    }


BLOCKED_CONCLUSIONS = {'BLOCKED_WAF','RATE_LIMITED','ACCESS_DENIED_UNCLASSIFIED','NOT_SENT','TOOL_ERROR','OUT_OF_SCOPE','BLOCKED_AUTH','ENDPOINT_NOT_FOUND'}


def completion_contract(task: dict, details: dict, audit: dict, conclusion: str) -> dict:
    """Use an honest stop schema instead of inventing baseline/test responses."""
    non_http = task.get('category') in {'WATCH_PRIORITIZER','WATCH_SECURITY_RESEARCH',
                                        'AUTH_LOGIN','VALIDATION','WATCH_DISCOVERY',
                                        'WATCH_INVESTIGATION'}
    discovery = conclusion in {'DISCOVERY_COMPLETE', 'FEATURE_NOT_DISCOVERED',
                               'ENDPOINT_NOT_FOUND'}
    # A transport failure never produced an HTTP exchange.  It still needs an
    # honest stop record, but not the baseline/test/response fields that only
    # a completed exchange can provide.  Without this branch, every SSLError/
    # timeout enrichment task was forced to needs_review forever.
    transport_stop = conclusion in {'TOOL_ERROR', 'NOT_SENT',
                                    'ACCESS_DENIED_UNCLASSIFIED'}
    if conclusion in BLOCKED_CONCLUSIONS or transport_stop:
        kind='stopped'
        required=['observed_behavior','test_coverage','stop_reason','confidence']
    elif discovery:
        kind='discovery'
        required=['observed_behavior','test_coverage','confidence']
    elif non_http:
        kind='non_http'
        required=['observed_behavior','test_coverage','confidence']
    else:
        kind='http'
        required=list(RESULT_FIELDS)
    missing=[k for k in required if details.get(k) is None or str(details[k]).strip()=='']
    if conclusion not in CONCLUSIONS: missing.append('conclusion_invalid')
    explicit_ref = str(details.get('http_evidence_reference') or '').strip()
    explicit_ref_ok = bool(explicit_ref and Path(explicit_ref).is_file())
    # An INCONCLUSIVE transport attempt may legitimately have an evidence file
    # with a request line but no response line.  The agent records that file in
    # http_evidence_reference; trust the explicit path for a stop result rather
    # than reclassifying every TLS/timeout failure as an operator review.
    stop_with_ref = (conclusion in {'INCONCLUSIVE', 'TOOL_ERROR'}
                     and bool(str(details.get('stop_reason') or '').strip())
                     and explicit_ref_ok)
    if (kind == 'http' and not audit.get('tested_with_evidence')
            and not stop_with_ref
            and not (explicit_ref_ok and conclusion == 'INCONCLUSIVE')):
        missing.append('http_evidence_reference')
    if (kind == 'discovery' and
            task.get('category') not in {'WATCH_DISCOVERY', 'WATCH_INVESTIGATION'} and
            not audit.get('tested_with_evidence') and not explicit_ref_ok):
        # An enrichment task is a discovery step for a real hunt.  It may use a
        # non-request output only when the category is the new read-only
        # discovery/mapping lane, or when it has an explicit retained browser
        # capture artifact (JSON, not a request/status transcript).
        missing.append('http_evidence_reference')
    if kind in {'non_http', 'discovery'} and not (
            audit.get('files') or details.get('output_reference')):
        missing.append('output_reference')
    if kind=='stopped' and conclusion not in {'NOT_SENT','OUT_OF_SCOPE','BLOCKED_AUTH'} and not audit.get('files'): missing.append('evidence_reference')
    return {'kind':kind,'required':required,'missing':missing,'complete':not missing}


def classify_outcome(summary: str, *, tested: bool, path: str = "") -> str:
    low = (summary or "").lower()
    if "403" in low and any(word in low for word in
                            ("waf", "block", "zugriff", "ma 01", "imperva",
                             "بلاک", "مسدود")):
        return "waf_block"
    if any(word in low for word in ("session expired", "login required",
                                    "authentication required", "auth required")):
        return "auth_required"
    if any(word in low for word in ("static", "documentation", "docs page",
                                    "no parameters", "not applicable",
                                    "no upload", "marketing page", "recon",
                                    "استاتیک", "بدون پارامتر", "صفحه داک",
                                    "مارکتینگ", "فقط فرم")):
        return "not_applicable"
    if path and normalize_path(path) in ("/de-de", "/en-us", "/uk-ua", "/lp"):
        return "not_applicable"
    return "tested" if tested else "untested"
