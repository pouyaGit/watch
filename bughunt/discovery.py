"""Bounded API/resource discovery from existing Watch evidence.

Only concrete, already observed application paths are eligible:

* verified Target Intel records (HTTP/browser observations);
* Watch ``endpoints`` rows, including ``params_from_crawl`` / x8 state;
* Watch ``urls`` rows with their ``sources`` (katana, http-seed, x8, ...);
* browser-captured request/response records;
* historical paths in the same API family.

Generated sibling, sub-resource and object-shaped paths are intentionally
not produced.  The production runs showed their concrete cost: bounded
DigiCert sibling probes returned 401/404 and never produced a testable
hypothesis, while the real application surfaces were already in retained
evidence.  A plan is capped at ``MAX_PATHS`` read-only GET candidates and is
dispatched as one ``WATCH_DISCOVERY`` task, never as a vulnerability hunt.
Every candidate still goes through live Program scope, host-cooldown,
existing-task and resource checks before a task is created.

The vocabulary is neutral REST resource/structure language.  No target-specific
endpoint or benchmark answer is embedded here.
"""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import auth, config, coverage, db, hypotheses, intel, openbot, tasks

MAX_PATHS = 12
MAX_PLANS_PER_TICK = 1
FAMILY_HOST_LIMIT = 40

# Neutral REST nouns.  These are generic resource names, not answers: a plan
# only uses them as siblings of a family that the target already exposes.
NEUTRAL_RESOURCES = (
    "accounts", "admin", "audit", "billing", "catalog", "comments", "config",
    "customers", "documents", "downloads", "events", "exports", "files",
    "groups", "health", "imports", "invoices", "jobs", "logs", "members",
    "messages", "metrics", "notifications", "orders", "payments",
    "permissions", "previews", "products", "profiles", "projects", "reports",
    "roles", "sessions", "settings", "status", "tasks", "teams", "tokens",
    "transactions", "uploads", "users", "webhooks",
)
NEUTRAL_SUBRESOURCES = (
    "import", "export", "preview", "download", "upload", "history", "members",
    "permissions", "settings", "status", "metadata", "summary", "search",
)
METHOD_LIKE = {
    "get", "list", "create", "update", "delete", "search", "find", "fetch",
    "set", "add", "remove", "by", "with", "load", "save", "query", "view",
    "index", "read", "write", "put", "post", "patch", "select", "detail",
}
VERSION_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.I)
API_MARKERS = ("api", "rest", "graphql", "gql")
STATIC_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|"
    r"pdf|zip|gz|tar|tgz|rar|7z|exe|dmg|apk|jar|war|bin|iso|txt|xml|csv)$",
    re.I)
AUTH_RE = re.compile(
    r"(?:login|logout|signin|sign-in|signup|sign-up|register|auth|oauth2?|"
    r"token|password|passwd|reset|forgot|change|otp|mfa|2fa|session|"
    r"captcha|verify|verification|activate)", re.I)
NOISE_RE = re.compile(
    r"(?:^|/)(?:signals?|beacon|telemetry|analytics|tracking|pixel|"
    r"impression|cdn-cgi|_incapsula|favicon|robots|sitemap|manifest|"
    r"service-worker|sw\.js)(?:/|$|\.)", re.I)


def _text(value: Any) -> str:
    return str(value or "").strip()


def _segments(path: str) -> list[str]:
    return [part for part in (path or "").split("/") if part]


def _api_prefix(path: str) -> tuple[str, list[str]] | None:
    """Return (prefix, resource segments) for an API-like path."""
    parts = _segments(path)
    low = [part.lower() for part in parts]
    marker = next((index for index, part in enumerate(low)
                   if part in API_MARKERS), None)
    if marker is None:
        # Versioned API roots such as /v2/book/service are common; treat the
        # version itself as the family boundary, not the resource "service".
        if parts and VERSION_RE.match(parts[0]):
            marker = 0
        else:
            return None
    end = marker + 1
    # Include a version segment (/api/v1), but not a resource name.
    if end < len(parts) and VERSION_RE.match(parts[end]):
        end += 1
    prefix = "/" + "/".join(parts[:end])
    return prefix, parts[end:]


def _is_api_record(record: dict[str, Any]) -> bool:
    content_type = str(record.get("content_type") or "").lower()
    path = str(record.get("normalized_endpoint") or record.get("endpoint") or "/")
    return ("json" in content_type or "graphql" in content_type or
            _api_prefix(path) is not None)


def _usable(record: dict[str, Any]) -> bool:
    if record.get("observation_level") != "http_verified":
        return False
    if record.get("endpoint_valid") is False or record.get("waf_blocked") is True:
        return False
    status = record.get("final_status") or record.get("observed_status")
    if status in (404, 410, 429):
        return False
    if status is not None and not isinstance(status, int):
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None
    return status is None or status < 400 or status in (400, 401, 403, 405, 422)


def _record_path(record: dict[str, Any]) -> str:
    return str(record.get("normalized_endpoint") or
               urlsplit(str(record.get("endpoint") or "")).path or "/")


def _verified(program: str, host: str = "") -> list[dict[str, Any]]:
    query: dict[str, Any] = {"program": program,
                             "observation_level": "http_verified"}
    if host:
        query["host"] = host
    rows = []
    for row in db.target_intel().find(query, {"_id": 0}).sort(
            "updated_at", -1).limit(4000):
        if _usable(row) and _is_api_record(row):
            rows.append(row)
    return rows


def _watch_paths(program: str, host: str = "") -> list[dict[str, Any]]:
    """Observed/historical paths with their recon provenance."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    query: dict[str, Any] = {"program_name": program}
    if host:
        query["subdomain"] = host
    for row in db.watch()["endpoints"].find(
            query, {"subdomain": 1, "path": 1, "example_url": 1,
                    "params": 1, "params_from_crawl": 1,
                    "x8_checked": 1, "hit_count": 1}).sort(
                    "hit_count", -1).limit(6000):
        path = str(row.get("path") or "/")
        if not _api_prefix(path) or STATIC_RE.search(path) or NOISE_RE.search(path):
            continue
        key = (str(row.get("subdomain") or "").lower(), path)
        out[key] = {
            "host": key[0], "path": path,
            "url": row.get("example_url") or f"https://{key[0]}{path}",
            "source": "endpoints",
            "params": list(row.get("params") or row.get("params_from_crawl") or []),
            "x8_checked": bool(row.get("x8_checked")),
            "hit_count": int(row.get("hit_count") or 0),
        }
    for row in db.watch()["urls"].find(
            {**query, "params": {"$type": "array", "$ne": []}},
            {"subdomain": 1, "url": 1, "path": 1, "params": 1,
             "sources": 1}).sort("last_update", -1).limit(6000):
        url = str(row.get("url") or "")
        parsed = urlsplit(url)
        path = parsed.path or str(row.get("path") or "/")
        if not _api_prefix(path) or STATIC_RE.search(path) or NOISE_RE.search(path):
            continue
        key = ((parsed.hostname or row.get("subdomain") or "").lower(), path)
        if not key[0]:
            continue
        existing = out.get(key) or {}
        out[key] = {
            **existing,
            "host": key[0], "path": path,
            "url": existing.get("url") or url.split("?", 1)[0],
            "source": "urls",
            "sources": list(row.get("sources") or []),
            "params": list(dict.fromkeys(
                list(existing.get("params") or []) +
                list(row.get("params") or []))),
            "hit_count": existing.get("hit_count", 0),
        }
    return list(out.values())


def _resource_names(records: Iterable[dict[str, Any]],
                    paths: Iterable[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    for value in list(records) + list(paths):
        path = value.get("normalized_endpoint") or value.get("path") or "/"
        parsed = _api_prefix(path)
        if not parsed:
            continue
        for part in parsed[1]:
            low = part.lower()
            if (low in METHOD_LIKE or VERSION_RE.match(part) or
                    part.isdigit() or len(part) < 3 or len(part) > 40 or
                    AUTH_RE.search(part) or "%" in part or "{" in part):
                continue
            if low not in names:
                names.append(low)
    return names


def _singular_plural(name: str) -> list[str]:
    out = [name]
    if name.endswith("ies") and len(name) > 3:
        out.append(name[:-3] + "y")
    elif name.endswith("ses") and len(name) > 3:
        out.append(name[:-2])
    elif name.endswith("s") and len(name) > 3:
        out.append(name[:-1])
    else:
        out.append(name + "s")
    return list(dict.fromkeys(value for value in out if value))


def _family_key(path: str) -> str:
    parsed = _api_prefix(path)
    return parsed[0].lower() if parsed else ""


def _families(program: str, host: str = "") -> list[dict[str, Any]]:
    records = _verified(program, host)
    paths = _watch_paths(program, host)
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        path = _record_path(record)
        prefix = _family_key(path)
        if not prefix:
            continue
        key = ((record.get("host") or "").lower(), prefix)
        group = grouped.setdefault(key, {
            "program": program, "host": key[0], "prefix": prefix,
            "records": [], "paths": [], "methods": set(),
            "requires_auth": False, "object_ids": set(),
        })
        group["records"].append(record)
        group["methods"].update(str(m).upper() for m in
                                (record.get("methods") or [record.get("method") or "GET"]))
        group["object_ids"].update(str(value) for value in
                                   (record.get("observed_object_ids") or []))
        status = record.get("final_status") or record.get("observed_status")
        if record.get("authentication_required") is True or status in (401, 403):
            group["requires_auth"] = True
    for row in paths:
        prefix = _family_key(row["path"])
        if not prefix:
            continue
        key = (row["host"].lower(), prefix)
        group = grouped.get(key)
        if not group:
            continue  # a family needs at least one verified observation
        group["paths"].append(row)
    families = []
    for group in grouped.values():
        # A single verified route is usually a status/health shell.  Require a
        # second observed route or an explicit JSON API observation.
        json_seen = any("json" in str(rec.get("content_type") or "").lower()
                        for rec in group["records"])
        if len(group["records"]) < 2 and not json_seen:
            continue
        group["methods"] = sorted(group["methods"])
        group["object_ids"] = sorted(group["object_ids"])[:20]
        group["records"] = group["records"][:40]
        group["paths"] = group["paths"][:80]
        families.append(group)
    families.sort(key=lambda item: (item["requires_auth"],
                                    len(item["records"]),
                                    len(item["paths"])), reverse=True)
    return families[:FAMILY_HOST_LIMIT]


def _known_paths(program: str, host: str) -> set[str]:
    known: set[str] = set()
    for record in db.target_intel().find(
            {"program": program, "host": host},
            {"normalized_endpoint": 1, "endpoint": 1}).limit(5000):
        known.add(coverage.normalize_path(
            record.get("normalized_endpoint") or record.get("endpoint") or "/"))
    for row in db.tasks().find(
            {"program_name": program, "asset": host},
            {"endpoint": 1, "status": 1}).limit(5000):
        if row.get("status") not in {"cancelled", "rejected"}:
            known.add(coverage.normalize_path(row.get("endpoint") or "/"))
    # Watch endpoint rows are reconnaissance, not verified execution history.
    # A historical path may still be a useful bounded GET; only Target Intel
    # and durable Tasks prove that this pipeline already observed/tested it.
    return known


def candidates_for_family(family: dict[str, Any], *, limit: int = MAX_PATHS) -> list[dict[str, Any]]:
    """Build a bounded, evidence-ranked candidate list for one family."""
    host = family["host"]
    prefix = family["prefix"].rstrip("/")
    known = _known_paths(family["program"], host)
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(path: str, reason: str, evidence: list[str], confidence: float,
            source: str = "sibling") -> None:
        path = "/" + "/".join(_segments(path))
        if not path or path in seen:
            return
        if "%" in path or "{" in path:
            return
        normalized = coverage.normalize_path(path)
        if normalized in known and source not in {"historical", "verified"}:
            return
        if STATIC_RE.search(path) or NOISE_RE.search(path):
            return
        seen.add(path)
        candidates.append({
            "path": path, "url": f"https://{host}{path}",
            "method": "GET", "reason": reason,
            "evidence": evidence[:6], "confidence": confidence,
            "source": source,
        })

    # 0. Verified working endpoints first.  Re-observing the exact response
    #    that already produced a 2xx is productive evidence acquisition; a
    #    guessed sibling is not.  Anonymous only (authenticated surfaces have
    #    their own exact-path Task so Guard can pin method/path).
    verified_seen = False
    for record in family["records"]:
        status = record.get("final_status") or record.get("observed_status")
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            continue
        if not (200 <= status_int < 300):
            continue
        if str(record.get("method") or "GET").upper() not in {"GET", "HEAD"}:
            continue
        if record.get("authentication_required") is True:
            continue
        verified_seen = True
        path = _record_path(record)
        if not path or path == "/" or STATIC_RE.search(path) or NOISE_RE.search(path):
            continue
        params = list(record.get("observed_parameters") or []) + list(
            record.get("observed_body_parameters") or [])
        if not params and re.search(
                r"(?:config|locales|version|manifest|health|status|loader|"
                r"environment)(?:/|$)", path, re.I):
            # App bootstrap/config responses are not investigation surfaces.
            continue
        add(path, f"verified working application response (HTTP {status_int})",
            [f"verified:{path}", str(record.get("evidence_path") or "")],
            0.90, "verified")

    # When the family already has a real 2xx endpoint, re-observe that exact
    # endpoint instead of spending the Task budget on generated names.  The
    # 2026-11-12 DigiCert discovery spent 12 requests on generated names and
    # produced one config endpoint plus eleven 401s; that is not evidence
    # acquisition.  There is no generated fallback below.
    if candidates:
        candidates.sort(key=lambda item: (-item["confidence"], len(item["path"])))
        return candidates[:limit]
    if verified_seen:
        # Real 2xx evidence exists, but only for bootstrap/config endpoints.
        # Do not fall back to generated sibling names for this family.
        return []

    # 1. Historical paths already observed elsewhere in this family.
    for row in sorted(family["paths"], key=lambda item: item.get("hit_count", 0),
                      reverse=True):
        path = row["path"]
        if AUTH_RE.search(path):
            continue
        if coverage.normalize_path(path) in known:
            continue
        add(path, "historical recon path in the same observed API family",
            [f"{row.get('source')}:{path}"] +
            [f"{row.get('source')}:{src}" for src in row.get("sources") or []],
            0.72, "historical")

    # Generated sibling/sub-resource names are intentionally NOT created.
    # The production 2026-11-11/12 runs showed the concrete cost: bounded
    # DigiCert sibling probes returned 401/404 and never produced a testable
    # hypothesis.  A Candidate endpoint must come from a real response, a
    # retained browser request or a Watch-observed URL.  Do not invent paths.

    candidates.sort(key=lambda item: (-item["confidence"],
                                      item["source"] != "historical",
                                      len(item["path"])))
    return candidates[:limit]


def plan(program: str | None = None, *, host: str = "",
         limit: int = MAX_PATHS) -> dict[str, Any]:
    """Read-only discovery plan for current production programs."""
    limit = min(int(limit or MAX_PATHS),
                max(1, config.get_int("BUGHUNT_DISCOVERY_MAX_PATHS", MAX_PATHS)))
    programs = [program] if program else db.program_names()
    plans = []
    for name in programs:
        for family in _families(name, host):
            candidates = candidates_for_family(family, limit=limit)
            if not candidates:
                continue
            plans.append({
                "program": name, "host": family["host"],
                "prefix": family["prefix"],
                "requires_auth": family["requires_auth"],
                "methods": family["methods"],
                "content_types": sorted({str(rec.get("content_type") or "")
                                        for rec in family["records"] if rec.get("content_type")}),
                "observed_count": len(family["records"]),
                "historical_count": len(family["paths"]),
                "observed_resources": _resource_names(family["records"],
                                                      family["paths"])[:20],
                "evidence": [
                    f"{rec.get('discovery_source')}:{rec.get('endpoint')}"
                    for rec in family["records"][:5]],
                "candidates": candidates,
            })
    plans.sort(key=lambda item: (item["requires_auth"],
                                 item["observed_count"],
                                 len(item["candidates"])), reverse=True)
    return {"at": db.iso(), "programs": programs, "plans": plans,
            "plan_count": len(plans),
            "candidate_count": sum(len(item["candidates"]) for item in plans)}


def _discovery_role(plan_item: dict[str, Any]) -> str:
    """Route read-only discovery to an existing specialist when available."""
    requires_auth = bool(plan_item.get("requires_auth"))
    resources = " ".join(plan_item.get("observed_resources") or []).lower()
    candidates = " ".join(row.get("path") or "" for row in plan_item["candidates"]).lower()
    workflow = any(word in resources + " " + candidates for word in (
        "invoice", "order", "payment", "cart", "checkout", "quote",
        "transaction", "wallet", "billing"))
    if requires_auth or workflow:
        preferred = ["WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC",
                     "WATCH_MASS_ASSIGNMENT", "WATCH_AUTH_SESSION"]
    elif any("json" in str(content).lower()
             for content in plan_item.get("content_types") or []):
        preferred = ["WATCH_INJECTION", "WATCH_SSRF", "WATCH_XSS"]
    else:
        preferred = ["WATCH_XSS", "WATCH_INJECTION", "WATCH_SSRF"]
    for role in preferred:
        if openbot.role_available(role):
            return role
    for role in ("WATCH_PRIORITIZER", "WATCH_SECURITY_RESEARCH"):
        if openbot.role_available(role):
            return role
    return "WATCH_PRIORITIZER"


def _open_discovery(program: str, host: str) -> bool:
    if db.tasks().find_one({
            "program_name": program, "asset": host,
            "category": {"$in": ["WATCH_DISCOVERY", "WATCH_INVESTIGATION"]},
            "status": {"$in": ["queued", "assigned", "running"]}}):
        return True
    # A needs_review row is a completed/stopped investigation, not an active
    # lease.  Keep it blocking only for one day so an operator review cannot
    # freeze a host forever.
    return bool(db.tasks().find_one({
        "program_name": program, "asset": host,
        "category": {"$in": ["WATCH_DISCOVERY", "WATCH_INVESTIGATION"]},
        "status": "needs_review",
        "created_at": {"$gte": db.utcnow() - timedelta(hours=24)}}))


def _recent_discovery(program: str, host: str) -> bool:
    hours = max(1, config.get_int("BUGHUNT_DISCOVERY_INTERVAL_HOURS", 12))
    return bool(db.tasks().find_one({
        "program_name": program, "asset": host,
        "category": "WATCH_DISCOVERY",
        "status": {"$in": ["completed", "needs_review", "blocked_waf",
                            "blocked_rate_limit"]},
        "created_at": {"$gte": db.utcnow() - timedelta(hours=hours)},
        "test_mode": {"$ne": True},
        "created_by": {"$not": re.compile(r"^(?:owner[-:]|test|fixture)", re.I)},
    }))


def _brief(plan_item: dict[str, Any], task_id: str) -> str:
    lines = [
        "BOUNDED API / RESOURCE DISCOVERY — read-only, not a vulnerability test.",
        f"Program: {plan_item['program']}",
        f"Host: {plan_item['host']}",
        f"Observed API family: {plan_item['prefix']}",
        f"Observed methods: {', '.join(plan_item.get('methods') or [])}",
        f"Observed resource names: {', '.join(plan_item.get('observed_resources') or []) or 'none yet'}",
        f"Why this plan exists: {plan_item['observed_count']} verified observation(s) "
        f"and {plan_item['historical_count']} related historical path(s).",
        "",
        "The candidate paths below are derived from the observed family and its",
        "historical/x8/katana/browser evidence. They are existence probes only.",
        "Use exactly this bounded list; do not substitute a full wordlist scan.",
        "",
    ]
    for index, row in enumerate(plan_item["candidates"], 1):
        lines.append(f"{index}. {row['url']}  # {row['reason']}")
    lines.extend([
        "",
        "For each candidate, send one GET through the task-bound observer:",
        f"  bb intel observe --program {plan_item['program']} --host {plan_item['host']} "
        f"--url <candidate-url> --method GET --role discovery --task-id {task_id} "
        "--max-requests 2 --capture-excerpt",
        "",
        "Stop the whole task on a WAF/challenge/429 response. Do not probe a",
        "candidate more than once. A 401/403 is an authentication observation,",
        "not a negative vulnerability result. A 404/405 is ENDPOINT_NOT_FOUND or",
        "an Allow-header observation, not a vulnerability negative.",
        "",
        "Record for every response: status, content-type, whether the body is",
        "JSON/HTML, observed object identifiers, allowed methods and whether the",
        "route is reachable anonymously. If a route returns a real API shape,",
        "report it as an observed surface. If no candidate is a live feature,",
        "report conclusion=FEATURE_NOT_DISCOVERED. Never report NO_VULNERABILITY.",
        "",
        "Do not send writes, payloads, authentication attempts or cross-account",
        "requests. Do not create a finding from discovery alone. The Scheduler",
        "will turn real observations into specialist hypotheses.",
        "",
        "Finish with the normal result contract: observed_behavior, test_coverage,",
        "conclusion=DISCOVERY_COMPLETE|FEATURE_NOT_DISCOVERED|BLOCKED_WAF,",
        "confidence, and the exact evidence paths. Include discovered_surfaces as",
        "a JSON list of {url, status, content_type, method, parameters, notes}.",
    ])
    return "\n".join(lines)


def ensure_discovery_tasks(limit: int = MAX_PLANS_PER_TICK,
                           *, dry_run: bool = False) -> list[dict[str, Any]]:
    """Create at most a small number of bounded discovery tasks."""
    if db.get_state("paused", False):
        return []
    from . import ownership
    try:
        ownership.ensure_indexes()
    except Exception:
        pass
    if dry_run:
        return [{"dry_run": True, "plans": plan()["plans"][:max(1, limit)]}]
    cutoff = db.utcnow() - timedelta(hours=24)
    daily_cap = max(0, config.get_int("BUGHUNT_DISCOVERY_MAX_PER_DAY", 12))
    if daily_cap:
        autonomous = db.tasks().count_documents({
            "category": "WATCH_DISCOVERY",
            "created_at": {"$gte": cutoff},
            "test_mode": {"$ne": True},
            "created_by": {"$not": re.compile(r"^(?:owner[-:]|test|fixture)",
                                                re.I)},
        })
        if autonomous >= daily_cap:
            return []
    from . import resource_guard  # noqa: F401  (kept for call-site clarity)
    resource = db.get_state("resource_guard", {})
    if isinstance(resource, dict) and resource.get("dispatch_ceiling") == 0:
        return []
    result = []
    open_total = db.tasks().count_documents({
        "category": {"$in": ["WATCH_DISCOVERY", "WATCH_INVESTIGATION"]},
        "status": {"$in": ["queued", "assigned", "running"]}})
    if open_total >= max(1, config.get_int("BUGHUNT_DISCOVERY_MAX_OPEN", 2)):
        return result
    for plan_item in plan()["plans"]:
        if len(result) >= limit:
            break
        program, host = plan_item["program"], plan_item["host"]
        if not host or not auth.host_in_program_scope(program, host):
            continue
        if coverage.host_blocked(program, host):
            continue
        if plan_item.get("requires_auth"):
            from . import readiness
            snapshot = readiness.session_snapshot(program)
            if not snapshot.get("usable"):
                db.set_state("api_discovery_deferred",
                             {"program": program, "host": host,
                              "reason": "auth_context_missing",
                              "family": plan_item["prefix"], "at": db.iso()})
                continue
        if _open_discovery(program, host):
            continue
        if _recent_discovery(program, host):
            continue
        if not plan_item["candidates"]:
            continue
        role = _discovery_role(plan_item)
        first = plan_item["candidates"][0]
        task, made = tasks.create(
            program=program, asset=host,
            endpoint=first["url"], category="WATCH_DISCOVERY",
            agent_role=role,
            title=f"API discovery: {plan_item['prefix']} on {host}",
            brief=_brief(plan_item, "__TASK__"),
            priority=58, created_by="api-discovery",
            max_requests=min(24, max(8, len(plan_item["candidates"]) * 2)),
            timeout_minutes=25,
            metadata={
                "ownership_v1": True,
                "discovery_plan": {
                    "family": plan_item["prefix"],
                    "host": host,
                    "program": program,
                    "requires_auth": plan_item["requires_auth"],
                    "observed_resources": plan_item["observed_resources"],
                    "methods": plan_item["methods"],
                    "candidates": plan_item["candidates"],
                    "evidence": plan_item["evidence"],
                },
                "discovery_kind": "api_resource",
            })
        if not made:
            continue
        # The task ID is needed in the exact observation commands; update the
        # durable brief and metadata atomically after creation.
        brief = _brief(plan_item, task["task_id"])
        db.tasks().update_one({"task_id": task["task_id"]},
                              {"$set": {"brief": brief,
                                        "metadata.discovery_plan.task_id":
                                            task["task_id"]}})
        db.event(task["task_id"], "api_discovery_created",
                 {"family": plan_item["prefix"], "host": host,
                  "candidates": len(plan_item["candidates"]),
                  "role": role}, actor="api-discovery")
        result.append({"task_id": task["task_id"], "program": program,
                       "host": host, "role": role,
                       "candidates": len(plan_item["candidates"]),
                       "family": plan_item["prefix"]})
    return result


def _investigation_hosts(program: str, *, limit: int = 200) -> list[dict[str, Any]]:
    """Hosts with enough real client/API evidence to justify read-only mapping."""
    counts: dict[str, dict[str, Any]] = {}
    for row in db.target_intel().find(
            {"program": program, "observation_level": "http_verified"},
            {"host": 1, "content_type": 1, "discovery_source": 1,
             "endpoint": 1}).limit(4000):
        host = str(row.get("host") or "").lower()
        if not host:
            continue
        item = counts.setdefault(host, {"host": host, "verified": 0,
                                        "browser": 0, "html": 0, "json": 0,
                                        "samples": []})
        item["verified"] += 1
        if row.get("discovery_source") == "browser.capture":
            item["browser"] += 1
        content_type = str(row.get("content_type") or "").lower()
        if "html" in content_type:
            item["html"] += 1
        if "json" in content_type:
            item["json"] += 1
        if len(item["samples"]) < 5:
            item["samples"].append(row.get("endpoint"))
    for row in db.watch()["urls"].find(
            {"program_name": program}, {"subdomain": 1, "url": 1,
                                        "sources": 1}).limit(8000):
        host = str(row.get("subdomain") or "").lower()
        if not host or host not in counts:
            continue
        item = counts[host]
        item["urls"] = item.get("urls", 0) + 1
        if any(str(source) in {"katana", "x8"} for source in row.get("sources") or []):
            item["crawled"] = item.get("crawled", 0) + 1
    result = [item for item in counts.values()
              if item["browser"] or item["json"] >= 2 or
              (item["verified"] >= 8 and item["html"] <= 2)]
    result.sort(key=lambda item: (item["browser"], item["json"],
                                  item["verified"], min(item["html"], 10),
                                  item.get("crawled", 0)), reverse=True)
    return result[:limit]


def ensure_investigation_tasks(limit: int = 1) -> list[dict[str, Any]]:
    """Queue one bounded, read-only multi-step application investigation.

    This transfers the proven generalist workflow (read client JS/HTML, list
    routes, map workflows) into the ordinary task system.  It is assigned to an
    existing specialist, never to WATCH_COORDINATOR, and it does not send attack
    traffic or create findings.
    """
    if db.get_state("paused", False):
        return []
    open_investigations = db.tasks().count_documents({
        "category": "WATCH_INVESTIGATION",
        "status": {"$in": ["queued", "assigned", "running"]}})
    if open_investigations >= max(1, limit):
        return []
    interval = max(1, config.get_int(
        "BUGHUNT_INVESTIGATION_INTERVAL_HOURS", 24))
    cutoff = db.utcnow() - timedelta(hours=interval)
    daily_cutoff = db.utcnow() - timedelta(hours=24)
    daily_cap = max(0, config.get_int("BUGHUNT_INVESTIGATION_MAX_PER_DAY", 8))
    if daily_cap:
        autonomous = db.tasks().count_documents({
            "category": "WATCH_INVESTIGATION",
            "created_at": {"$gte": daily_cutoff},
            "test_mode": {"$ne": True},
            "created_by": {"$not": re.compile(r"^(?:owner[-:]|test|fixture)",
                                                re.I)},
        })
        if autonomous >= daily_cap:
            return []
    created = []
    for program in db.program_names():
        for item in _investigation_hosts(program):
            if len(created) >= limit:
                break
            host = item["host"]
            if not auth.host_in_program_scope(program, host):
                continue
            if coverage.host_blocked(program, host):
                continue
            if db.tasks().find_one({
                    "program_name": program, "asset": host,
                    "category": "WATCH_INVESTIGATION",
                    "created_at": {"$gte": cutoff}}):
                continue
            if db.tasks().find_one({
                    "program_name": program, "asset": host,
                    "category": "WATCH_DISCOVERY",
                    "status": {"$in": ["queued", "assigned", "running"]}}):
                continue
            role = ("WATCH_SECURITY_RESEARCH"
                    if openbot.role_available("WATCH_SECURITY_RESEARCH")
                    else "WATCH_PRIORITIZER")
            if not openbot.role_available(role):
                continue
            brief = (
                "BOUNDED APPLICATION INVESTIGATION — read-only mapping, not a "
                "vulnerability test and not an attack task.\n"
                f"Program: {program}\nHost: {host}\n"
                f"Existing evidence: {item['verified']} verified observation(s), "
                f"{item.get('urls', 0)} Watch URL row(s), "
                f"{item.get('crawled', 0)} katana/x8-derived URL(s), "
                f"{item['browser']} browser capture(s).\n\n"
                "Follow the proven generalist method:\n"
                f"1. Read the existing reconnaissance first: `bb intel recon "
                f"--program {program} --host {host}`. Do not re-crawl a surface "
                "Watch already has.\n"
                "2. Read the observed client entry point(s) and enumerate the "
                "routes, fetch/XHR calls, methods, parameters and workflow "
                "states they actually expose. Use the task-bound observer or "
                "browser capture; do not use a scanner.\n"
                "3. Authenticated Browser is closed. This host-level Task has no "
                "exact auth attachment, so do not claim an authenticated read from "
                "it; the Scheduler creates exact-path WATCH_ENRICHMENT Tasks for "
                "observed authenticated surfaces. Never create an account, order, "
                "cart or object just to manufacture a target.\n"
                "4. Record a bounded list of observed surfaces in the structured "
                "result (url, method, parameters, content type, auth context, "
                "known functionality, evidence path).\n"
                "5. Do not send attack payloads, writes, cross-account requests "
                "or destructive actions. Do not create a finding. The Scheduler "
                "turns real observations into specialist hypotheses.\n\n"
                "If the client exposes no additional reachable API or workflow, "
                "report conclusion=FEATURE_NOT_DISCOVERED. Never report "
                "NO_VULNERABILITY: this task maps reachability, it does not test "
                "a security behavior.\n"
                "Finish: `bb task result <this-task> --status completed --summary "
                "'...' --evidence <path> --details <json>` with observed_behavior, "
                "test_coverage, conclusion=DISCOVERY_COMPLETE|FEATURE_NOT_DISCOVERED, "
                "confidence, discovered_surfaces and the exact evidence references."
            )
            task, made = tasks.create(
                program=program, asset=host,
                endpoint=f"https://{host}/", category="WATCH_INVESTIGATION",
                agent_role=role, title=f"Application investigation: {host}",
                brief=brief, priority=48, created_by="app-investigation",
                max_requests=40, timeout_minutes=35,
                metadata={"investigation": True,
                          "ownership_v1": True,
                          "observed_surfaces": item.get("samples") or [],
                          "existing_urls": item.get("urls", 0),
                          "browser_captures": item["browser"]})
            if made:
                created.append({"task_id": task["task_id"],
                                "program": program, "host": host,
                                "role": role})
    return created


def summary(*, program: str | None = None, limit: int = 10) -> dict[str, Any]:
    """Small read-only view for the Coordinator/reporting."""
    query = {"category": {"$in": ["WATCH_DISCOVERY", "WATCH_INVESTIGATION"]}}
    if program:
        query["program_name"] = program
    rows = list(db.tasks().find(query, {"_id": 0, "task_id": 1,
                                       "program_name": 1, "asset": 1,
                                       "status": 1, "agent_role": 1,
                                       "result.conclusion": 1,
                                       "metadata.discovery_plan": 1,
                                       "created_at": 1}).sort(
        "created_at", -1).limit(limit))
    return {"at": db.iso(), "recent": rows,
            "open": db.tasks().count_documents({
                **query, "status": {"$in": ["queued", "assigned", "running"]}}),
            "completed": db.tasks().count_documents({
                **query, "status": {"$in": ["completed", "needs_review"]}})}
