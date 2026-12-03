"""Deterministic high-value target scoring over Watch reconnaissance data.

The score is computed in Python from indexed MongoDB reads, so it costs no LLM
tokens.  The Prioritizer agent reviews the ranked output and the queue, not raw
millions of URLs.
"""
from __future__ import annotations

import base64
import json
import re
from collections import Counter
from datetime import timedelta
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlparse

from . import auth, config, coverage, db, evograph, hypotheses, intel, learning, readiness, tasks

PARAM_HINTS: list[tuple[str, str, int]] = [
    # (needle, category, weight)
    ("url", "WATCH_SSRF", 22), ("uri", "WATCH_SSRF", 20), ("link", "WATCH_SSRF", 14),
    ("redirect", "WATCH_SSRF", 18), ("callback", "WATCH_SSRF", 18),
    ("webhook", "WATCH_SSRF", 22), ("dest", "WATCH_SSRF", 14),
    ("target", "WATCH_SSRF", 10), ("proxy", "WATCH_SSRF", 20),
    ("fetch", "WATCH_SSRF", 20), ("host", "WATCH_SSRF", 14),
    ("user_id", "WATCH_IDOR_BAC", 20), ("userid", "WATCH_IDOR_BAC", 20),
    ("account_id", "WATCH_IDOR_BAC", 20), ("accountid", "WATCH_IDOR_BAC", 20),
    ("org_id", "WATCH_IDOR_BAC", 18), ("tenant", "WATCH_IDOR_BAC", 22),
    ("team_id", "WATCH_IDOR_BAC", 18), ("owner", "WATCH_IDOR_BAC", 16),
    ("document_id", "WATCH_IDOR_BAC", 14), ("file_id", "WATCH_IDOR_BAC", 14),
    # Object-reference parameter names seen on CMS/portal surfaces (Liferay,
    # form servers, shop item refs). Each is a full distinct token that is NOT
    # a substring of a theme/asset param (browserId/themeId/colorSchemeId/
    # languageId/minifierType), so these cannot re-admit the static-loader noise.
    ("fileentryid", "WATCH_IDOR_BAC", 16), ("entryid", "WATCH_IDOR_BAC", 14),
    ("folderid", "WATCH_IDOR_BAC", 16), ("resourceprimkey", "WATCH_IDOR_BAC", 16),
    ("p_l_id", "WATCH_IDOR_BAC", 14), ("objectid", "WATCH_IDOR_BAC", 14),
    ("recordid", "WATCH_IDOR_BAC", 14), ("itemid", "WATCH_IDOR_BAC", 14),
    ("docid", "WATCH_IDOR_BAC", 14), ("artikel", "WATCH_IDOR_BAC", 12),
    ("role", "WATCH_MASS_ASSIGNMENT", 22), ("is_admin", "WATCH_MASS_ASSIGNMENT", 26),
    ("admin", "WATCH_MASS_ASSIGNMENT", 20), ("permission", "WATCH_MASS_ASSIGNMENT", 22),
    ("verified", "WATCH_MASS_ASSIGNMENT", 16), ("price", "WATCH_BUSINESS_LOGIC", 20),
    ("amount", "WATCH_BUSINESS_LOGIC", 16), ("quantity", "WATCH_BUSINESS_LOGIC", 18),
    ("discount", "WATCH_BUSINESS_LOGIC", 18), ("coupon", "WATCH_BUSINESS_LOGIC", 18),
    ("total", "WATCH_BUSINESS_LOGIC", 12), ("balance", "WATCH_BUSINESS_LOGIC", 16),
    ("file", "WATCH_FILE_UPLOAD", 16), ("upload", "WATCH_FILE_UPLOAD", 24),
    ("attachment", "WATCH_FILE_UPLOAD", 18), ("avatar", "WATCH_FILE_UPLOAD", 12),
    ("filename", "WATCH_FILE_UPLOAD", 16), ("path", "WATCH_FILE_UPLOAD", 8),
    ("q", "WATCH_XSS", 12), ("search", "WATCH_XSS", 12), ("query", "WATCH_XSS", 10),
    ("lang", "WATCH_XSS", 8), ("name", "WATCH_XSS", 6), ("message", "WATCH_XSS", 10),
    ("comment", "WATCH_XSS", 10), ("template", "WATCH_INJECTION", 18),
    # A `path`/`data` parameter on a form/document server is a path-traversal /
    # LFI surface, not primarily a file upload. Keep the weaker FILE_UPLOAD
    # hint below but let INJECTION win so the traversal probe is selected.
    ("path", "WATCH_INJECTION", 10), ("data", "WATCH_INJECTION", 8),
    ("sort", "WATCH_INJECTION", 12), ("filter", "WATCH_INJECTION", 10),
    ("cmd", "WATCH_INJECTION", 24), ("exec", "WATCH_INJECTION", 24),
    ("token", "WATCH_AUTH_SESSION", 10), ("code", "WATCH_AUTH_SESSION", 10),
    ("state", "WATCH_AUTH_SESSION", 8), ("email", "WATCH_AUTH_SESSION", 8),
]

PATH_HINTS: list[tuple[str, str, int]] = [
    ("/admin", "WATCH_IDOR_BAC", 24), ("/internal", "WATCH_IDOR_BAC", 20),
    ("/manage", "WATCH_IDOR_BAC", 16), ("/api/", "WATCH_IDOR_BAC", 8),
    ("/graphql", "WATCH_MASS_ASSIGNMENT", 18), ("/upload", "WATCH_FILE_UPLOAD", 26),
    ("/file", "WATCH_FILE_UPLOAD", 18), ("/download", "WATCH_FILE_UPLOAD", 14),
    ("/export", "WATCH_IDOR_BAC", 14), ("/import", "WATCH_FILE_UPLOAD", 12),
    ("/invite", "WATCH_BUSINESS_LOGIC", 16), ("/billing", "WATCH_BUSINESS_LOGIC", 18),
    ("/payment", "WATCH_BUSINESS_LOGIC", 18), ("/invoice", "WATCH_BUSINESS_LOGIC", 16),
    ("/order", "WATCH_BUSINESS_LOGIC", 14), ("/checkout", "WATCH_BUSINESS_LOGIC", 18),
    ("/cart", "WATCH_BUSINESS_LOGIC", 14), ("/account", "WATCH_IDOR_BAC", 14),
    ("/user", "WATCH_IDOR_BAC", 12), ("/tenant", "WATCH_IDOR_BAC", 20),
    ("/webhook", "WATCH_SSRF", 20), ("/callback", "WATCH_SSRF", 20),
    ("/proxy", "WATCH_SSRF", 20), ("/redirect", "WATCH_SSRF", 16),
    ("/oauth", "WATCH_AUTH_SESSION", 18), ("/sso", "WATCH_AUTH_SESSION", 18),
    ("/login", "WATCH_AUTH_SESSION", 12), ("/reset", "WATCH_AUTH_SESSION", 16),
    ("/debug", "WATCH_INJECTION", 20), ("/swagger", "WATCH_IDOR_BAC", 16),
    ("/openapi", "WATCH_IDOR_BAC", 16), ("/.git", "WATCH_SECURITY_RESEARCH", 20),
]

TECH_BONUS = {
    "next.js": 8, "nuxt": 6, "wordpress": 10, "drupal": 10, "joomla": 10,
    "jenkins": 18, "gitlab": 14, "grafana": 14, "kibana": 14, "jira": 10,
    "spring": 8, "django": 6, "laravel": 8, "rails": 8, "tomcat": 12,
    "iis": 4, "nginx": 2, "apache": 2, "graphql": 14, "swagger": 14,
}

NOISE_PARAMS = {
    "elq", "elqtrackid", "elqaid", "elqak", "elqat", "elqcsid", "elqcampaignid",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "_ga", "_gl", "ref", "referrer",
    "incap_ses_", "nlbi_", "visid_incap_", "utm", "pk_campaign", "pk_kwd", "p4ssw0rd",
}
NOISE_PATH_PARTS = (
    "_incapsula_resource", "/robots.txt", "/sitemap", "/favicon.ico",
    ".css", ".js.map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff",
    ".woff2", ".ttf", ".ico", "/cdn-cgi/",
)

# Marketing/docs pages can carry a wordlist of query names and still have no
# security-relevant feature.  They need a real semantic parameter to qualify.
STATIC_PATH_MARKERS = (
    "/docs/", "/documentation", "/blog/", "/support/", "/marketing",
    "/lp", "/de-de", "/en-us", "/en-gb", "/uk-ua", "/fr-fr", "/ja-jp",
    "/index.html", "/financial-information", "/solutions/", "/about/",
    "/news/", "/press-release", "/legal/", "/trust-center",
)
STRONG_PARAM = re.compile(
    r"^(account_id|user_id|org_id|tenant_id|role|roles|permission|"
    r"redirect_uri|redirect_url|redirect|url|uri|callback|webhook|"
    r"file|filename|upload|token|state|cmd|exec|price|amount|quantity|"
    r"coupon|discount|invoice|order_id|cart_id)$", re.I)
AUTH_CATEGORIES = {"WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT",
                   "WATCH_BUSINESS_LOGIC"}
SESSION_CATEGORIES = AUTH_CATEGORIES | {"WATCH_FILE_UPLOAD", "WATCH_AUTH_SESSION"}

# One endpoint may support genuinely different hypotheses (for example a
# reflected parameter and an object-level authorization flaw).  We queue up to
# three independent category tests per endpoint instead of treating the first
# finding as coverage for every other hypothesis.
MAX_CATEGORIES_PER_ENDPOINT = 3
CATEGORY_SCORE_RATIO = 0.55


def _fresh_verified_path(behavior: dict[str, Any] | None) -> bool:
    """A host WAF cooldown must not hide a separately verified healthy path."""
    if not behavior or behavior.get("observation_level") != "http_verified":
        return False
    if behavior.get("endpoint_valid") is False or behavior.get("waf_blocked") is True:
        return False
    status = behavior.get("final_status") or behavior.get("observed_status")
    if status in (403, 406, 404, 410, 429):
        return False
    observed = behavior.get("last_observed") or behavior.get("updated_at")
    if observed is None:
        return False
    try:
        now = db.utcnow().replace(tzinfo=None)
        if isinstance(observed, str):
            from datetime import datetime
            observed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        if getattr(observed, "tzinfo", None) is not None:
            observed = observed.replace(tzinfo=None)
        return now - observed <= timedelta(days=7)
    except (TypeError, ValueError):
        return False


def _param_ok(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low or low in NOISE_PARAMS:
        return False
    # These names are explicit semantic hints below, and occur in real crawl
    # URLs. Do not discard search q / object id as arbitrary one-letter noise.
    if (len(low) <= 2 and low not in {"q", "id"}) or low.isdigit():
        return False
    if low.startswith(("utm_", "elq", "incap_", "nlbi_", "visid_", "om_", "pk_",
                       "_ga", "_gl")):
        return False
    if re.search(r"[~^`]", low):
        return False
    return True


def _usable_params(ep: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Only crawled parameter names; x8 wordlist noise is not a feature."""
    if "params_from_crawl" in ep:
        raw = ep.get("params_from_crawl") or []
    else:
        raw = ep.get("params") or []
    # A verified HTTP observation can be the only place an input is recorded
    # (http.observe / browser capture).  Do not discard those inputs just
    # because the Watch endpoint row has no params_from_crawl.
    observed = ep.get("_observed_intel") or {}
    if not raw:
        raw = observed.get("observed_parameters") or []
    params = [p for p in raw if _param_ok(p)]
    body = [r.get("name") or "" for r in (ep.get("param_records") or [])
            if r.get("location") == "body" and r.get("source") == "crawl"
            and _param_ok(r.get("name") or "")]
    # Browser/HTTP observations carry body inputs directly.  Without this a
    # verified POST API synthesized from Target Intel has no observed feature
    # even though its exact request body is recorded.
    for name in [*(ep.get("body_params") or []),
                 *(observed.get("observed_body_parameters") or [])]:
        name = str(name).strip()
        if name and _param_ok(name) and name not in body:
            body.append(name)
    return params, body


def _static_like(path: str) -> bool:
    low = (path or "").lower()
    return any(marker in low for marker in STATIC_PATH_MARKERS)


_STATIC_ASSET = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|xml|txt|"
    r"csv|zip|gz|tar|docx?|xlsx?|pptx?)$", re.I)


_STATIC_DIRS = ("/scripts/", "/assets/", "/static/", "/dist/", "/bundles/",
                "/js/", "/css/")


_WAF_ARTIFACT = ("_incapsula_resource", "__cf_chl", "cf_clearance",
                 "swjiylwa", "akam/", "\\u0026", "\\x26")
_WEAK_DISCOVERY_PARAMS = {
    "q", "query", "search", "searchterm", "term", "terms", "keyword",
    "keywords", "page", "filter", "filters", "pfilter", "suggest", "id",
    "name", "email", "url", "uri", "redirect", "callback", "country",
    "lang", "language", "sort", "sortorder", "order", "orderby",
}


def _waf_artifact(value: str) -> bool:
    low = (value or "").lower()
    return any(marker in low for marker in _WAF_ARTIFACT)


def _static_asset(path: str) -> bool:
    """JS/CSS/document assets are not application input surfaces."""
    low = (path or "").strip().lower()
    return (bool(_STATIC_ASSET.search(low))
            or any(part in low for part in _STATIC_DIRS)
            or "&/o/" in low or low.count("&") >= 3 or len(low) > 300)


def _object_segment(path: str) -> bool:
    norm = coverage.normalize_path(path)
    # A leading numeric route/version and opaque short-link suffix do not
    # identify an account-owned object. Keep these URLs in Watch; observed
    # inputs or later application evidence can still qualify another behavior.
    raw = urlparse(path).path if "://" in path else path.split("?", 1)[0]
    if re.fullmatch(r"/\d+/[^/{}]+/?", raw):
        return False
    return "{id}" in norm

SAFE_CATEGORY_TESTS = {
    "WATCH_IDOR_BAC": "swap object identifiers between two independent accounts; "
                      "compare status, body length and fields; never delete or modify data",
    "WATCH_SSRF": "use your own controlled callback host only; no internal IPs, no cloud "
                  "metadata; stop after one callback proof",
    "WATCH_XSS": "use a harmless marker payload in a reflected context; confirm execution with "
                 "the browser only when a real browser context is available",
    "WATCH_MASS_ASSIGNMENT": "send one extra sensitive field with a read-back check; do not "
                             "change another user's data",
    "WATCH_INJECTION": "use time-based or error-based proofs with minimal requests; no data "
                       "destruction, no stacked statements",
    "WATCH_AUTH_SESSION": "test token validation and state handling; no brute force, no password "
                          "spraying",
    "WATCH_BUSINESS_LOGIC": "use the owner-provided test account and the smallest possible "
                            "transaction; no real payment",
    "WATCH_FILE_UPLOAD": "upload a harmless text/HTML marker file; verify where it is served from; "
                         "do not upload executables",
}


def _matches(values: Iterable[str], hints: list[tuple[str, str, int]]) -> tuple[dict[str, int], list[str]]:
    scores: dict[str, int] = {}
    evidence: list[str] = []
    for value in values:
        low = (value or "").lower()
        for needle, category, weight in hints:
            if needle in low:
                scores[category] = scores.get(category, 0) + weight
                evidence.append(f"{value}->{category}")
    return scores, evidence


def score_endpoint(ep: dict[str, Any], tech: list[str], changes: dict[str, int],
                   params: list[str] | None = None,
                   body_params: list[str] | None = None) -> dict[str, Any]:
    if params is None or body_params is None:
        params, body_params = _usable_params(ep)
    path = ep.get("path") or "/"
    observed_path = ep.get("example_url") or path
    if any(part in path.lower() for part in NOISE_PATH_PARTS):
        return {}
    p_scores, p_ev = _matches(params, PARAM_HINTS)
    b_scores, b_ev = _matches(body_params, PARAM_HINTS)
    h_scores, h_ev = _matches([path], PATH_HINTS)
    scores: dict[str, int] = Counter()
    for part in (p_scores, b_scores, h_scores):
        for key, value in part.items():
            scores[key] += value
    for observed_input in intel.observed_network_inputs(ep.get("_observed_intel") or {}):
        if observed_input.get("processing_evidence"):
            # A concrete network-check result supplies an SSRF input context;
            # the field name alone still fails the gate.
            scores["WATCH_SSRF"] += 22
    tech_bonus = sum(TECH_BONUS.get(t.lower(), 0) for t in tech)
    if _object_segment(observed_path):
        # An object identifier is itself a security signal even when the page
        # has no query parameter or path keyword.
        scores["WATCH_IDOR_BAC"] += 18
    observed_intel = ep.get("_observed_intel") or {}
    if observed_intel.get("observed_object_ids"):
        # A query/path parameter whose OBSERVED VALUE is a concrete object
        # identifier (e.g. image.xhtml?id=<hex>, ?fileEntryId=<n>) is an
        # object-reference surface even when the parameter name is not a known
        # IDOR needle. observed_object_ids is value-derived (intel.py:643 only
        # records an id when the name ends in id/uuid/guid/key/token and the
        # value is id-shaped), so theme/asset params that merely carry an enum
        # (browserId/themeId/languageId) never populate it and cannot trigger
        # this. This is exactly the gate signal IDOR requires (intel.py:1437).
        scores["WATCH_IDOR_BAC"] += 16
    if not scores:
        return {}
    category, base = scores.most_common(1)[0]
    strong = sum(1 for p in params if STRONG_PARAM.search(p))
    priority = min(100, base + min(10, len(params)) + min(3, strong * 2)
                   + tech_bonus
                   + min(4, (ep.get("hit_count") or 0) // 500)
                   + min(12, changes.get(ep.get("subdomain") or "", 0) * 3))
    if _static_like(path):
        priority -= 15
    try:
        from . import template_yield as _ty
        if _ty.is_low_yield(ep.get("program_name") or "", path):
            # This endpoint-template has been observed enough times across hosts
            # and never yielded a testable signal: push the whole class below the
            # dispatch floor so capacity flows to higher-yield surfaces.
            priority -= 50
    except Exception:
        pass
    methods = ep.get("methods") or ep.get("method") or []
    if isinstance(methods, str):
        methods = [methods]
    methods = {str(method).upper() for method in methods}
    if _object_segment(observed_path):
        scores["WATCH_IDOR_BAC"] += 18
        if category == "WATCH_IDOR_BAC":
            priority += 12
    if methods & {"POST", "PUT", "PATCH", "DELETE"}:
        if category in {"WATCH_MASS_ASSIGNMENT", "WATCH_BUSINESS_LOGIC", "WATCH_IDOR_BAC"}:
            priority += 12
    if ep.get("auth_required") or ep.get("authenticated") or ep.get("requires_auth"):
        priority += 8
    return {
        "category": category,
        "priority": priority,
        "all_categories": dict(scores),
        "evidence": (p_ev + b_ev + h_ev)[:12],
        "params": params,
        "body_params": body_params,
        "path": path,
        "tech": tech,
    }


def _http_index(program: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for doc in db.watch()["http"].find({"program_name": program},
                                       {"subdomain": 1, "tech": 1, "title": 1,
                                        "url": 1, "status_code": 1, "headers": 1}):
        out[doc["subdomain"]] = doc
    return out


def _recent_changes(program: str, days: int = 14) -> dict[str, int]:
    from datetime import timedelta

    cutoff = db.utcnow().replace(tzinfo=None) - timedelta(days=days)
    counts: dict[str, int] = {}
    try:
        pipeline = [
            {"$match": {"program_name": program, "created_at": {"$gte": cutoff}}},
            {"$group": {"_id": "$subdomain", "n": {"$sum": 1}}},
            {"$limit": 5000},
        ]
        for row in db.watch()["change_event"].aggregate(pipeline):
            counts[row["_id"]] = min(4, row["n"])
    except Exception:
        pass
    return counts


def _observed_parameter_value(item: dict[str, Any]) -> str:
    parameter = str(item.get("test_parameter") or "")
    if not parameter:
        return ""
    record = item.get("intel") or {}
    values = dict(parse_qsl(urlparse(record.get("endpoint") or
                                    item.get("endpoint") or "").query,
                            keep_blank_values=True))
    if item.get("test_location") == "body":
        values = intel.request_body_values(record.get("request_body_template") or "",
                                          record.get("request_content_type") or "")
    value = values.get(parameter, "")
    if not value:
        return ""
    if not isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)[:240]
    decoded = ""
    if len(value) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        try:
            padded = value + "=" * (-len(value) % 4)
            raw = base64.urlsafe_b64decode(padded.encode()).decode("utf-8")
            parsed = json.loads(raw)
            decoded = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
        except (ValueError, TypeError, UnicodeDecodeError):
            decoded = ""
    if decoded:
        return f"{value[:160]} (decoded JSON: {decoded[:300]})"
    return value[:240]


def experiment_contract(item: dict[str, Any]) -> str:
    """The six questions an executable security experiment must answer.

    This is prompt scaffolding, not a gate: it tells the specialist exactly what
    would make the test meaningful, and — critically — separates *input
    processing* (already established by the control) from *the vulnerability
    discriminator* (still unproven).  Categories with an ownership/state
    boundary get boundary-shaped wording instead of an interpreter-shaped one.
    """
    role = str(item.get("category") or "").upper()
    parameter = str(item.get("test_parameter") or item.get("parameter") or "the observed input")
    boundary = str(item.get("security_boundary") or "").strip()
    if role in {"WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT", "WATCH_BUSINESS_LOGIC",
                "WATCH_AUTH_SESSION", "WATCH_FILE_UPLOAD"}:
        return (
            "SECURITY EXPERIMENT CONTRACT — answer all six before sending anything:\n"
            "1. SECURITY PROPERTY: the exact authorization/state property being evaluated"
            + (f" ({boundary})" if boundary else "") + ".\n"
            "2. BASELINE: the owner's successful, authorized operation on a real object you control.\n"
            "3. VARIATION: the same operation as a different principal, role, or state — "
            "changing only the one field under test.\n"
            "4. VIOLATION SIGNAL: the owner's object identity or sensitive field appearing "
            "in the other principal's response (or a forbidden state transition being accepted).\n"
            "5. BOUNDED NEGATIVE: a consistent 403/404 or an equivalent response with no object "
            "data, reproduced, is a valid negative for that principal pair and input.\n"
            "6. INCONCLUSIVE: a 200 with no owner-distinguishing field, a shared-account read, or "
            "any response you cannot attribute to a boundary is INCONCLUSIVE — never a negative "
            "and never a finding.\n"
            "Input processing being proven is NOT the vulnerability. A 200, a role label or "
            "shared-account membership alone cannot establish BOLA.\n"
        )
    return (
        "SECURITY EXPERIMENT CONTRACT — answer all six before sending anything:\n"
        f"1. SECURITY PROPERTY: what about `{parameter}` is unsafe if the application is "
        "vulnerable (interpreter evaluation, template evaluation, unsafe sink, etc.).\n"
        "2. BASELINE: the exact benign request that currently returns normal application data.\n"
        "3. VARIATION: ONE probe that changes only `" + parameter + "` and exercises that "
        "property — chosen for this context, not a generic quote by default.\n"
        "4. VIOLATION SIGNAL: the specific observable difference that indicates the property "
        "was violated (interpreter/parser error naming the input, evaluated result, "
        "distinct unauthorized data, stable timing differential).\n"
        "5. BOUNDED NEGATIVE: the probe is neutralized identically every time AND you can say "
        "why that rules out the property for this input (for example a complete, "
        "parameter-targeted validation rejection).\n"
        "6. INCONCLUSIVE: a generic page, an unchanged shell, an untargeted error, or a single "
        "timing spike. If the only expected result of a probe is another generic page, do not "
        "send it — say so and stop.\n"
        "IMPORTANT: a demonstrated input differential proves the input reaches processing. "
        "That is the CONTROL, not the vulnerability discriminator. This task exists to test "
        "the discriminator.\n"
        "Do not repeat a tactic this surface already exhausted; if the recorded prior strategy "
        "was the same probe class and it was inconclusive, a repeat needs NEW evidence.\n"
    )


_UNSELECTED_INPUT = "NOT SELECTED — no observed input satisfies this hypothesis"


def _newer_observation(candidate: dict[str, Any], current: dict[str, Any] | None) -> bool:
    """True when ``candidate`` describes a strictly newer application state.

    Only the observation timestamps decide.  Two snapshots taken at the same
    time are not an improvement, and a record without a timestamp cannot prove
    it is fresher, so both fall back to the existing choice.
    """
    if not candidate:
        return False
    if not current:
        return True
    def stamp(row: dict[str, Any]) -> str:
        return str(row.get("last_observed") or row.get("updated_at") or "")
    return bool(stamp(candidate)) and stamp(candidate) > stamp(current)


def _explicit_int(*values: Any, default: int) -> int:
    """First *present* integer among ``values``, else ``default``.

    ``or`` chains collapse a legitimate ``0`` into the default, which is how a
    workflow's 3-request test budget could become 200.  Presence (not
    truthiness) decides; an unparsable value falls through to the next.
    """
    for value in values:
        if value is None or value == "":
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return int(default)


def build_brief(item: dict[str, Any]) -> str:
    role = item["category"]
    params = ", ".join(item["params"][:12]) or "none observed"
    auth_line = ""
    if item.get("requires_auth"):
        auth_line = (f"Auth context: {item.get('auth_target') or item.get('auth_origin')}"
                     f" / {item.get('auth_account')} (verified for this host).\n")
    else:
        auth_line = ("Auth context: none required; test unauthenticated first. "
                     "Do not request an account for this host.\n")
    intel = item.get("intel") or {}
    evidence = [str(value) for value in (intel.get("supporting_evidence") or [])][:5]
    if intel.get("evidence_path"):
        evidence.insert(0, f"evidence={intel['evidence_path']}")
    provenance = item.get("test_request_provenance") or intel.get("request_provenance") or {}
    evidence += list(dict.fromkeys((provenance.get("request_evidence") or []) +
                                   (provenance.get("response_evidence") or [])))
    url_params = ", ".join(intel.get("observed_url_parameters") or []) or "none"
    if role == "WATCH_SSRF":
        role_note = (
            "SSRF discipline: a browser redirect is not a server-side fetch. "
            "Recheck current OOB health for this task with "
            "`bb oob base` (must show external_self_test_passed=true), then "
            "`bb oob issue --task-id <this-task-id>` to get a task-scoped "
            "callback URL. Use only that controlled URL for a URL input. "
            "A hostname-only input requires a compatible controlled hostname with unique task correlation; "
            "stripping the token path from an IP-based callback URL loses that correlation. "
            "An HTTP-only receiver does not establish DNS callback capability. "
            "If a compatible controlled hostname is unavailable, report that limitation and preserve the request shape. "
            "Use only the owner-controlled receiver for the probe; retain the legitimate observed hostname for the baseline. After the bounded "
            "baseline + callback request, run `bb oob events --task-id "
            "<this-task-id>` and cite the event ID. If no event arrives, report "
            "No Callback Observed for this exact input; do not widen the claim.\n")
    elif role == "WATCH_INJECTION":
        role_note = (
            "Injection discipline: choose the test from the observed context "
            "(string search, JSON filter, sort/order, template). Prove the field's "
            "processing with a benign control and a meaningful response oracle. "
            "Choose follow-up tests from results within this task's scope/budget; "
            "stop when answered or blocked. Identical prerequisite errors establish "
            "no negative. Do not use stacked statements or dump data. "
            "For an observed POST body, replay it with "
            "the captured method, request content type and body, changing only the selected observed input.\n")
    else:
        role_note = ""
    return (
        f"Prioritised by the Watch capacity scheduler.\n"
        f"Program: {item['program_name']}\nAsset: {item['subdomain']}\n"
        f"Endpoint: {item['endpoint']}\nPath: {item['path']}\n"
        f"Observed request: {intel.get('method') or 'GET'} {intel.get('endpoint') or item['endpoint']}\n"
        f"Observed parameters: {params}\n"
        f"Observed body parameters: {', '.join(intel.get('observed_body_parameters') or []) or 'none'}\n"
        f"Observed body template: {str(intel.get('request_body_template') or '')[:1000] or 'none'}\n"
        f"Request content type: {intel.get('request_content_type') or 'unknown'}\n"
        f"Test parameter: {item.get('test_parameter') or _UNSELECTED_INPUT}\n"
        f"Test input scope: {item.get('test_method') or intel.get('method') or 'GET'} "
        f"{item.get('test_location') or 'query'}; type={item.get('test_input_type') or 'unspecified'}\n"
        f"Observed parameter value: {_observed_parameter_value(item) or 'not present in the observed request'}\n"
        f"Observed URL-bearing parameters: {url_params}\n"
        "Input provenance: use the captured request URL/body and cited request/response artifacts. "
        "Preserve its method, content type and body shape; change only the selected observed input.\n"
        f"Body parameters: {', '.join(item['body_params'][:8]) or 'none'}\n"
        f"Technology: {', '.join(item['tech'][:8]) or 'unknown'}\n"
        f"Signals: {'; '.join(item['evidence'][:6])}\n"
        f"Evidence sources: {'; '.join(evidence) or 'target_intel record only'}\n"
        f"{auth_line}"
        f"Target intelligence: source={intel.get('discovery_source')}, "
        f"kind={intel.get('url_kind')}, "
        f"status={intel.get('observed_status')}, "
        f"content_type={intel.get('content_type') or 'unknown'}, "
        f"confidence={item.get('intel_confidence')}, "
        f"functionality={intel.get('known_functionality')}\n"
        f"Why selected: {item.get('priority_components')}\n"
        f"{role_note}"
        + (experiment_contract(item) + "\n" if role in hypotheses.SECURITY_ROLES else "")
        + f"Suggested first test: {SAFE_CATEGORY_TESTS.get(role, 'read-only analysis first')}\n"
        "Read the crawled data with bb before sending any request. "
        "Stay in scope; respect the Watch program scopes. "
        "This task covers one observed input/behavior, not every parameter on "
        "the path; do not repeat a covered input and do not claim coverage of "
        "the other parameters."
    )


def create_task(item: dict[str, Any], *, actor: str = "WATCH_PRIORITIZER",
                auth_target: str = "", auth_account: str = ""):
    role = item["category"]
    comparison_other = str(item.get("owner_account") or "")
    comparison_accounts: list[str] = []
    if (item.get("auth_level") == "two_principal"
            and auth_account and comparison_other
            and auth_account != comparison_other
            and role in {"WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC"}):
        comparison_accounts = [auth_account, comparison_other]
    return tasks.create(
        program=item["program_name"], asset=item["subdomain"],
        endpoint=item["endpoint"], category=role, agent_role=role,
        title=f"{role.replace('WATCH_', '')} on {item['path']}",
        brief=build_brief({**item, "auth_target": auth_target,
                           "auth_account": auth_account}),
        priority=item["priority"],
        # Honour an explicit per-hypothesis request bound.  A workflow item
        # derived from a measured control defines a small, exact test budget;
        # falling back to the 200-request default would let one hypothesis
        # consume a whole specialist slot.
        #
        # Resolve by presence, not truthiness: an explicit ``0`` is a real
        # "no target requests" bound (interactive/analysis work), and ``x or y``
        # silently widened it to the 200-request default.
        max_requests=_explicit_int(
            item.get("max_requests"),
            (item.get("budget") or {}).get("max_requests"),
            default=200),
        timeout_minutes=_explicit_int(
            (item.get("budget") or {}).get("timeout_minutes"),
            item.get("timeout_minutes"),
            default=config.get_int("BUGHUNT_TASK_TIMEOUT_MINUTES", 45)),
        parameter=item.get("test_parameter") or item.get("parameter") or "",
        behavior=item.get("test_behavior") or "",
        # A verified session removes the pending login action, but an
        # authenticated Task must still enforce binding.  Do NOT inherit
        # auth_required from item["auth_account"] alone: that fields is the
        # program's available session and is populated even for an anonymous
        # candidate.  It previously created auth_required=true with an empty
        # auth_target/auth_account, so tick deferred the best anonymous input
        # candidate forever as auth_attachment_missing.
        auth_required=bool(item.get("requires_auth") or auth_target or
                           auth_account),
        auth_target=auth_target, auth_account=auth_account,
        authenticated_account=item.get("auth_account") or auth_account,
        owner_account=item.get("owner_account") or "",
        vulnerability_hypothesis=item.get("vulnerability_hypothesis") or "",
        attack_preconditions=item.get("attack_preconditions") or "",
        proposed_safe_test=item.get("proposed_safe_test") or "",
        expected_secure_behavior=item.get("expected_secure_behavior") or "",
        baseline_plan=item.get("baseline_plan") or "",
        validation_criteria=item.get("validation_criteria") or "",
        target_intel=item.get("intel") or {},
        quality_gate=item.get("quality_gate") or {},
        quality_gate_passed=bool((item.get("quality_gate") or {}).get("ok")),
        intel_confidence=item.get("intel_confidence"),
        hypotheses_list=item.get("hypotheses") or [],
        pilot_id=item.get("pilot_id") or "",
        parent_task_id=item.get("investigation_task_id"),
        evidence_references=item.get("evidence_references") or [],
        metadata={"candidate_id": item.get("candidate_id") or
                  hypotheses.candidate_id(item),
                  # Provenance link back to the workflow ledger, when this item
                  # came from the workflow lane.  Without it the quality funnel
                  # cannot attribute the investigation to its source workflow.
                  **({"workflow_id": item["workflow_id"],
                      "workflow_surface": item.get("workflow_surface") or ""}
                     if item.get("workflow_id") else {}),
                  **({k: v for k, v in (item.get("metadata") or {}).items()
                      if k in {"workflow_stage", "workflow_prior_outcome",
                               "workflow_revision", "control_parameter"}
                      and v not in (None, "")}),
                  "test_method": item.get("test_method") or
                  (item.get("intel") or {}).get("method") or "GET",
                  "test_location": item.get("test_location") or "",
                  "test_input_type": item.get("test_input_type") or "",
                  "test_request_provenance": item.get("test_request_provenance") or {},
                  "investigation_task_id": item.get("investigation_task_id"),
                  "security_boundary": item.get("security_boundary") or "",
                  "behavior_revision": item.get("behavior_revision") or "",
                  "behavior_revision_evidence": item.get("behavior_revision_evidence") or [],
                  "auth_level": item.get("auth_level") or
                  (item.get("quality_gate") or {}).get("auth_level"),
                  "resource_ready": bool(item.get("resource_ready")),
                  "comparison_accounts": comparison_accounts,
                  "comparison_other_account": (comparison_other
                                               if comparison_accounts else ""),
                  "comparison_mode": ("read_only_two_account"
                                      if comparison_accounts else ""),
                  "comparison_resource": (item["endpoint"]
                                          if comparison_accounts else ""),
                  "readiness_level": ("TWO_PRINCIPALS_READY"
                                      if item.get("auth_level") == "two_principal"
                                      else "SINGLE_PRINCIPAL_READY"
                                      if item.get("auth_level") == "single_principal"
                                      else "ANONYMOUS")},
        created_by=actor,
    )


def _selected_categories(scored: dict[str, Any], roles: set[str] | None) -> list[str]:
    """Categories with a real signal, strongest first, capped per endpoint.

    A lower-scoring category is not discarded automatically: an object-id path
    can justify both XSS on a reflected parameter and IDOR on the identifier.
    The threshold prevents a weak token match from creating a noisy task.
    """
    scores = {name: int(value) for name, value in
              (scored.get("all_categories") or {}).items() if value}
    if not scores:
        scores = {scored["category"]: int(scored.get("priority") or 1)}
    top = max(scores.values())
    floor = max(10, int(top * CATEGORY_SCORE_RATIO))
    ordered = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    selected = [name for name, value in ordered
                if value >= floor and (not roles or name in roles)]
    if not selected and (not roles or scored["category"] in roles):
        selected = [scored["category"]]
    return selected[:MAX_CATEGORIES_PER_ENDPOINT]


def _hypotheses_for(item: dict[str, Any], categories: list[str]) -> list[dict[str, str]]:
    out = []
    for name in categories:
        out.append(hypotheses.build(
            category=name, endpoint=item.get("endpoint") or item.get("path") or "/",
            path=item.get("path") or "",
            params=list(item.get("params") or []),
            body_params=list(item.get("body_params") or []),
            requires_auth=(name in SESSION_CATEGORIES and
                           item.get("auth_level") != "anonymous"),
            account=item.get("auth_account") or "",
            owner_account=item.get("owner_account") or ""))
    return out


def _research_candidates(program: str, roles: set[str] | None,
                         covered: dict[str, Any],
                         behavior: dict[tuple[str, str], dict[str, Any]] | None = None
                         ) -> list[dict[str, Any]]:
    """Structured research notes become ordinary, deduplicated hypotheses.

    Free-form notes are ignored here; the research agent stores explicit
    program/host/endpoint/category fields with ``bb research add`` so a note
    cannot accidentally target an out-of-scope host.
    """
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    query = {"program": program, "host": {"$exists": True},
             "endpoint": {"$exists": True}, "category": {"$exists": True}}
    for doc in db.research().find(query).sort("created_at", -1).limit(50):
        host = (doc.get("host") or "").strip().lower()
        endpoint = (doc.get("endpoint") or "").strip()
        # Research reports are output artifacts, never HTTP hunt targets.
        parsed = urlparse(endpoint)
        if parsed.scheme not in ('http','https') or (parsed.hostname or '').lower() != host:
            continue
        category = (doc.get("category") or "").strip().upper()
        if not host or not endpoint or category not in hypotheses.SECURITY_ROLES:
            continue
        if roles and category not in roles:
            continue
        path = doc.get("path") or endpoint
        norm = coverage.normalize_path(path)
        key = (host, norm, category, doc.get("method") or "GET",
               doc.get("test_parameter") or "", doc.get("test_location") or "",
               doc.get("test_behavior") or "", coverage.context_key(doc))
        if key in seen:
            continue
        if host in covered["hosts"]:
            continue
        try:
            confidence = float(doc.get("confidence") or 0.4)
        except (TypeError, ValueError):
            confidence = 0.4
        # ``bb research add`` records the investigated input as ``parameter``.
        # Reading only ``test_parameter`` dropped it, so a research candidate
        # was released against "the observed input" with an empty parameter and
        # the default 200-request budget (T-20261112-deeded duplicated
        # T-20261112-eea54c this way, minutes after the original ran).
        declared_parameter = str(doc.get("test_parameter") or
                                 doc.get("parameter") or "").strip()
        item = {
            "program_name": program, "subdomain": host,
            "endpoint": endpoint, "path": path, "normalized_path": norm,
            "category": category,
            "priority": max(30, min(90, 50 + int(confidence * 40))),
            "all_categories": {category: 50},
            "params": list(doc.get("params") or []),
            "body_params": list(doc.get("body_params") or []),
            "test_parameter": declared_parameter,
            "test_behavior": doc.get("test_behavior") or "",
            "tech": list(doc.get("technology_list") or []),
            "evidence": [f"research:{doc.get('title') or doc.get('topic') or ''}"],
            "requires_auth": category in SESSION_CATEGORIES,
            "session_ready": True,
            "auth_account": doc.get("account") or "",
            "auth_origin": "",
            "research_id": str(doc.get("_id")),
        }
        # A research note records the *input* it investigated but not the
        # observed request scope.  Resolve that scope from the retained
        # observation exactly as the endpoint lane does, otherwise the
        # downstream gate sees a parameter with no location/method and the
        # strategy identity drifts from the equivalent measured candidate.
        if declared_parameter:
            item["test_method"] = str(doc.get("method") or "").upper()
            item["test_location"] = str(doc.get("test_location") or "")
        item.update(hypotheses.from_item(item))
        item["hypotheses"] = _hypotheses_for(item, [category])
        # Preserve the exact method/body and the investigator's complete
        # hypothesis/oracle. A host/path lookup can select a sibling GET shell.
        behavior_row = doc.get("target_intel") or (
            (behavior or {}).get((host, norm)) if isinstance(behavior, dict) else None)
        # A research note embeds the Target Intel it saw. That snapshot goes
        # stale: the note for /GDOOnline/api/Search/GetSearchResults carried an
        # anonymous HTTP 200 while the live record had since measured 403 and
        # authentication_required=true. Releasing on the older snapshot tests a
        # surface state that no longer exists, so prefer the newer observation.
        live_record = (behavior or {}).get((host, norm)) if isinstance(behavior, dict) else None
        if live_record and _newer_observation(live_record, behavior_row):
            behavior_row = live_record
        if doc.get("investigation_task_id"):
            for field in hypotheses.HYPOTHESIS_KEYS + ("baseline_plan", "validation_criteria"):
                if doc.get(field):
                    item[field] = doc[field]
            for field in ("test_method", "test_location", "investigation_task_id", "evidence_references",
                          "security_boundary", "behavior_revision", "behavior_revision_evidence", "metadata"):
                item[field] = doc.get(field)
            item["hypotheses"] = [{field: item.get(field) for field in
                                  hypotheses.HYPOTHESIS_KEYS + ("baseline_plan", "validation_criteria")}]
        active, origin = intel.live_accounts(program)
        item, _record = intel.attach(
            item, program=program, info={}, changes=0, prior_tasks=[],
            behavior=behavior_row, session_ready=bool(active), two_accounts=len(active) >= 2,
            params=item.get("params") or [],
            body_params=item.get("body_params") or [])
        item["session_ready"] = bool(active)
        item["auth_origin"] = origin
        item["auth_account"] = active[0]["account"] if active else ""
        if item.get("test_parameter") and not item.get("test_location"):
            # The note names the input but not its request location.  Take the
            # location/method from the retained observation so the strategy
            # identity matches the equivalent measured candidate instead of
            # looking like a fresh experiment on the same surface.
            scope = _input_scope(item, item["test_parameter"])
            item["test_method"] = (item.get("test_method") or
                                   scope.get("method") or "")
            item["test_location"] = scope.get("location") or ""
            if not item.get("test_behavior"):
                item["test_behavior"] = _test_behavior(
                    item, category, item["test_parameter"])
        item["candidate_id"] = hypotheses.candidate_id(item)
        item["evidence_fingerprint"] = hypotheses.evidence_fingerprint(item)
        seen.add(key)
        out.append(item)
    return out


def _url_candidates(program: str, limit: int = 1500, *, advance_cursor: bool = False) -> list[dict[str, Any]]:
    """Observed crawl URLs with a semantic parameter, deduplicated by path.

    The raw ``urls`` collection also contains crawler spam (long random paths
    with a one-letter parameter).  Those are not an input surface.
    """
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    query = {"program_name": program, "params": {"$exists": True, "$ne": []}}
    # A fixed newest-15k window repeatedly scanned the same URLs forever.
    # Use the existing _id index for a bounded keyset walk, without adding an
    # index to the read-only Watch database or sorting/skipping millions.
    cursor_key=f"url_scan_cursor:{program}"
    cursor=db.get_state(cursor_key) if advance_cursor else None
    if cursor:
        from bson import ObjectId
        query['_id']={'$lt':ObjectId(cursor)}
    last_id=None
    scanned=0
    scope_cache={}
    for doc in db.watch()["urls"].find(query, {"subdomain":1,"path":1,"params":1,"url":1}).sort(
            "_id", -1).hint('_id_').limit(max(limit * 10, 1500)):
        last_id=doc['_id']
        scanned+=1
        host = (doc.get("subdomain") or "").strip().lower()
        path = doc.get("path") or "/"
        if not host or _static_asset(path) or _static_like(path):
            continue
        if host not in scope_cache:
            scope_cache[host]=auth.host_in_program_scope(program,host)
        if not scope_cache[host]:
            continue
        params = [name for name in (doc.get("params") or []) if _param_ok(name)]
        if not params:
            continue
        # Random crawler URLs: a long mixed-case token as the last segment.
        last = (path.rstrip("/").rsplit("/", 1)[-1] or "")
        if len(last) >= 40 and re.search(r"[A-Z]", last) and re.search(r"\d", last):
            continue
        key = (host, coverage.normalize_path(path))
        if key in seen:
            continue
        seen.add(key)
        out.append({"program_name": program, "subdomain": host,
                    "path": path, "example_url": doc.get("url") or "",
                    "params": params, "params_from_crawl": params,
                    "hit_count": 0, "methods": []})
        if len(out) >= limit:
            break
    if advance_cursor:
        db.set_state(cursor_key,str(last_id) if last_id else None)
        db.set_state(f'url_scan_last:{program}',{'at':db.utcnow(),'rows_examined':scanned,
            'unique_semantic_candidates':len(out),'cursor_before':cursor,
            'cursor_after':str(last_id) if last_id else None})
    return out


def _existing_task_index(program: str) -> tuple[set[str], set[tuple[str, str, str]],
                                                 dict[tuple[str, str, str], list[dict[str, Any]]]]:
    """Execution dedup and prior-result context from durable tasks.

    This index is intentionally separate from :func:`coverage.snapshot`.
    Any prior task blocks automatic replay, while only audited request/response
    evidence is test coverage.
    """
    keys: set[str] = set()
    paths: set[tuple[str, str, str]] = set()
    prior: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in db.tasks().find(
            {"program_name": program, "category": {"$nin": ["AUTH_LOGIN", "VALIDATION"]}},
            {"dedupe_key": 1, "asset": 1, "endpoint": 1, "category": 1,
             "status": 1, "task_id": 1, "evidence_criterion": 1,
             "result.conclusion": 1, "result.evidence": 1,
             "result.details": 1, "metadata": 1,
             "result.coverage_eligible": 1, "result.test_validity": 1,
             "result.evidence_audit.tested_with_evidence": 1,
             "target_intel": 1, "finished_at": 1, "created_at": 1,
             "updated_at": 1, "program_name": 1, "parameter": 1,
             "method": 1, "test_method": 1, "input_location": 1,
             "test_location": 1, "test_behavior": 1,
             # The experiment identity is derived from the hypothesis prose.
             # Omitting it made the index compute a *different* strategy for a
             # Task than the release path computed for its own repeat, so the
             # repeat never matched its predecessor (T-20261112-deeded vs
             # T-20261112-eea54c on /api/check-host.php).
             "proposed_safe_test": 1, "vulnerability_hypothesis": 1,
             "validation_criteria": 1}):
        if row.get("dedupe_key"):
            keys.add(row["dedupe_key"])
        host = (row.get("asset") or "").strip().lower()
        category = row.get("category") or ""
        if host and category and row.get("endpoint"):
            path = coverage.normalize_path(row["endpoint"])
            paths.add((host, path, category))
            result = row.get("result") or {}
            validity = result.get("test_validity") or {}
            task_item = {
                "program_name": program, "subdomain": host,
                "endpoint": row.get("endpoint"), "normalized_path": path,
                "category": category, "intel": row.get("target_intel") or {},
                "test_parameter": row.get("parameter") or "",
                "test_location": row.get("test_location") or
                                 row.get("input_location") or "",
                "test_behavior": row.get("test_behavior") or "",
                "test_method": row.get("test_method") or row.get("method") or "GET",
                "method": row.get("method") or "GET",
                "proposed_safe_test": row.get("proposed_safe_test") or "",
                "vulnerability_hypothesis": row.get("vulnerability_hypothesis") or "",
                "validation_criteria": row.get("validation_criteria") or "",
                "requires_auth": bool(row.get("auth_required") or
                                       row.get("authenticated_account")),
                "auth_account": row.get("auth_account") or
                                row.get("authenticated_account") or "",
                "owner_account": row.get("owner_account") or "",
            }
            prior.setdefault((host, path, category), []).append({
                "task_id": row.get("task_id"), "category": category,
                "status": row.get("status"),
                "tested": (row.get("evidence_criterion") == coverage.TESTED_WITH_EVIDENCE or
                           bool(((row.get("result") or {}).get("evidence_audit") or {}).get(
                               "tested_with_evidence"))),
                "criterion": row.get("evidence_criterion"),
                "conclusion": result.get("conclusion"),
                "coverage_eligible": result.get("coverage_eligible"),
                "validity_status": validity.get("status"),
                "missing_evidence": list(validity.get("required_evidence") or [])[:12],
                "validity_reasons": list(validity.get("reasons") or [])[:8],
                "request_executed": validity.get("request_executed"),
                "hypothesis_evaluated": validity.get("hypothesis_evaluated"),
                "evidence": list(result.get("evidence") or []),
                "evidence_fingerprint": hypotheses.evidence_fingerprint(task_item),
                "parameter": str(row.get("parameter") or "").lower(),
                "parameters": coverage.tested_parameters(row),
                "behavior": coverage.behavior_key(row),
                "method": row.get("test_method") or row.get("method") or
                (row.get("target_intel") or {}).get("method") or "",
                "location": row.get("test_location") or row.get("input_location") or "",
                "discovery_goal": (row.get("metadata") or {}).get("discovery_goal") or "",
                "oracle_attempted": bool((row.get("metadata") or {}).get("oracle_attempted")),
                "finished_at": row.get("finished_at"),
                "created_at": row.get("created_at"),
                "updated_at": row.get("updated_at"),
                "context_key": coverage.context_key(row),
                # Identity of the *experiment*, not the Task.  Two attempts at
                # the same strategy compare equal even when their intel
                # bookkeeping (observed parameter list, evidence paths) drifted.
                "strategy_id": hypotheses.strategy_identity(task_item),
            })
    return keys, paths, prior


def _strategy_signature(row: dict[str, Any]) -> tuple[str, ...]:
    """Comparable experiment signature tolerant of legacy rows.

    Uses the recorded parameter/behaviour/method/location, reconstructing the
    tactic from ``behavior`` when the raw ``test_behavior`` was never stored.
    """
    behavior = str(row.get("test_behavior") or row.get("behavior") or "").lower()
    tactic = hypotheses.strategy_tactic(behavior)
    parameter = str(row.get("test_parameter") or row.get("parameter") or "").strip().lower()
    location = str(row.get("test_location") or row.get("location") or "").strip().lower()
    method = str(row.get("test_method") or row.get("method") or "").upper()
    behavior_key = str(row.get("behavior") or row.get("test_behavior") or "").strip().lower()
    return (
        str(row.get("category") or "").upper(),
        parameter,
        behavior_key,
        method,
        location,
        tactic,
    )


def execution_dedup_decision(rows: list[dict[str, Any]] | None,
                             item: dict[str, Any] | None = None) -> dict[str, Any]:
    """Classify execution history without claiming it is evidence coverage.

    No terminal failure, incomplete result or review item becomes eligible for
    automatic replay. New evidence is reported only for an explicit future
    re-evaluation decision.
    """
    # Principal context must match, but a free-text boundary label must not
    # partition anonymous history: legacy rows carry no label, newer ones carry
    # a description, and both describe the same anonymous experiment.
    current_context = hypotheses.strategy_context(item or {})

    def _context(row: dict[str, Any]) -> str:
        return hypotheses.strategy_context(row)

    history = [row for row in rows or [] if _context(row) == current_context]
    statuses = {str(row.get("status") or "unknown") for row in history}
    tested = [row for row in history if row.get("tested")]
    # Only an eligible negative (or a legacy TESTED_NEGATIVE with evidence)
    # covers an equivalent behavior.  A request that was executed but whose
    # hypothesis was not evaluated (T-2b75d0/T-2ebf2e/T-021a43) must not block
    # a new observation just because the evidence audit saw an HTTP line.
    covered = [row for row in history
               if row.get("coverage_eligible") is True
               or (row.get("coverage_eligible") is None and row.get("tested")
                   and str(row.get("conclusion") or "").upper() == "TESTED_NEGATIVE")]
    insufficient = [row for row in history
                    if row.get("coverage_eligible") is False and row.get("tested")]
    current_fingerprint = hypotheses.evidence_fingerprint(item or {}) if item else ""
    # Material-evidence comparison must be against the *same experiment*.
    # Comparing against a sibling strategy's fingerprint makes any different
    # tactic look like "new evidence" for this one.
    strategy = hypotheses.strategy_identity(item or {}) if item else ""
    same_strategy = [row for row in history
                     if str(row.get("strategy_id") or "") == strategy] if strategy else []
    if not same_strategy and item:
        # Legacy rows predate ``strategy_id``.  Compare on the tactic class
        # derived from the *recorded behavior* (which coverage.behavior_key
        # recovers from the result contract) so an old task with an empty
        # ``test_behavior`` is still recognised as the same experiment.
        #
        # Restrict this to rows that genuinely have no recorded strategy.  A
        # modern row already carries the exact experiment identity (which also
        # accounts for the described tactic); re-deriving a coarse signature
        # for it made a genuinely different tactic look like the executed one
        # and permanently blocked the surface.
        #
        # A row with no category cannot be classified at all.  Treat it as
        # possibly the same experiment: the conservative choice preserves the
        # old blocking behaviour instead of silently declaring a surface fresh.
        current = _strategy_signature(item)
        if current[0]:
            same_strategy = [row for row in history
                             if not str(row.get("strategy_id") or "")
                             and (_strategy_signature(row) == current
                                  or not _strategy_signature(row)[0])]
    fingerprint_basis = same_strategy if same_strategy else history
    prior_fingerprints = {str(row.get("evidence_fingerprint") or "")
                          for row in fingerprint_basis}
    new_evidence = bool(current_fingerprint and current_fingerprint not in prior_fingerprints)
    # The attempt cap and terminal-history lists are per *experiment*, never per
    # endpoint.  A genuinely different tactic on the same input is independent:
    # it must not be blocked because two quoting probes elsewhere on this input
    # were inconclusive.  When no matching strategy exists the lists are empty,
    # which is the correct "this experiment has not been tried" state.
    insufficient = [row for row in insufficient if row in same_strategy]
    tested = [row for row in tested if row in same_strategy]
    covered = [row for row in covered if row in same_strategy or not item]
    # Active/failed/review state is also per experiment: another strategy
    # awaiting review must not block a different one on the same input.
    scoped_statuses = {str(row.get("status") or "unknown")
                       for row in same_strategy} if item else statuses
    if scoped_statuses & {"queued", "assigned", "running"}:
        reason, blocked = "active_task", True
    elif "needs_review" in scoped_statuses:
        reason, blocked = "needs_review_manual", True
    elif scoped_statuses & {"failed", "timeout"}:
        reason, blocked = "failed_manual", True
    elif covered:
        reason, blocked = "tested_with_evidence", True
    elif same_strategy and any(
            row.get("validity_status") in {"INCONCLUSIVE", "INSUFFICIENT_EVIDENCE"}
            and row.get("tested") for row in same_strategy):
        # The same experiment already produced a conclusion.  A repeat would
        # only re-observe the same behaviour, so it requires a *material*
        # evidence revision.  A merely different fingerprint is not enough: the
        # fingerprint has repeatedly drifted on bookkeeping alone (the intel
        # record's incidental parameter list, a new evidence filename), which is
        # exactly how T-20261112-99a5f6 re-ran T-20261109-d7bfe0's identical
        # quoting probe.  Only a genuinely different tactic or class — which is
        # a different strategy identity — reopens work.
        reason, blocked = "strategy_already_executed", True
    elif insufficient and new_evidence and len(insufficient) < 2:
        # One better-controlled re-evaluation on a new observation; twice is
        # the cap so an untouched surface cannot loop forever.
        reason, blocked = "insufficient_new_evidence", False
    elif insufficient:
        reason, blocked = "insufficient_attempt_limit", True
    elif tested:
        reason, blocked = "tested_with_evidence", True
    elif same_strategy and any(
            row.get("status") in {"completed", "needs_review", "failed", "timeout"}
            for row in same_strategy):
        # This exact experiment ran to a terminal state.  Only the same
        # strategy may block itself; a sibling strategy is independent.
        reason, blocked = "incomplete_terminal", True
    else:
        reason, blocked = "none", False
    return {
        "blocked_automatic": blocked,
        "reason": reason,
        "task_ids": [row.get("task_id") for row in history if row.get("task_id")],
        "statuses": sorted(statuses),
        "tested_task_ids": [row.get("task_id") for row in tested if row.get("task_id")],
        "insufficient_attempts": len(insufficient),
        "new_evidence": new_evidence,
        "current_evidence_fingerprint": current_fingerprint or None,
        "strategy_id": strategy or None,
        "strategy_task_ids": [row.get("task_id") for row in same_strategy
                              if row.get("task_id")],
        "re_evaluation": ("new_evidence_recheck" if reason == "insufficient_new_evidence"
                          else "material_evidence_required"
                          if reason == "strategy_already_executed"
                          else "manual_review_required" if history else "not_required"),
    }


def _trace_decision(trace: list[dict[str, Any]] | None, item: dict[str, Any],
                    decision: str, **detail: Any) -> None:
    if trace is None:
        return
    provenance = item.get("test_request_provenance") or {}
    if not provenance and isinstance(item.get("intel"), dict):
        provenance = item["intel"].get("request_provenance") or {}
    evidence_refs = list(dict.fromkeys(
        ref for ref in [*(provenance.get("request_evidence") or []),
                        *(provenance.get("response_evidence") or [])]
        if isinstance(ref, str) and ref.startswith("/") and "?" not in ref))[:8]
    row = {
        "candidate_id": item.get("candidate_id") or hypotheses.candidate_id(item),
        "candidate_fingerprint": item.get("evidence_fingerprint") or
                                 hypotheses.evidence_fingerprint(item),
        "evidence_revision": item.get("evidence_fingerprint") or
                             hypotheses.evidence_fingerprint(item),
        "program": item.get("program_name"), "host": item.get("subdomain"),
        "path": item.get("normalized_path"), "category": item.get("category"),
        "method": item.get("test_method") or item.get("method") or
                  ((item.get("methods") or [""])[0]),
        "parameter": item.get("test_parameter") or item.get("parameter") or "",
        "requires_auth": bool(item.get("requires_auth")),
        "session_ready": bool(item.get("session_ready")),
        "owned_resource_ready": bool(item.get("resource_ready")),
        "evidence_refs": evidence_refs,
        "priority": item.get("priority"),
        "gate_ok": bool((item.get("quality_gate") or {}).get("ok")),
        "gate_action": (item.get("quality_gate") or {}).get("action"),
        "gate_missing": list((item.get("quality_gate") or {}).get("missing") or []),
        "decision": decision, **detail,
    }
    if item.get("_evograph_measurement"):
        row["evograph"] = item["_evograph_measurement"]
    if len(trace) < 1500:
        trace.append(row)


_PARAM_TEST_CATEGORIES = {"WATCH_SSRF", "WATCH_INJECTION", "WATCH_XSS"}
_TEST_SEARCH_INPUTS = {
    "q", "query", "search", "searchterm", "term", "terms", "keyword",
    "keywords", "filter", "filters", "pfilter", "sort", "sortby", "sortorder", "orderby",
}


def _test_parameters(item: dict[str, Any], category: str) -> list[str]:
    """Concrete inputs that justify separate hypotheses on this endpoint."""
    record = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    if category == "WATCH_SSRF":
        return list(dict.fromkeys(row["name"] for row in
                                 intel.observed_network_inputs(record)))[:80]
    if category == "WATCH_INJECTION":
        observed = [str(value).strip() for value in
                    (record.get("observed_request_parameters") or []) +
                    (record.get("observed_body_parameters") or [])
                    if str(value).strip()]
        return [name for name in observed
                if name.lower() in _TEST_SEARCH_INPUTS][:2]
    if category == "WATCH_XSS":
        return list(dict.fromkeys(str(name).strip() for name in
            (record.get("observed_request_parameters") or []) +
            (record.get("observed_body_parameters") or []) if str(name).strip()))[:80]
    return []


def _prior_matches_parameter(row: dict[str, Any], parameter: str) -> bool:
    """Does prior execution intent or measured scope intersect this input?"""
    if not parameter:
        return True
    # Execution dedup is separate from negative coverage. An explicitly
    # assigned input must not replay because its Agent stopped before testing.
    if str(row.get("parameter") or "").strip().lower() == parameter.lower():
        return True
    scope = [str(value).lower() for value in (row.get("parameters") or [])
             if str(value).strip()]
    if scope:
        return parameter.lower() in scope
    # A task with explicit non-coverage validity (INSUFFICIENT/INCONCLUSIVE)
    # must not claim every other observed input on the endpoint.  Only its
    # exact parameter/scope can match; otherwise it would suppress the whole
    # endpoint just because one HTTP exchange was once recorded.
    if row.get("coverage_eligible") is False:
        return False
    # A tested legacy task with real evidence is conservative: its exact input
    # is unknown, so it may still be the same behavior.  An incomplete task
    # without evidence does not claim coverage of every other parameter.
    return bool(row.get("tested") and row.get("evidence"))


def _input_scope(item: dict[str, Any], parameter: str) -> dict[str, Any]:
    record = item.get("intel") or {}
    network = next((row for row in intel.observed_network_inputs(record)
                    if row["name"] == parameter and
                    (not item.get("test_location") or row["location"] == item["test_location"])), None)
    if network:
        return network
    return {"name": parameter,
            "method": str(item.get("test_method") or record.get("method") or "GET").upper(),
            "location": item.get("test_location") or ("body" if parameter.lower() in
                [str(p).lower() for p in record.get("observed_body_parameters") or []] else "query")}


def _prior_matches_scope(row: dict[str, Any], scope: dict[str, Any]) -> bool:
    # Legacy rows without a scope stay conservative. Explicit scopes never
    # claim the same-named input from another method or request location.
    return all(not row.get(key) or str(row[key]).lower() == str(scope.get(key) or "").lower()
               for key in ("method", "location"))


def _choose_test_parameter(item: dict[str, Any], category: str,
                           covered: dict[str, Any],
                           prior: list[dict[str, Any]]) -> str:
    params = _test_parameters(item, category)
    if not params:
        return ""
    host = item.get("subdomain") or ""
    norm = item.get("normalized_path") or coverage.normalize_path(item.get("path") or "/")
    covered_params = covered.get("parameters") or {}
    scopes = (intel.observed_network_inputs(item.get("intel") or {})
              if category == "WATCH_SSRF" else [_input_scope(item, parameter) for parameter in params])

    def select(scope):
        item["test_method"] = scope["method"]
        item["test_location"] = scope["location"]
        return scope["name"]

    for scope in scopes:
        parameter = scope["name"]
        if (host, norm, category, parameter.lower()) in covered_params:
            continue
        behavior = _test_behavior({**item, "test_location": scope["location"]}, category, parameter)
        method, location = scope["method"], scope["location"]
        if (host, norm, category, parameter.lower(), behavior, method, location) in (covered.get("scoped_behaviors") or {}):
            continue
        if (host, norm, category, parameter.lower(), behavior) in (covered.get("behaviors") or {}):
            continue
        if any(_prior_matches_parameter(row, parameter) and
               _prior_matches_behavior(row, behavior) and _prior_matches_scope(row, scope)
               for row in prior):
            continue
        return select(scope)
    # Every observed input is already covered or has prior execution history.
    # Returning the first one here manufactured a new task with a fresh
    # observation value (for example a new SAMLRequest nonce) even though the
    # input/behavior/method/location were unchanged; that bypassed the
    # execution-dedup check below and repeatedly dispatched the same surface
    # (partners.digicert.com/T-20261105-12dd46, T-20261105-58a79d).
    return ""


def _test_behavior(item: dict[str, Any], category: str,
                   parameter: str) -> str:
    """Default behavior label for the candidate's concrete test class."""
    record = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    if category == "WATCH_SSRF":
        if _input_scope(item, parameter).get("input_type") == "hostname":
            return "ssrf_hostname_control"
        if _input_scope(item, parameter).get("location") == "body":
            return "ssrf_fetch_control"
        return "ssrf_redirect_control"
    if category == "WATCH_INJECTION":
        endpoint = str(record.get("endpoint") or "")
        if parameter.lower() in {"filters", "filter"}:
            return "injection_json_filter"
        if parameter.lower() == "pfilter" or "json" in endpoint.lower():
            return "injection_json_quote"
        return "injection_quote"
    if category == "WATCH_XSS":
        return "xss_reflection"
    return ""


def _prior_matches_behavior(row: dict[str, Any], behavior: str) -> bool:
    if not behavior:
        return True
    scope = str(row.get("behavior") or "").strip().lower()
    if scope == "xss_input_validation" and behavior.lower() == "xss_reflection":
        return True
    if scope and not scope.endswith("_generic"):
        return scope == behavior.lower()
    # Legacy rows and generic labels did not record a distinct behavior.
    # They stay conservative and block the parameter until a behavior-scoped
    # record exists.
    return True


def _endpoint_items(ep: dict[str, Any], *, program: str,
                    info: dict[str, Any], changes: dict[str, int],
                    covered: dict[str, Any], seen_keys: set[str],
                    roles: set[str] | None, session_ready: bool,
                    auth_account: str, auth_origin: str,
                    learning_snapshot: dict[Any, int], min_priority: int,
                    existing_keys: set[str] | None = None,
                    existing_paths: set[tuple[str, str, str]] | None = None,
                    prior_tasks: dict[tuple[str, str, str], list[dict[str, Any]]] | None = None,
                    behavior: dict[tuple[str, str], dict[str, Any]] | None = None,
                    two_accounts: bool = False,
                    resource_ready: bool = False,
                    owner_account: str = "", funnel=None,
                    deferred_candidates: list[dict[str, Any]] | None = None,
                    decision_trace: list[dict[str, Any]] | None = None,
                    base_learning_snapshot: dict[Any, int] | None = None,
                    graph_snapshot: dict[Any, int] | None = None,
                    hunt_only: bool = False) -> list[dict[str, Any]]:
    """Turn one recon endpoint into up to three category-specific tasks."""
    host = (ep.get("subdomain") or "").strip().lower()
    path = ep.get("path") or "/"
    def count(reason):
        if funnel is not None:
            funnel[reason] += 1
    count("endpoints_seen")
    if not host or any(part in path.lower() for part in NOISE_PATH_PARTS):
        count("noise_or_missing_host")
        return []
    if _static_asset(path):
        count("static_asset")
        return []
    if _waf_artifact(path) or _waf_artifact(ep.get("example_url") or ""):
        # Cloudflare/Incapsula challenge artifacts are not application input
        # surfaces; a discovery request to them only produces another block.
        count("waf_artifact")
        return []
    if host in covered["hosts"]:
        # WAF/access cooldown is normally host-wide.  A recent exact-path HTTP
        # observation is stronger evidence than that wildcard and can proceed;
        # other paths remain protected by the cooldown.
        behavior_row = (behavior or {}).get((host, coverage.normalize_path(path)))
        if not _fresh_verified_path(behavior_row):
            count("host_cooldown")
            return []
        count("host_cooldown_path_verified")
    params, body_params = _usable_params(ep)
    if not (params or body_params) and intel.error_page_route(ep.get("example_url") or path):
        count("error_page_without_observed_input")
        return []
    scored = score_endpoint(ep, list(info.get("tech") or []), changes,
                            params=params, body_params=body_params)
    if not scored:
        # A high-traffic endpoint with a real but weak observed input (page,
        # lang, filter, ...) is an evidence gap, not a reason to disappear.
        # Queue one bounded read-only observation instead of a security test.
        weak_inputs = [str(name).lower() for name in (params + body_params)]
        if ((params or body_params)
                and any(name in _WEAK_DISCOVERY_PARAMS for name in weak_inputs)
                and int(ep.get("hit_count") or 0) >= 1000
                and not ep.get("_observed_intel")):
            category = "WATCH_XSS" if params else "WATCH_INJECTION"
            record = intel.from_endpoint(ep, program=program)
            item = {
                "program_name": program, "subdomain": host, "path": path,
                "endpoint": ep.get("example_url") or f"https://{host}{path}",
                "normalized_path": coverage.normalize_path(path),
                "category": category, "params": params, "body_params": body_params,
                "methods": ep.get("methods") or ["GET"],
                "method": str((ep.get("methods") or ["GET"])[0]).upper(),
                "test_parameter": (params or body_params)[0],
                "test_behavior": "xss_reflection" if category == "WATCH_XSS" else "injection_quote",
                "test_location": "query" if params else "body",
                "test_method": str((ep.get("methods") or ["GET"])[0]).upper(),
                "priority": 10, "session_ready": bool(session_ready),
                "intel": record, "target_intel": record,
                "quality_gate": {
                    "ok": False, "action": "enrichment",
                    "missing": ["semantic_signal_not_observed"],
                    "category": category, "verified": False,
                    "confidence": record.get("confidence_score"),
                    "auth_level": "anonymous", "anonymous_eligible": True,
                    "session_ready": session_ready,
                    "two_accounts": two_accounts, "resource_ready": resource_ready,
                },
                "_weak_param_discovery": True,
            }
            item["candidate_id"] = hypotheses.candidate_id(item)
            item["evidence_fingerprint"] = hypotheses.evidence_fingerprint(item)
            count("weak_param_discovery")
            if hunt_only:
                count("hunt_capacity_gate_excluded")
                _trace_decision(decision_trace, item, "hunt_capacity_gate_excluded",
                                gate_missing=["semantic_signal_not_observed"],
                                gate_action="enrichment")
                return []
            return [item]
        count("no_semantic_signal")
        return []
    categories = _selected_categories(scored, roles)
    if not categories:
        count("no_available_specialist")
        return []
    if not params and not body_params:
        # No observed feature: only an object-id path can still justify
        # IDOR/BOLA; auth-flow paths can justify a session test.
        if not ((scored["category"] == "WATCH_IDOR_BAC" and _object_segment(path))
                or scored["category"] == "WATCH_AUTH_SESSION"):
            count("no_observed_input")
            return []
    if _static_like(path) and not any(STRONG_PARAM.search(p) for p in params):
        count("static_like_without_strong_input")
        return []
    if _static_like(path) and not any(
            marker in path.lower() for marker in
            ("/api/", "/oauth", "/authorize", "/upload", "/graphql")):
        count("static_like_without_application_route")
        return []
    norm = coverage.normalize_path(path)
    example = ep.get("example_url") or (info.get("url") or "")
    out: list[dict[str, Any]] = []
    for category in categories:
        count("category_hypotheses")
        # Authentication/session hunting is explicitly out of scope for this
        # production-quality pass.  Lifecycle login/renewal Tasks are created
        # by the Broker, never by the hunting capacity scheduler.
        if hunt_only and category == "WATCH_AUTH_SESSION":
            count("auth_hunting_out_of_scope")
            continue
        ep_methods = ep.get("methods") or ["GET"]
        if isinstance(ep_methods, str):
            ep_methods = [ep_methods]
        observed_method = str((ep.get("_observed_intel") or {}).get("method") or
                              ep.get("method") or ep_methods[0]).upper()
        key = f"{category}|{host}|{norm}|{observed_method}"
        if key in seen_keys:
            count("same_scan_dedup")
            continue
        legacy_priority = int(scored["priority"])
        top = max(int(v) for v in (scored.get("all_categories") or
                                   {category: legacy_priority}).values())
        category_score = int((scored.get("all_categories") or {}).get(category, top))
        legacy_priority = max(0, legacy_priority - max(0, (top - category_score) // 3))
        item = dict(scored)
        item.update({
            "program_name": program,
            "subdomain": host,
            "endpoint": example or path,
            "title": info.get("title") or "",
            "status_code": info.get("status_code"),
            "changes": changes.get(host, 0),
            "path": path,
            "normalized_path": norm,
            "category": category,
            "priority": legacy_priority,
            "legacy_priority": legacy_priority,
            "requires_auth": category in SESSION_CATEGORIES,
            "session_ready": session_ready,
            "auth_account": auth_account,
            "owner_account": owner_account,
            "auth_origin": auth_origin,
            "methods": [observed_method],
            "_observed_intel": ep.get("_observed_intel"),
        })
        item.update(hypotheses.from_item(item))
        item["hypotheses"] = _hypotheses_for(item, categories)
        item["learning_adjustment"] = learning_snapshot.get(
            (host, norm, category), 0)
        prior = (prior_tasks or {}).get((host, norm, category), [])
        enrichment_prior = (prior_tasks or {}).get((host, norm, "WATCH_ENRICHMENT"), [])
        behavior_row = ep.get("_observed_intel") or (behavior or {}).get((host, norm))
        item, _record = intel.attach(
            item, program=program, info=info,
            changes=changes.get(host, 0), prior_tasks=prior,
            behavior=behavior_row, session_ready=session_ready,
            two_accounts=two_accounts, resource_ready=resource_ready,
            params=params, body_params=body_params)
        gate = item.get("quality_gate") or {}
        # An explicit anonymous boundary check does not need a session.
        item["requires_auth"] = bool(
            category in SESSION_CATEGORIES and
            gate.get("auth_level") != "anonymous")
        test_parameter = _choose_test_parameter(item, category, covered, prior)
        test_behavior = _test_behavior(item, category, test_parameter) if test_parameter else ""
        # A category-level quality gate can be open because the endpoint has
        # some observed inputs, while the specialist chooser still has no
        # concrete input it can safely exercise. Keep that distinction: an
        # endpoint with no selected, observed parameter is discovery work,
        # not an executable security hypothesis.
        if category in {"WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION"} and not test_parameter:
            gate = dict(item.get("quality_gate") or {})
            gate.update(ok=False, action="enrichment", missing=list(dict.fromkeys(
                (gate.get("missing") or []) + ["observed_test_parameter_not_selected"])))
            item["quality_gate"] = gate
        if test_parameter:
            item["test_parameter"] = test_parameter
        if test_behavior:
            item["test_behavior"] = test_behavior
        if test_parameter:
            scope = _input_scope(item, test_parameter)
            item["test_location"] = scope["location"]
            item["test_method"] = scope["method"]
            item["test_input_type"] = scope.get("input_type") or ""
            item["test_request_provenance"] = scope.get("provenance") or {}
        if (category == "WATCH_XSS" and prior and
                any(row.get("behavior") == "xss_input_validation" for row in prior)):
            signals = _record.get("input_behavior_evidence") or []
            if not any(str(row.get("parameter") or "").lower() == test_parameter.lower()
                       and row.get("evidence_path") for row in signals if isinstance(row, dict)):
                # A different locale field in the same captured baseline is
                # not a new XSS hypothesis after validation-only negatives.
                gate = dict(item.get("quality_gate") or {})
                gate.update(ok=False, action="enrichment", missing=list(dict.fromkeys(
                    (gate.get("missing") or []) + ["new_input_behavior_not_observed"])))
                item["quality_gate"] = gate
        item["candidate_id"] = hypotheses.candidate_id(item)
        item["evidence_fingerprint"] = hypotheses.evidence_fingerprint(item)

        history_key = (host, norm, category)
        if test_parameter and test_behavior:
            test_location = item["test_location"]
            item["test_location"] = test_location
            coverage_row = (covered.get("scoped_behaviors") or {}).get(
                (host, norm, category, test_parameter.lower(), test_behavior,
                 str(_record.get("method") or "GET").upper(), test_location))
            coverage_row = coverage_row or (covered.get("behaviors") or {}).get(
                (host, norm, category, test_parameter.lower(), test_behavior))
        elif test_parameter:
            coverage_row = (covered.get("parameters") or {}).get(
                (host, norm, category, test_parameter.lower()))
        else:
            coverage_row = (covered.get("path_rows") or {}).get(history_key)
        if (test_parameter and coverage_row) or (
                not test_parameter and history_key in covered["paths"]):
            count("coverage_cooldown")
            _trace_decision(
                decision_trace, item, "coverage_blocked",
                coverage_task_id=(coverage_row or {}).get("task_id"),
                coverage_tested=(coverage_row or {}).get("tested"),
                coverage_outcome=(coverage_row or {}).get("outcome"),
                parameter=test_parameter or None)
            continue

        if category == "WATCH_XSS":
            endpoint_insufficient = [
                row for row in prior
                if row.get("coverage_eligible") is False and row.get("tested")]
            if len(endpoint_insufficient) >= 2:
                # Two unattributable/unreflected XSS probes on the same
                # endpoint are enough for one supply cycle.  Sibling body
                # fields on the same JSON response are not new security
                # behavior; continue with another endpoint instead.
                count("execution_dedup:insufficient_endpoint_limit")
                _trace_decision(decision_trace, item,
                                "insufficient_endpoint_limit",
                                prior=[row.get("task_id") for row in endpoint_insufficient])
                continue
        prior_scope = ([row for row in prior
                        if _prior_matches_parameter(row, test_parameter)
                        and _prior_matches_behavior(row, test_behavior)
                        and _prior_matches_scope(row, _input_scope(item, test_parameter))]
                       if test_parameter else prior)
        execution = execution_dedup_decision(prior_scope, item)
        if execution["blocked_automatic"]:
            count("execution_dedup:" + execution["reason"])
            _trace_decision(decision_trace, item, "execution_dedup",
                            execution=execution, coverage_active=False,
                            parameter=test_parameter or None)
            continue
        if existing_paths and history_key in existing_paths and not test_parameter:
            # Compatibility guard for callers that supplied only the old path
            # set. In production the richer task index is also available; keep
            # its provenance and validity attached so this conservative path
            # block is not misreported as an unknown duplicate.
            path_history = prior or []
            path_task_ids = [row.get("task_id") for row in path_history
                             if row.get("task_id")]
            path_tested_ids = [row.get("task_id") for row in path_history
                               if row.get("task_id") and row.get("tested")]
            path_missing = list(dict.fromkeys(
                value for row in path_history
                for value in (row.get("missing_evidence") or [])))[:12]
            path_validity = sorted({str(row.get("validity_status") or "UNKNOWN")
                                    for row in path_history})
            current_revision = hypotheses.evidence_fingerprint(item)
            prior_revisions = {str(row.get("evidence_fingerprint") or "")
                               for row in path_history}
            path_reason = ("historical_path_valid_negative" if any(
                row.get("coverage_eligible") is True for row in path_history)
                else "historical_path_inconclusive" if any(
                    row.get("coverage_eligible") is False and row.get("tested")
                    for row in path_history)
                else "historical_path_unverified")
            count("execution_dedup:legacy_unknown")
            _trace_decision(decision_trace, item, "execution_dedup",
                            execution={"reason": path_reason,
                                "blocked_automatic": True,
                                "task_ids": path_task_ids,
                                "tested_task_ids": path_tested_ids,
                                "validity_statuses": path_validity,
                                "missing_evidence": path_missing,
                                "new_evidence": bool(current_revision and
                                    prior_revisions and current_revision not in prior_revisions),
                                "current_evidence_fingerprint": current_revision,
                                "re_evaluation": "wait_for_material_evidence"},
                            coverage_active=False)
            continue
        if existing_keys:
            dedupe = tasks.dedupe_key(program, host, example or path, category,
                                      test_parameter, test_behavior,
                                      method=item.get("test_method") or "",
                                      location=item.get("test_location") or "")
            if dedupe in existing_keys:
                count("execution_dedup:durable_key")
                _trace_decision(decision_trace, item, "execution_dedup",
                                execution={"reason": "durable_key",
                                           "blocked_automatic": True},
                                coverage_active=False,
                                parameter=test_parameter or None)
                continue

        gate = item.get("quality_gate") or {}
        action = str(gate.get("action") or "")
        if action == "defer_auth":
            # Only the authenticated lane waits.  Anonymous and single-lane
            # work continue; persist one precise deferred candidate instead of
            # manufacturing a blocked hunt task.  Keep the gate reason visible
            # in capacity diagnostics even though the candidate is deferred.
            for reason in (gate.get("missing") or []):
                count("quality:" + reason)
            count("auth_session_missing")
            count("auth_deferred_persisted")
            seen_keys.add(key)
            if deferred_candidates is not None:
                deferred_candidates.append(item)
            _trace_decision(decision_trace, item, "deferred_auth",
                            gate_missing=gate.get("missing") or [])
            continue
        if action == "single_principal_discovery":
            # One verified principal is enough for bounded read-only discovery.
            # This is not a cross-account comparison and must not be delayed
            # for a second account.
            count("single_principal_discovery")
            item["priority"] = max(45, min(60, int(item.get("priority") or 45)))
            _trace_decision(decision_trace, item, "single_principal_discovery",
                            gate_missing=gate.get("missing") or [])

        # Capacity refill is for actionable security hypotheses only.
        # Generic enrichment has its own existing discovery/intel lane and
        # must not fill the specialist ranking page or hide a lower-scored,
        # quality-gated test.
        if hunt_only and not (gate.get("ok") and action == "hunt"):
            count("hunt_capacity_gate_excluded")
            _trace_decision(decision_trace, item, "hunt_capacity_gate_excluded",
                            gate_missing=gate.get("missing") or [],
                            gate_action=action or "unspecified")
            continue

        priority_floor = (max(10, min_priority - 20)
                          if hunt_only and gate.get("ok") and action == "hunt"
                          else min_priority)

        # The explicit weighted score is the primary ranking; the legacy
        # category score is retained for audit and tie-breaking only.
        key = (host, norm, category)
        baseline_adjustment = int((base_learning_snapshot or {}).get(key, 0))
        combined_adjustment = int(item.get("learning_adjustment") or 0)
        graph_adjustment = int((graph_snapshot or {}).get(key, 0))
        score_before_learning = int(item["priority"])
        score_without_graph = max(0, min(100, score_before_learning + baseline_adjustment))
        score_with_graph = max(0, min(100, score_before_learning + combined_adjustment))
        item["_evograph_measurement"] = {
            "score_without_graph": score_without_graph,
            "score_with_graph": score_with_graph,
            "graph_adjustment": graph_adjustment,
            "eligibility_without_graph": None,
            "eligible_with_graph": None,
            "evidence_refs": [],
        }
        item["priority"] = max(0, min(100,
            int(item["priority"]) + int(item.get("learning_adjustment") or 0)))
        if not (item.get("quality_gate") or {}).get("ok"):
            missing=(item.get('quality_gate') or {}).get('missing') or []
            for reason in missing:
                count("quality:" + reason)
            if any(reason in missing for reason in ('waf_blocked_observation','endpoint_not_found')):
                count("observed_waf_or_not_found")
                _trace_decision(decision_trace, item, "gate_blocked",
                                gate_missing=missing)
                continue
            if existing_paths and (host, norm, 'WATCH_ENRICHMENT') in existing_paths:
                # Normal discovery already ran.  The one exception is a
                # verified search API whose only remaining gap is semantic
                # processing: allow one bounded control task, otherwise the
                # candidate dead-ends forever with discovery_already_attempted.
                oracle_followup = (
                    intel.needs_semantic_oracle(_record, item.get("quality_gate") or {},
                                                category)
                    and not any(row.get("discovery_goal") == "semantic_oracle"
                                or row.get("oracle_attempted")
                                for row in enrichment_prior))
                input_followup = (
                    intel.needs_input_behavior(_record, item.get("quality_gate") or {},
                                               category)
                    and not any(row.get("discovery_goal") in {
                                    "input_behavior", "weak_input_observation",
                                    "semantic_oracle"}
                                and (not test_parameter or
                                     _prior_matches_parameter(row, test_parameter))
                                for row in enrichment_prior))
                if not (oracle_followup or input_followup):
                    count("discovery_already_attempted")
                    # Discovery already ran and did not unlock this hypothesis.
                    # Do not let it monopolise every refill over fresh surfaces.
                    _trace_decision(decision_trace, item, "discovery_dedup",
                                    gate_missing=missing)
                    continue
                count("discovery_oracle_followup" if oracle_followup
                      else "discovery_input_followup")
            # Unverified/underspecified targets remain visible for enrichment,
            # but they are never ranked as high-priority security tests.
            item["priority"] = min(item["priority"], 45)
            item["_evograph_measurement"]["score_without_graph"] = min(
                item["_evograph_measurement"]["score_without_graph"], 45)
            item["_evograph_measurement"]["score_with_graph"] = min(
                item["_evograph_measurement"]["score_with_graph"], 45)
        item["_evograph_measurement"]["eligible_with_graph"] = (
            item["priority"] >= priority_floor)
        item["_evograph_measurement"]["eligibility_without_graph"] = (
            item["_evograph_measurement"]["score_without_graph"] >= priority_floor)
        if item["priority"] < priority_floor:
            count("below_min_priority")
            _trace_decision(decision_trace, item, "below_min_priority",
                            priority=item["priority"], min_priority=priority_floor,
                            configured_min_priority=min_priority)
            continue
        seen_keys.add(key)
        item.pop("_evograph_measurement", None)
        out.append(item)
        count("hunt_ready" if item.get("quality_gate", {}).get("ok") else "discovery_required")
        _trace_decision(decision_trace, item,
                        "gate_released" if item.get("quality_gate", {}).get("ok")
                        else "discovery_required",
                        gate_missing=(item.get("quality_gate") or {}).get("missing") or [])
    return out


def endpoint_pool_query(program: str) -> dict:
    """The pagination count and scan must describe the identical corpus."""
    return {'program_name':program, '$or':[
        {'params_from_crawl':{'$exists':True,'$ne':[]}},
        {'path':{'$regex':r'\{id\}|/[0-9]{2,}(/|$)'}}]}


def _body_candidate_ep(program: str, record: dict) -> dict | None:
    """Turn one verified non-GET intel record into an endpoint-pool item."""
    host = (record.get("host") or "").strip().lower()
    path = record.get("normalized_endpoint") or "/"
    method = str(record.get("method") or "POST").upper()
    body = [str(name).strip() for name in
            (record.get("observed_body_parameters") or [])
            if str(name).strip()]
    if not host or not body or method in {"GET", "HEAD"}:
        return None
    return {
        "program_name": program, "subdomain": host, "path": path,
        "example_url": record.get("endpoint") or f"https://{host}{path}",
        "params": [], "params_from_crawl": [], "body_params": body,
        "methods": [method], "hit_count": 1,
        "_observed_intel": record,
    }


def _verified_intel_ep(program: str, record: dict) -> dict | None:
    """Turn one verified HTTP observation into an endpoint-pool item."""
    host = (record.get("host") or "").strip().lower()
    path = record.get("normalized_endpoint") or "/"
    method = str(record.get("method") or "GET").upper()
    params = [str(name).strip() for name in
              (record.get("observed_parameters") or []) if str(name).strip()]
    body = [str(name).strip() for name in
            (record.get("observed_body_parameters") or []) if str(name).strip()]
    if not host or (not params and not body):
        return None
    if method in {"GET", "HEAD"} and not params:
        return None
    return {
        "program_name": program, "subdomain": host, "path": path,
        "example_url": record.get("endpoint") or f"https://{host}{path}",
        "params": params, "params_from_crawl": params, "body_params": body,
        "methods": [method], "hit_count": 1,
        "requires_auth": bool(record.get("authentication_required")),
        "authentication_required": bool(record.get("authentication_required")),
        "last_observed": record.get("last_observed"),
        "_observed_intel": record,
    }


def _verified_intel_candidates(program: str, limit: int = 300,
                               session_ready: bool = False) -> list[dict]:
    """Verified observations independent of the crawl scan window.

    The raw Watch endpoint cursor sees only 20k rows per tick.  A verified
    Target Intel record that is outside that slice used to disappear from the
    candidate supply even though its exact input/response was already known.
    Feed verified records through the same gate; deduplication and coverage
    still decide whether any become work.  When a real session exists, include
    authenticated observations too: they were previously filtered out, which
    left authenticated application functionality invisible to selection.
    """
    query = {
        "program": program,
        "observation_level": "http_verified",
        "endpoint_valid": {"$ne": False},
        "waf_blocked": {"$ne": True},
        "$or": [{"observed_parameters.0": {"$exists": True}},
                {"observed_body_parameters.0": {"$exists": True}}],
    }
    if not session_ready:
        query["authentication_required"] = {"$ne": True}
    projection = {
        "host": 1, "normalized_endpoint": 1, "endpoint": 1, "method": 1,
        "methods": 1, "observed_parameters": 1, "observed_body_parameters": 1,
        "confidence_score": 1, "observed_status": 1, "content_type": 1,
        "discovery_source": 1, "observation_level": 1, "endpoint_valid": 1,
        "waf_blocked": 1, "final_status": 1, "known_functionality": 1,
        "last_observed": 1, "request_body_template": 1,
        "request_content_type": 1, "request_provenance": 1,
        "input_processing_evidence": 1, "input_behavior_evidence": 1,
        "observed_response_fields": 1, "observed_object_ids": 1,
        "semantic_oracle": 1, "semantic_oracle_evidence": 1,
        "baseline_observation": 1, "access_observation": 1,
    }
    out: list[dict] = []
    for record in db.target_intel().find(query, projection).sort(
            [("last_observed", -1), ("confidence_score", -1)]).limit(limit):
        ep = _verified_intel_ep(program, record)
        if ep:
            out.append(ep)
    return out


def _browser_body_candidates(program: str, limit: int = 40) -> list[dict]:
    """Verified browser-captured POST APIs with concrete body inputs.

    The Watch endpoint pool is built from crawl rows that either carry query
    parameters or an object-id path.  A JSON/HTML API first observed in the
    running browser has no such row, so its body inputs never reached the
    scheduler even after Target Intel recorded the exact request body and
    response.  These records still go through the normal score, quality gate,
    coverage and execution-dedup path; this function only makes them visible.
    """
    query = {
        "program": program,
        "discovery_source": {"$in": ["browser.capture", "http.observe"]},
        "observation_level": "http_verified",
        "method": {"$nin": ["GET", "HEAD"]},
        "observed_body_parameters": {"$exists": True, "$ne": []},
        "endpoint_valid": {"$ne": False},
    }
    out: list[dict] = []
    for record in db.target_intel().find(query, {
            "host": 1, "normalized_endpoint": 1, "endpoint": 1, "method": 1,
            "observed_body_parameters": 1, "confidence_score": 1,
            "observed_status": 1, "content_type": 1, "discovery_source": 1,
            "observation_level": 1, "endpoint_valid": 1, "waf_blocked": 1,
            "final_status": 1, "known_functionality": 1, "last_observed": 1,
            "request_body_template": 1, "request_content_type": 1,
            "request_provenance": 1, "input_processing_evidence": 1,
            "input_behavior_evidence": 1, "observed_response_fields": 1,
            "observed_object_ids": 1, "semantic_oracle": 1,
            "semantic_oracle_evidence": 1,
            "baseline_observation": 1, "access_observation": 1,
    }).sort("confidence_score", -1).limit(limit):
        ep = _body_candidate_ep(program, record)
        if ep:
            out.append(ep)
    return out


def _limit_per_host(items: list[dict[str, Any]], limit: int,
                    per_host: int = 4) -> list[dict[str, Any]]:
    """Cap how many paths one host can contribute to the ranked window.

    The capacity scheduler leases at most one task per host at a time.  If the
    top-N window is filled with many paths from the same host, the other
    ranked hosts never reach that scheduler and the ready queue starves even
    though valid work exists.  Keep the highest-priority paths per host and
    backfill from overflow only when the window would otherwise be short.
    """
    if limit <= 0:
        return []
    selected: list[dict[str, Any]] = []
    seen: Counter[str] = Counter()
    for item in items:
        host = str(item.get("subdomain") or item.get("asset") or "").lower()
        if seen[host] >= per_host:
            continue
        selected.append(item)
        seen[host] += 1
        if len(selected) >= limit:
            break
    return selected


def prioritise(program: str | None = None, limit: int = 40,
               create_tasks: bool = False, min_priority: int = 45,
               exclude_covered: bool = True,
               roles: set[str] | None = None,
               scan_offset: int = 0, advance_url_cursor: bool = False,
               persist_deferred: bool = True,
               decision_trace: list[dict[str, Any]] | None = None,
               knowledge_cutoff: Any = None,
               hunt_only: bool = False) -> dict[str, Any]:
    programs = [program] if program else db.program_names()
    created = []
    ranked: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    session_cache: dict[str, dict[str, Any]] = {}
    filter_counts = {}
    deferred_candidates: list[dict[str, Any]] = []
    for prog in programs:
        funnel = Counter()
        filter_counts[prog] = funnel
        # Expiry is re-checked here so an expired session can never be counted
        # as a valid authentication context for a new task.
        active, auth_origin = intel.live_accounts(prog)
        session_ready = bool(active)
        two_accounts = len(active) >= 2
        auth_account = active[0]["account"] if active else ""
        owner_account = active[1]["account"] if two_accounts else ""
        resource_summary = readiness.resource_summary(prog)
        resource_ready = bool(resource_summary.get("owned_count"))
        session_cache[prog] = {"ready": session_ready, "account": auth_account,
                               "owner_account": owner_account,
                               "two_accounts": two_accounts,
                               "resource_ready": resource_ready,
                               "owned_resources": resource_summary.get("owned_count", 0),
                               "origin": auth_origin}
        http = _http_index(prog)
        changes = _recent_changes(prog)
        base_learning_snapshot = learning.snapshot(prog)
        learning_snapshot = dict(base_learning_snapshot)
        graph_snapshot: dict[Any, int] = {}
        try:
            graph_snapshot = evograph.priority_snapshot(prog, cutoff=knowledge_cutoff)
            for key, value in graph_snapshot.items():
                learning_snapshot[key] = max(-8, min(8,
                    int(learning_snapshot.get(key, 0)) + int(value)))
        except Exception:
            # A graph-memory outage cannot block normal candidate ranking.
            pass
        covered = (coverage.snapshot(prog) if exclude_covered else
                   {"hosts": {}, "paths": set(), "path_rows": {}})
        existing_keys, existing_paths, prior_tasks = _existing_task_index(prog)
        behavior = intel.snapshot(prog)
        # Verified Target Intel first: the crawl cursor must not hide an
        # already-observed input merely because its endpoint row is outside
        # today's 20k scan slice.
        for ep in _verified_intel_candidates(prog, session_ready=session_ready):
            ranked.extend(_endpoint_items(
                ep, program=prog, info=http.get(ep.get("subdomain") or "", {}),
                changes=changes, covered=covered, seen_keys=seen_keys,
                roles=roles, session_ready=session_ready,
                auth_account=auth_account, auth_origin=auth_origin,
                learning_snapshot=learning_snapshot, min_priority=min_priority,
                existing_keys=existing_keys, existing_paths=existing_paths,
                prior_tasks=prior_tasks, behavior=behavior,
                two_accounts=two_accounts, resource_ready=resource_ready,
                owner_account=owner_account, funnel=funnel,
                deferred_candidates=deferred_candidates,
                decision_trace=decision_trace,
                base_learning_snapshot=base_learning_snapshot,
                graph_snapshot=graph_snapshot, hunt_only=hunt_only))
            if len(ranked) >= limit * 3:
                break
        # Always inspect the high-traffic head of the pool.  The rotating
        # offset is for coverage of the long tail; it must not make the
        # highest-hit endpoints unreachable for most of the rotation.
        top_cursor = db.watch()["endpoints"].find(
            endpoint_pool_query(prog), {"_id": 0}
        ).sort("hit_count", -1).limit(2000)
        for ep in top_cursor:
            ranked.extend(_endpoint_items(
                ep, program=prog, info=http.get(ep.get("subdomain") or "", {}),
                changes=changes, covered=covered, seen_keys=seen_keys,
                roles=roles, session_ready=session_ready,
                auth_account=auth_account, auth_origin=auth_origin,
                learning_snapshot=learning_snapshot, min_priority=min_priority,
                existing_keys=existing_keys, existing_paths=existing_paths,
                prior_tasks=prior_tasks, behavior=behavior,
                two_accounts=two_accounts, resource_ready=resource_ready,
                owner_account=owner_account, funnel=funnel,
                deferred_candidates=deferred_candidates,
                decision_trace=decision_trace,
                base_learning_snapshot=base_learning_snapshot,
                graph_snapshot=graph_snapshot, hunt_only=hunt_only))
            if len(ranked) >= limit * 3:
                break
        # Scan observed-input surfaces and object paths first.  Sorting the
        # whole corpus by hit_count mostly surfaced popular docs/marketing
        # pages and pushed deep API endpoints (e.g. partners .../ReturnUrl)
        # past the scan window.
        cursor = db.watch()["endpoints"].find(
            endpoint_pool_query(prog),
            {"_id": 0}
        ).sort("hit_count", -1).skip(max(0, int(scan_offset))).limit(20000)
        for ep in cursor:
            host = ep.get("subdomain") or ""
            info = http.get(host, {})
            ranked.extend(_endpoint_items(
                ep, program=prog, info=info, changes=changes,
                covered=covered, seen_keys=seen_keys, roles=roles,
                session_ready=session_ready, auth_account=auth_account,
                auth_origin=auth_origin, learning_snapshot=learning_snapshot,
                min_priority=min_priority, existing_keys=existing_keys,
                existing_paths=existing_paths, prior_tasks=prior_tasks,
                behavior=behavior, two_accounts=two_accounts,
                resource_ready=resource_ready,
                owner_account=owner_account, funnel=funnel,
                deferred_candidates=deferred_candidates,
                decision_trace=decision_trace,
                base_learning_snapshot=base_learning_snapshot,
                graph_snapshot=graph_snapshot, hunt_only=hunt_only))
            if len(ranked) >= limit * 3:
                break
        # Browser-captured POST APIs have no crawl endpoint row.  Admit their
        # observed body inputs to the same scoring/gate/coverage pipeline as
        # XSS/Injection surfaces instead of losing them after capture.
        body_roles = (({"WATCH_XSS", "WATCH_INJECTION", "WATCH_SSRF"} & roles)
                      if roles else {"WATCH_XSS", "WATCH_INJECTION", "WATCH_SSRF"})
        if body_roles:
            for ep in _browser_body_candidates(prog):
                ranked.extend(_endpoint_items(
                    ep, program=prog, info=http.get(ep["subdomain"], {}),
                    changes=changes, covered=covered, seen_keys=seen_keys,
                    roles=body_roles, session_ready=session_ready,
                    auth_account=auth_account, auth_origin=auth_origin,
                    learning_snapshot=learning_snapshot,
                    min_priority=min_priority, existing_keys=existing_keys,
                    existing_paths=existing_paths, prior_tasks=prior_tasks,
                    behavior=behavior, two_accounts=two_accounts,
                    resource_ready=resource_ready,
                    owner_account=owner_account, funnel=funnel,
                    deferred_candidates=deferred_candidates,
                    decision_trace=decision_trace,
                base_learning_snapshot=base_learning_snapshot,
                    graph_snapshot=graph_snapshot, hunt_only=hunt_only))
                if len(ranked) >= limit * 3:
                    break
        # Evidence-backed investigator/research proposals compete on the same
        # priority and gates even when weak enrichment already fills a page.
        # Otherwise real application observations never reach a specialist.
        for item in _research_candidates(prog, roles, covered, behavior=behavior):
            key = hypotheses.candidate_id(item)
            path_key = (item["subdomain"], item["normalized_path"],
                        item["category"])
            prior = (prior_tasks or {}).get(path_key, [])
            if item.get("test_parameter"):
                prior = [row for row in prior if
                         _prior_matches_parameter(row, item["test_parameter"]) and
                         _prior_matches_behavior(row, item.get("test_behavior") or "") and
                         _prior_matches_scope(row, _input_scope(item, item["test_parameter"]))]
            if execution_dedup_decision(prior, item)["blocked_automatic"]:
                continue
            if key in seen_keys:
                continue
            info = http.get(item["subdomain"], {})
            item, _record = intel.attach(
                item, program=prog, info=info,
                changes=changes.get(item["subdomain"], 0),
                prior_tasks=(prior_tasks or {}).get(path_key, []),
                behavior=item.get("intel") or (behavior or {}).get(
                    (item["subdomain"], item["normalized_path"])),
                session_ready=session_ready, two_accounts=two_accounts,
                resource_ready=resource_ready,
                params=item.get("params") or [],
                body_params=item.get("body_params") or [])
            item["owner_account"] = owner_account
            item["candidate_id"] = hypotheses.candidate_id(item)
            item["evidence_fingerprint"] = hypotheses.evidence_fingerprint(item)
            research_gate = item.get("quality_gate") or {}
            if hunt_only and not (research_gate.get("ok") and
                                  research_gate.get("action") == "hunt"):
                if decision_trace is not None:
                    _trace_decision(decision_trace, item, "hunt_capacity_gate_excluded",
                                    gate_missing=research_gate.get("missing") or [],
                                    gate_action=research_gate.get("action") or "unspecified")
                continue
            if not (item.get('quality_gate') or {}).get('ok') and (item['subdomain'], item['normalized_path'], 'WATCH_ENRICHMENT') in existing_paths:
                continue
            proposal_floor = max(10, min_priority - 20)
            if item["priority"] >= proposal_floor:
                seen_keys.add(key)
                ranked.append(item)
                _trace_decision(decision_trace, item,
                    "gate_released" if research_gate.get("ok") and
                    research_gate.get("action") == "hunt" else "discovery_required",
                    gate_missing=research_gate.get("missing") or [])
            if len(ranked) >= limit * 3:
                break
        if len(ranked) < limit:
            for ep in _url_candidates(prog,advance_cursor=advance_url_cursor):
                host = ep.get("subdomain") or ""
                info = http.get(host, {})
                ranked.extend(_endpoint_items(
                    ep, program=prog, info=info, changes=changes,
                    covered=covered, seen_keys=seen_keys, roles=roles,
                    session_ready=session_ready, auth_account=auth_account,
                    auth_origin=auth_origin, learning_snapshot=learning_snapshot,
                    min_priority=max(15, min_priority - 20),
                    existing_keys=existing_keys, existing_paths=existing_paths,
                    prior_tasks=prior_tasks, behavior=behavior,
                    two_accounts=two_accounts, resource_ready=resource_ready,
                    owner_account=owner_account, funnel=funnel,
                    deferred_candidates=deferred_candidates,
                    decision_trace=decision_trace,
                base_learning_snapshot=base_learning_snapshot,
                    graph_snapshot=graph_snapshot, hunt_only=hunt_only))
                if len(ranked) >= limit * 3:
                    break
        if len(ranked) >= limit * 3:
            break
    ranked.sort(key=lambda item: (item["priority"], item["session_ready"]),
                reverse=True)
    ranked = _limit_per_host(ranked, limit)

    deferred_result = (intel.persist_deferred_candidates(deferred_candidates)
                       if persist_deferred else
                       {"seen": len({item.get('candidate_id') for item in deferred_candidates}),
                        "matched": 0, "modified": 0, "upserted": 0})
    blocked: list[str] = []
    if create_tasks:
        from . import capacity

        outcome = capacity.create_from_items(ranked)
        created.extend(outcome["created"])
        blocked.extend(outcome["reasons"])
    return {
        "programs": programs,
        "ranked": ranked,
        "created": created,
        "blocked": blocked,
        "count": len(ranked),
        "deferred_auth": deferred_result,
        "filter_counts": {program:dict(counts) for program,counts in filter_counts.items()},
    }
