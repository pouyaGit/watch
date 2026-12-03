"""Target intelligence and quality gating for the existing hunt queue.

This module is deliberately additive: Watch remains the source of truth, and
the scheduler still creates ordinary ``tasks`` documents.  What changes is that
an endpoint now carries a small, evidence-backed intelligence record before a
specialist is asked to test it.

The record separates three things that the old scorer mixed together:

* what Watch actually observed (status, content type, parameters, URL source);
* what we know about the function and its authentication context;
* what was already tested, and with which conclusion.

A guessed URL is not promoted to a high-value target.  When the record is too
weak, the scheduler creates a read-only enrichment task instead of a security
test.
"""
from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
from datetime import datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlparse, unquote

from pymongo import UpdateOne

from . import auth, config, coverage, db, hypotheses, testmode

SECURITY_CATEGORIES = {
    "WATCH_IDOR_BAC", "WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION",
    "WATCH_MASS_ASSIGNMENT", "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD",
    "WATCH_AUTH_SESSION",
}
AUTH_CATEGORIES = {
    "WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC", "WATCH_MASS_ASSIGNMENT",
    "WATCH_FILE_UPLOAD", "WATCH_AUTH_SESSION",
}
ANONYMOUS_CATEGORIES = {"WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION"}
TWO_ACCOUNT_CATEGORIES = {"WATCH_IDOR_BAC"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
API_PATH = re.compile(r"(^/api(?:/|$)|/api/|/v\d+/|/graphql|/rest/)", re.I)
OBJECT_PATH = re.compile(r"\{id\}|/(?:[0-9]{2,}|[0-9a-f]{16,})(?:/|$)", re.I)
# Dell MyAccount micro-frontends expose a manifest/bootstrap contract:
# ``…/api/app/manifest/<locale>/<segment>``, ``…/api/app/nginit/…`` and
# ``…/api/loader``.  The response is a list of ``{html, selector}`` objects that
# the Dell Core loader inserts into the DOM (and whose scripts it re-executes).
# Before this branch these paths were mislabelled as payment/object surfaces
# merely because ``ma-payments`` or a work/version segment appears in the path.
_MFE_MANIFEST_PATH = re.compile(
    r"/api/(?:app/(?:manifest|nginit)|loader)(?:/|$)", re.I)

DEFAULT_WEIGHTS = {
    "business_impact": 25,
    "existence": 25,
    "auth_context": 20,
    "testability": 15,
    "freshness": 10,
    "coverage": 5,
}

_URL_PARAM_HINTS = re.compile(
    r"^(url|uri|link|redirect|redirect_uri|redirect_url|returnurl|return_url|"
    r"callback|webhook|dest|destination|target|proxy|fetch|next|continue)$", re.I)
# Real applications use vendor-prefixed or CamelCase names such as
# ``sysparm_url``, ``fromURI``, ``callURL`` and ``os_destination``.  The name
# alone is not proof; the observed value must also look like a URL/path.
_URL_NAME_HINTS = re.compile(
    r"(?:^|[_\-.])(url|uri|link|redirect(?:to|_to|s)?|return(?:url|_url|to|_to)?|"
    r"callback|webhook|dest|destination|target|proxy|fetch|next|continue)"
    r"(?:$|[_\-.]|(?=[A-Z]))", re.I)
_URL_NAME_SUFFIX = re.compile(
    r"(?:url|uri|redirect(?:to|s)?|returnurl|returnto|callback|webhook|"
    r"destination|dest|target|proxy|fetch|link)$", re.I)
_URL_VALUE = re.compile(r"^(?:https?://|//|/[^\s])", re.I)
_CLIENT_SHELL_MARKERS = (
    "you need to enable javascript",
    "enable javascript to run this app",
    "please enable javascript",
    "javascript is required to run",
    "this app requires javascript",
)
_SEARCH_PATH = re.compile(r"(?:^|/)(?:search|inventory|catalog|offers?|query)(?:/|$)", re.I)
_SEARCH_PARAMS = {
    "q", "query", "search", "searchterm", "term", "terms", "keyword",
    "keywords", "filter", "filters", "pfilter", "sort", "sortby", "sortorder",
    "orderby", "order", "sortdirection", "sortfield",
}


def _url_name(name: str) -> bool:
    value = str(name or "").strip()
    if not value:
        return False
    return bool(_URL_PARAM_HINTS.match(value) or _URL_NAME_HINTS.search(value)
                or _URL_NAME_SUFFIX.search(value))


def observed_url_parameters(endpoint: str = "", extra: Iterable[str] = (),
                            *, require_absolute: bool = False) -> list[str]:
    """Observed inputs whose *value* is a URL/path, not just a suggestive name.

    A bare parameter name (or a URL template) is not enough for the SSRF gate.
    ``sysparm_url=https://...``, ``fromURI=/catalog`` and ``callURL=//host`` do
    qualify; ``urlversion=2`` and truncated values do not.

    ``require_absolute`` is used for the SSRF gate itself: a relative path is
    evidence of a client redirect, not of a server-side URL fetch.
    """
    parsed = urlparse(endpoint if "://" in (endpoint or "") else
                      f"https://intel.invalid{endpoint or '/'}")
    out: list[str] = []
    for name, value in parse_qsl(parsed.query, keep_blank_values=False):
        value = str(value or "").strip()
        if not _url_name(name) or not _URL_VALUE.match(value):
            continue
        if require_absolute and not re.match(r"^(?:https?://|//)", value, re.I):
            continue
        if name not in out:
            out.append(name)
    if not require_absolute:
        for name in extra or ():
            if _url_name(name) and name not in out:
                out.append(name)
    return out


_OBSERVATION_SOURCES = {"http.observe", "browser.capture", "openbot.browser", "watch.http"}
_HOSTNAME_VALUE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$", re.I)
def request_body_values(body: str, content_type: str = "") -> dict[str, Any]:
    """Concrete inputs in a captured JSON object or URL-encoded form.

    A list of guessed field names is deliberately not a request body. Invalid
    JSON is not reinterpreted as a form when its content type says JSON.
    """
    if not body:
        return {}
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError):
        if "json" in content_type.lower() or "=" not in body:
            return {}
        return dict(parse_qsl(body, keep_blank_values=True))
    return parsed if isinstance(parsed, dict) else {}


def _network_type(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if re.match(r"^(?:https?://|//)", value, re.I):
        try:
            parsed = urlparse(value if not value.startswith("//") else "https:" + value)
            return "url" if parsed.hostname and not re.search(r"[\s{}<>]", value) else ""
        except ValueError:
            return ""
    return "hostname" if _HOSTNAME_VALUE.fullmatch(value) else ""


class _CertificateResultText(HTMLParser):
    """Read visible result fields while excluding forms and example/help UI."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        labels = " ".join(str(value or "") for name, value in attrs if name in {"id", "class", "role"})
        ignored = bool(self.stack and self.stack[-1][1]) or tag in {
            "form", "script", "style", "nav", "pre", "code", "template"} or bool(re.search(
                r"(?:^|[\s_-])(?:help|docs?|documentation|examples?|tutorial)(?:$|[\s_-])", labels, re.I))
        if not ignored and tag in {"tr", "th", "td", "p", "div", "dt", "dd", "li", "br", "h1", "h2", "h3"}:
            self.parts.append("\n")
        if tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}:
            self.stack.append((tag, ignored))

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                break
        if not self.stack or not self.stack[-1][1]:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.stack or not self.stack[-1][1]:
            self.parts.append(data)


def _html_certificate_processing(host: str, response_body: str) -> bool:
    parser = _CertificateResultText()
    parser.feed(response_body[:16000])
    text = "\n".join(line.strip() for line in "".join(parser.parts).splitlines() if line.strip())
    if (not re.search(r"\b(?:ssl|tls|certificate)\b", text, re.I) or
            re.search(r"\b(?:help|documentation|tutorial|sample certificate|example certificate)\b", text, re.I)):
        return False

    def field(label):
        # Certificate tables use both ``Label: value`` and ``Label = value``.
        # The ``=`` form previously kept the separator inside the value, so the
        # host match and the date parse both failed and a genuine server-side
        # DNS/TLS result was not recognised (DigiCert /api/check-host.php).
        found = re.search(rf"(?:^|\n)(?:{label})\s*(?::|=)?\s*([^\n]+)", text, re.I)
        value = found.group(1).strip() if found else ""
        # An empty table cell must not borrow the following field's label.
        return "" if re.fullmatch(r"(?:issuer|subject|common\s+name|issued\s+(?:to|by)|"
                                   r"valid\s+(?:from|to|until)|not\s+(?:before|after)|"
                                   r"expires(?:\s+on)?|validity\s+(?:start|end))\s*:?", value, re.I) else value

    subject = field(r"subject(?:\s+common\s+name)?|common\s+name(?:\s*\(cn\))?|issued\s+to")
    issuer = field(r"issuer|issued\s+by")
    if (not re.search(rf"(?<![a-z0-9.-]){re.escape(host)}(?![a-z0-9.-])", subject, re.I) or
            len(issuer) < 3 or issuer.lower() in {"none", "n/a", "unknown", "issuer", "subject"}):
        return False

    def date(value):
        # Trim a trailing " to <date>" so a "Valid from A to B" cell yields A.
        value = re.split(r"\s+to\s+", str(value or ""), maxsplit=1)[0].strip()
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d, %Y", "%B %d, %Y",
                        "%d/%b/%Y", "%d %b %Y", "%Y/%m/%d"):
                try:
                    return datetime.strptime(value, fmt)
                except ValueError:
                    pass
        return None

    starts = date(field(r"valid\s+from|not\s+before|validity\s+start"))
    # "Valid from A to B" is one cell: reuse the part after " to " as the end.
    valid_from_cell = field(r"valid\s+from|not\s+before|validity\s+start")
    split_end = re.split(r"\s+to\s+", str(valid_from_cell or ""), maxsplit=1)
    expires_cell = field(r"valid\s+(?:to|until)|not\s+after|expires(?:\s+on)?|validity\s+end")
    if len(split_end) == 2 and (not expires_cell or re.search(r"\d", expires_cell) is None):
        expires_cell = split_end[1].strip()
    expires = date(expires_cell)
    return bool(starts and expires and starts < expires)


def _network_processing(value: str, response_body: str) -> bool:
    """A correlated application result, rather than a field-name guess.

    This is only an eligibility signal: a DNS/TLS/check result is plausible
    application processing, not proof of a server-side fetch or vulnerability.
    """
    if (not response_body or _WAF_BODY.search(response_body) or
            any(marker in response_body.lower() for marker in _CLIENT_SHELL_MARKERS)):
        return False
    value = value.strip().lower()
    host = (urlparse(value if not value.startswith("//") else "https:" + value).hostname
            if _network_type(value) == "url" else value)
    if not host or not re.search(rf"(?<![a-z0-9.-]){re.escape(host.lower())}(?![a-z0-9.-])",
                                 response_body.lower()):
        return False
    try:
        parsed = json.loads(response_body)
    except (TypeError, ValueError):
        # Concrete resolution or certificate fields are needed; a host echoed
        # in a form/help page or validation message cannot reach this gate.
        return _html_certificate_processing(host, response_body) or bool(re.search(r"(?:resolved\s+(?:to|address)|dns\s+result|address\s*:)"
                              r"[^<>\n]{0,40}\b(?:\d{1,3}\.){3}\d{1,3}\b",
                              response_body, re.I))

    def result(value):
        if isinstance(value, list):
            return any(result(item) for item in value)
        if not isinstance(value, dict):
            return False
        for key, item in value.items():
            low = str(key).lower()
            if low in {"help", "documentation", "example", "examples", "schema",
                       "form", "request", "input", "echo", "health"}:
                continue
            if low in {"ip", "address", "addresses", "resolved_ip", "resolved_address",
                       "ipv4", "ipv6", "a", "aaaa"}:
                for address in item if isinstance(item, list) else [item]:
                    try:
                        ipaddress.ip_address(str(address))
                        return True
                    except ValueError:
                        pass
            if (low in {"fetch_status", "response_status"} or
                    low == "status_code" and value.get("fetched") is True) and \
                    isinstance(item, int) and not isinstance(item, bool) and 100 <= item <= 599:
                return True
            if low in {"certificate", "tls_certificate"} and isinstance(item, dict) and \
                    any(item.get(field) for field in ("issuer", "subject", "serial_number", "valid_from")):
                return True
            if low in {"latency", "latency_ms", "connect_time", "connect_time_ms"} and \
                    isinstance(item, (int, float)) and not isinstance(item, bool) and item >= 0 and \
                    any(value.get(field) is True for field in ("reachable", "connected", "resolved")):
                return True
            if isinstance(item, (dict, list)) and result(item):
                return True
        return False

    return result(parsed)


def observed_network_inputs(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Observed URL/hostname inputs with their exact request provenance.

    Keep legacy absolute query-URL support. Body inputs and bare hostnames
    additionally need a captured request/response and a correlated application
    processing signal. Research prose and a suggestive name never supply one.
    """
    method = str(record.get("method") or "GET").upper()
    source = str(record.get("discovery_source") or "")
    provenance = record.get("request_provenance") or {}
    out = []
    if source not in _OBSERVATION_SOURCES | {"watch.endpoints", "watch.urls"}:
        return out
    for name, value in parse_qsl(urlparse(record.get("endpoint") or "").query):
        if _url_name(name) and _network_type(value) == "url":
            out.append({"name": name, "location": "query", "method": method,
                        "input_type": "url", "value": value,
                        "provenance": provenance or {"source": source}})
    if source not in _OBSERVATION_SOURCES or record.get("observation_level") != "http_verified":
        return out
    if provenance.get("source") != source or provenance.get("role") == "security_probe":
        return out
    if (str(provenance.get("method") or "").upper() != method or
            provenance.get("url") != record.get("endpoint") or
            not provenance.get("request_evidence") or not provenance.get("response_evidence")):
        return out
    values = [("query", name, value) for name, value in
              parse_qsl(urlparse(record.get("endpoint") or "").query)]
    values += [("body", name, value) for name, value in request_body_values(
        record.get("request_body_template") or "", record.get("request_content_type") or "").items()
               if name in (record.get("observed_body_parameters") or [])]
    signals = record.get("input_processing_evidence") or []
    for location, name, value in values:
        kind = _network_type(value)
        signal = next((row for row in signals if isinstance(row, dict)
                       and row.get("parameter") == name and row.get("location") == location
                       and row.get("method") == method and row.get("input_type") == kind
                       and row.get("value_sha256") == hashlib.sha256(str(value).encode()).hexdigest()
                       and row.get("evidence")), None)
        if not kind or not signal or any(row["name"] == name and row["location"] == location for row in out):
            continue
        out.append({"name": name, "location": location, "method": method,
                    "input_type": kind, "value": value, "provenance": dict(provenance),
                    "processing_evidence": signal})
    return out


def attach_request_metadata(record: dict[str, Any], *, body: str = "",
                            request_content_type: str = "", response_body: str = "",
                            request_evidence: Iterable[str] = (),
                            response_evidence: Iterable[str] = (),
                            role: str = "discovery") -> dict[str, Any]:
    """Keep captured request metadata separate from response content type.

    Callers supply transport artifacts, never research notes. Both halves of
    an exchange may share one artifact or point to separate immutable files.
    Security probes cannot become the observed baseline request template.
    """
    if role == "security_probe":
        return record
    source = str(record.get("discovery_source") or "")
    method = str(record.get("method") or "GET").upper()
    request_refs = list(dict.fromkeys(str(p) for p in request_evidence if p))
    response_refs = list(dict.fromkeys(str(p) for p in response_evidence if p))
    record["request_content_type"] = request_content_type
    record["request_body_template"] = config.redact(body)
    record["request_provenance"] = {
        "source": source, "method": method, "url": record.get("endpoint") or "",
        "role": role, "request_evidence": request_refs, "response_evidence": response_refs,
    }
    signals = []
    values = [("query", name, value) for name, value in
              parse_qsl(urlparse(record.get("endpoint") or "").query)]
    values += [("body", name, value) for name, value in
               request_body_values(record["request_body_template"], request_content_type).items()]
    if source in _OBSERVATION_SOURCES and request_refs and response_refs:
        for location, name, value in values:
            kind = _network_type(value)
            if not kind or not _network_processing(value, response_body):
                continue
            signals.append({"parameter": name, "location": location, "method": method,
                            "input_type": kind,
                            "value_sha256": hashlib.sha256(str(value).encode()).hexdigest(),
                            "kind": "application_network_processing",
                            "evidence": list(dict.fromkeys(request_refs + response_refs))})
    record["input_processing_evidence"] = signals
    record["observed_network_inputs"] = observed_network_inputs(record)
    return record
_OBJECT_PARAM_HINTS = re.compile(
    r"^(id|user_id|account_id|org_id|tenant_id|owner_id|team_id|role_id|"
    r"member_id|profile_id|document_id|file_id|object_id|resource_id|"
    r"project_id|workspace_id|order_id|invoice_id|item_id|payment_id|"
    r"customer_id|uuid|guid)$", re.I)

NOISE_PATH_PARTS = (
    "_incapsula_resource", "/robots.txt", "/sitemap", "/favicon.ico",
    ".css", ".js.map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff",
    ".woff2", ".ttf", ".ico", "/cdn-cgi/",
    # Confluence/Jira plugin download bundles and signed binaries.  These are
    # static resources, not input surfaces; without this the capacity scanner
    # created hundreds of enrichment Tasks that could only fail with SSLError.
    "/_/download/", "/download/resources/", "/download/batch/",
    ".sign",
)
NOISE_PARAMS = {
    "elq", "elqtrackid", "elqaid", "elqak", "elqat", "elqcsid", "elqcampaignid",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "_ga", "_gl", "ref",
    "referrer", "incap_ses_", "nlbi_", "visid_incap_", "utm", "pk_campaign",
    "pk_kwd", "p4ssw0rd",
}


def _param_ok(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low or low in NOISE_PARAMS:
        return False
    if (len(low) <= 2 and low not in {"q", "id"}) or low.isdigit():
        return False
    if low.startswith(("utm_", "elq", "incap_", "nlbi_", "visid_", "om_", "pk_",
                       "_ga", "_gl")):
        return False
    return not bool(re.search(r"[~^`]", low))


_STATIC_ASSET = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|xml|txt|"
    r"csv|zip|gz|tar|tgz|bz2|7z|cab|exe|msi|dll|iso|img|deb|rpm|"
    r"docx?|xlsx?|pptx?)$", re.I)


_STATIC_DIRS = ("/scripts/", "/assets/", "/static/", "/dist/", "/bundles/",
                "/js/", "/css/")
_TEST_MARKER_RE = re.compile(
    r"(?:WATCHXSS|STAGE\d*XSS|OOB-|ssrf-T-|bbx7marker|WATCHINTERACTIVE|"
    r"interactive_marker)", re.I)


def _noise_path(path: str) -> bool:
    low = (path or "").lower()
    return (any(part in low for part in NOISE_PATH_PARTS)
            or any(part in low for part in _STATIC_DIRS)
            or bool(_STATIC_ASSET.search(low)) or "&/o/" in low
            or ("{" in low and "}" in low)
            or bool(_TEST_MARKER_RE.search(low))
            or low.count("&") >= 3 or len(low) > 300)


def error_page_route(path: str) -> bool:
    """Recognize literal error pages, not objects whose identifier is 404."""
    value = urlparse(path).path if "://" in path else path.split("?", 1)[0]
    return bool(re.fullmatch(
        r"/(?:(?:[a-z]{2}(?:-[a-z]{2})?|errors?)/)?"
        r"(?:403|404|500|not[-_]?found|page[-_]?not[-_]?found)(?:\.html?)?/?",
        value, re.I))


_SSO_IDENTITY_PATH = re.compile(
    r"^/(?:dci|di)/(?:idp|fp|api)/|"
    r"^/auth/realms/|^/realms/|/protocol/openid-connect/|"
    r"/\.well-known/openid-configuration", re.I)
_SSO_FUNCTIONALITY = "authentication/sso transition"


def _sso_identity_surface(endpoint: str, record: dict[str, Any] | None = None) -> bool:
    """True when the surface is a login/OAuth/SSO identity plane, not an
    application workflow.  Authentication is out of hunting scope and these
    surfaces produced only empty exchanges (status 0) in production."""
    path = urlparse(endpoint).path if "://" in endpoint else (endpoint or "")
    if _SSO_IDENTITY_PATH.match(path or ""):
        return True
    functionality = str((record or {}).get("known_functionality") or "")
    return functionality.strip().lower() == _SSO_FUNCTIONALITY


def _host_matches_allowed(hostname: str, allowed: list[str]) -> bool:
    """Mirror the Broker's account ``allowed_hosts`` matching for preflight."""
    host = (hostname or "").strip().lower()
    if not host:
        return False
    for value in allowed or []:
        exact = value.startswith("=")
        base = value.lstrip("=*.").lstrip(".")
        if not base:
            continue
        if host == base or (not exact and host.endswith("." + base)):
            return True
    return False


def _now():
    return db.utcnow()


def _naive(value):
    return value.replace(tzinfo=None) if value and getattr(value, "tzinfo", None) else value


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("text") or value.get("description") or "")
    return str(value or "").strip()


def _params(value: Any) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            value = [part for part in value.split(",") if part]
    if not isinstance(value, (list, tuple, set)):
        return []
    out = []
    for item in value:
        name = str(item or "").strip()
        if name and name not in out:
            out.append(name)
    return out


def _headers(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(str(value or "{}"))
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def _content_type(http_doc: dict[str, Any] | None) -> str:
    headers = _headers((http_doc or {}).get("headers"))
    for key, value in headers.items():
        if str(key).lower() == "content-type":
            return str(value).split(";", 1)[0].strip().lower()
    return ""


def _status(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _endpoint_key(program: str, host: str, path: str, method: str = "GET") -> str:
    raw = "|".join((program or "", host or "", coverage.normalize_path(path),
                    (method or "GET").upper()))
    return hashlib.sha256(raw.lower().encode("utf-8")).hexdigest()[:40]


def _url_kind(endpoint: dict[str, Any], http_doc: dict[str, Any] | None,
              source: str) -> str:
    if source in {"openbot.browser", "http.observe"}:
        return "observed"
    if http_doc and _status(http_doc.get("status_code")):
        return "observed"
    if int(endpoint.get("hit_count") or 0) > 0:
        return "observed"
    if source == "watch.urls":
        return "historical"
    if source == "watch.endpoints":
        return "historical" if not endpoint.get("last_update") else "observed"
    return "inferred"


def _http_for_path(http_doc: dict[str, Any] | None,
                   path: str) -> dict[str, Any] | None:
    """Only use a host-level HTTP document for the exact path it describes.

    Watch stores one ``http`` row per host, usually for ``/``.  Copying that
    status/content-type onto every crawled path is what made
    ``/document/preview/{id}`` look like a verified HTTP 200 endpoint.
    """
    if not http_doc:
        return None
    norm = coverage.normalize_path(path)
    if norm in ("", "/"):
        return http_doc
    doc_path = coverage.normalize_path(urlparse(
        str(http_doc.get("url") or http_doc.get("final_url") or "")).path or "/")
    if doc_path == norm:
        return http_doc
    return None


def _observed_params(endpoint: dict[str, Any]) -> list[str]:
    """Crawled parameters only; x8 wordlist hits are guesses, not features."""
    if "params_from_crawl" in endpoint:
        return _params(endpoint.get("params_from_crawl"))
    records = endpoint.get("param_records") or []
    if records:
        return [str(row.get("name") or "") for row in records
                if str(row.get("source") or "") == "crawl"
                and str(row.get("location") or "query") == "query"]
    # Legacy rows without provenance: do not promote the x8 wordlist.
    if endpoint.get("params_from_x8"):
        return []
    return _params(endpoint.get("params"))


_OBJECT_ID = re.compile(r"^(?:[0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{8,}|"
                        r"[A-Za-z0-9_-]{16,})$")

_WAF_BODY = re.compile(
    # A vendor *name* is not a block.  "HTTP Server Header: cloudflare" is a
    # legitimate application result; the block signals are the challenge and
    # denial phrases.  Only those may disqualify a processing observation.
    r"request blocked|access denied|web application firewall|\bwaf\b|"
    r"captcha|cloudflare (?:ray id|managed challenge)|cf-chl|"
    r"incapsula incident|_incapsula_resource|imperva incident|"
    r"wien digital|not acceptable",
    re.I)


def live_accounts(program: str) -> tuple[list[dict[str, Any]], str]:
    """Return identities whose stored session is active right now.

    DB status alone is not enough (a session can expire between ticks), so the
    expiry is re-checked.  Only distinct, live accounts count toward a
    two-account comparison.
    """
    active: list[dict[str, Any]] = []
    origin = ""
    for context in auth.program_contexts(program):
        origin = origin or str(context.get("origin") or "")
        for row in context.get("accounts") or []:
            if row.get("session") != "active":
                continue
            if auth.session_active(str(context.get("origin") or ""),
                                   str(row.get("account") or "")):
                active.append({**row, "origin": context.get("origin")})
    return active, origin


def observed_object_ids(endpoint: str) -> list[str]:
    """Concrete identifiers present in a real observed URL (never templates)."""
    parsed = urlparse(endpoint if "://" in endpoint else f"https://x{endpoint}")
    out: list[str] = []
    for part in (parsed.path or "").split("/"):
        part = part.strip()
        if not part or "{" in part or "}" in part:
            continue
        if _OBJECT_ID.match(part) and part not in out:
            out.append(part[:120])
    for name, value in parse_qsl(parsed.query, keep_blank_values=False):
        if (re.search(r"(^|_)(id|uuid|guid|key|token)$", name, re.I)
                and value and len(value) >= 2 and value not in out):
            out.append(value[:120])
    return out[:8]


def _has_segment(low: str, *words: str) -> bool:
    """Match a word at a path/parameter boundary ('processor' is not 'sso')."""
    return any(re.search(rf"(^|[/_.?&=-]){re.escape(word)}([/_.?&=-]|$)", low)
               for word in words)


def _application_validation_response(status, content_type: str, body: str) -> bool:
    """A typed 4xx that proves the endpoint parsed and validated the request.

    ``observe_http`` stopped treating every 4xx as an invalid endpoint, which
    discarded real application behaviour: Dell's cart-bridge and shop-context
    APIs answer a malformed call with RFC-9110 problem JSON or an OpenAPI
    validation envelope.  Those responses prove the route exists and processed
    the input; they must stay visible as an input-processing surface instead of
    being scored as ``ENDPOINT_NOT_FOUND``.
    """
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        return False
    if code not in (400, 409, 422) or "json" not in (content_type or "").lower():
        return False
    try:
        payload = json.loads(body or "")
    except (TypeError, ValueError):
        return False
    if not isinstance(payload, dict):
        return False
    structured = any(key in payload for key in
                     ("errors", "error", "message", "title", "detail", "extensions"))
    text = json.dumps(payload).lower()
    validation = bool(re.search(
        r"validation|is required|could not be converted|invalid|oas|problem", text))
    return structured and validation


def _functionality(host: str, path: str, params: Iterable[str], title: str = "",
                   methods: Iterable[str] = (), *, endpoint: str = "",
                   verified: bool = False) -> str:
    low = f"{path} {' '.join(params)}".lower()
    methods = {str(item).upper() for item in methods}
    if observed_url_parameters(endpoint) or any(
            _URL_PARAM_HINTS.match(item) for item in params):
        return "Server-side or client-side URL fetch/redirect surface"
    if _has_segment(low, "oauth", "saml", "openid", "sso", "authorize", "login"):
        return "Authentication/SSO transition"
    if "upload" in low or "attachment" in low or "avatar" in low:
        return "File upload or retrieval workflow"
    if "graphql" in low:
        return "GraphQL API"
    if _MFE_MANIFEST_PATH.search(path):
        # A micro-frontend manifest is application structure, not a payment or
        # object-identifier endpoint.  Its ``html`` is inserted by the client;
        # keep that fact attached to the surface instead of hiding it behind a
        # misleading functionality label.
        return "Micro-frontend manifest/bootstrap surface"
    if "checkout" in low or "cart" in low or "order" in low or "invoice" in low \
            or "payment" in low or "coupon" in low:
        return "Business transaction workflow"
    if any(_OBJECT_PARAM_HINTS.match(item) for item in params) or OBJECT_PATH.search(path):
        return "Object identifier surface (ownership boundary unverified)"
    # A live search/inventory route with a real search input is a known input
    # surface.  This is still only a testable hypothesis, never proof of SQLi.
    if verified and (_SEARCH_PATH.search(path) or
                     {str(item).lower() for item in params} & _SEARCH_PARAMS):
        return "Search/catalog application interface"
    if API_PATH.search(path):
        return "Application API endpoint"
    if methods & WRITE_METHODS:
        return "State-changing application endpoint"
    if title:
        return f"Web page: {title[:120]}"
    return "unknown"


def _business_impact(category: str, path: str, params: Iterable[str],
                     methods: Iterable[str], host: str = "") -> int:
    base = {
        "WATCH_IDOR_BAC": 88, "WATCH_BUSINESS_LOGIC": 84,
        "WATCH_MASS_ASSIGNMENT": 80, "WATCH_AUTH_SESSION": 76,
        "WATCH_FILE_UPLOAD": 70, "WATCH_INJECTION": 68,
        "WATCH_SSRF": 64, "WATCH_XSS": 54,
    }.get(category, 40)
    if OBJECT_PATH.search(path) or any(_OBJECT_PARAM_HINTS.match(item) for item in params):
        base += 8
    if any(part in path.lower() for part in ("/admin", "/internal", "/manage", "/role",
                                             "/permission", "/account", "/tenant")):
        base += 8
    if {str(item).upper() for item in methods} & WRITE_METHODS:
        base += 5
    if any(_URL_PARAM_HINTS.match(item) for item in params):
        base += 4
    low_value = any(marker in path.lower() or marker in (host or "").lower()
                    for marker in (
                        "/docs", "/documentation", "/blog", "/privacy", "/policies",
                        "/support", "/marketing", "/news", "/legal", "/trust-center",
                        "/about", "/careers", "docs.", "privacy.", "support."))
    if low_value:
        base -= 18
    if path in ("/", "") and not API_PATH.search(path) and not OBJECT_PATH.search(path):
        base -= 8
    return max(0, min(100, base))


def _testability(category: str, record: dict[str, Any],
                 two_accounts: bool, session_ready: bool,
                 resource_ready: bool = False) -> int:
    params = list(dict.fromkeys((record.get("observed_parameters") or []) +
                               (record.get("observed_body_parameters") or [])))
    content_type = record.get("content_type") or ""
    path = record.get("normalized_endpoint") or ""
    verified = record.get("observation_level") == "http_verified"
    if category == "WATCH_XSS":
        if params and ("html" in content_type or not content_type):
            weak = all(item.lower() in {"lang", "name", "modal", "theme", "style"}
                       for item in params)
            return (55 if weak else 90) if "html" in content_type else (40 if weak else 65)
        return 25 if params else 5
    if category == "WATCH_SSRF":
        if observed_network_inputs(record):
            return 92 if verified else 45
        return 45 if any(word in path for word in ("fetch", "proxy", "redirect", "callback")) else 10
    if category == "WATCH_INJECTION":
        if params and (API_PATH.search(path) or "html" in content_type):
            return (82 if API_PATH.search(path) else 62) if verified else 35
        return 30 if params else 5
    if category == "WATCH_IDOR_BAC":
        if not session_ready:
            # An endpoint that explicitly does not require authentication can
            # still be checked anonymously for an unauthenticated boundary.
            return 45 if record.get("authentication_required") is False else 10
        if not two_accounts:
            # Level 2: single-principal discovery is valid and must not be
            # scored as a failed two-account comparison.
            return 30
        if not resource_ready:
            return 55
        if not verified or not record.get("observed_object_ids"):
            return 25
        if OBJECT_PATH.search(path) or any(_OBJECT_PARAM_HINTS.match(item) for item in params):
            return 95
        return 45
    if category in {"WATCH_BUSINESS_LOGIC", "WATCH_MASS_ASSIGNMENT",
                    "WATCH_FILE_UPLOAD"}:
        if not session_ready:
            return 10
        if not verified:
            return 30
        if category == "WATCH_MASS_ASSIGNMENT" and not (
                {str(item).upper() for item in record.get("methods") or []} & WRITE_METHODS):
            return 35
        return 82
    if category == "WATCH_AUTH_SESSION":
        if session_ready and verified:
            return 78
        return 30 if any(word in path for word in ("oauth", "sso", "login", "saml")) else 15
    return 40


def _freshness(changes: int, last_observed) -> int:
    if changes:
        return min(100, 55 + int(changes) * 10)
    if last_observed:
        try:
            if isinstance(last_observed, str):
                from datetime import datetime
                last_observed = datetime.fromisoformat(last_observed.replace("Z", "+00:00"))
            age = (_naive(_now()) - _naive(last_observed))
        except (TypeError, ValueError):
            age = timedelta(days=365)
        if age <= timedelta(days=7):
            return 80
        if age <= timedelta(days=30):
            return 50
        return 20
    return 10


def _coverage_component(prior: list[dict[str, Any]] | None) -> int:
    if not prior:
        return 100
    conclusions = {str(item.get("conclusion") or "").upper() for item in prior}
    if conclusions & {"CONFIRMED_VULNERABILITY", "CANDIDATE"}:
        return 0
    if any(item.get("coverage_eligible") is True and
           (str(item.get("test_validity") or "").upper() == "VALID_NEGATIVE" or
            item.get("coverage_outcome") == "negative" or
            str(item.get("conclusion") or "").upper() == "TESTED_NEGATIVE")
           for item in prior):
        return 40
    if any(str(item.get("test_validity") or "").upper() == "INCONCLUSIVE" or
           str(item.get("conclusion") or "").upper() == "INCONCLUSIVE"
           for item in prior):
        return 65
    if any(str(item.get("test_validity") or "").upper() in
           {"BLOCKED_BEFORE_EVALUATION", "INSUFFICIENT_EVIDENCE"} or
           str(item.get("conclusion") or "").upper().startswith("BLOCKED")
           for item in prior):
        return 75
    if any(item.get("tested") or item.get("criterion") == "TESTED_WITH_EVIDENCE"
           for item in prior):
        # Legacy records without a structured outcome are weak evidence, not
        # proof of negative coverage.
        return 65
    return 55


def _prior_summary(rows: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    out = []
    for row in (rows or [])[-8:]:
        out.append({
            "task_id": row.get("task_id"),
            "category": row.get("category"),
            "status": row.get("status"),
            "tested": bool(row.get("tested") or row.get("criterion") == "TESTED_WITH_EVIDENCE"),
            "conclusion": row.get("conclusion") or "",
            "coverage_eligible": row.get("coverage_eligible"),
            "coverage_outcome": row.get("coverage_outcome"),
            "test_validity": row.get("test_validity"),
            "evidence_revision": row.get("evidence_revision"),
            "at": str(row.get("finished_at") or row.get("created_at") or ""),
        })
    return out


def build_record(*, program: str, host: str, endpoint: str, method: str = "GET",
                 discovery_source: str, last_observed=None,
                 observed_status: int | None = None, content_type: str = "",
                 observed_parameters: Iterable[str] = (),
                 observed_body_parameters: Iterable[str] = (), title: str = "",
                 authentication_required: bool | None = None,
                 authentication_origin: str = "", known_functionality: str = "",
                 supporting_evidence: Iterable[str] = (),
                 confidence_score: float | None = None,
                 previous: Iterable[dict[str, Any]] = (),
                 url_kind: str | None = None,
                 methods: Iterable[str] = (),
                 change_events: int = 0,
                 http_verified: bool = False,
                 final_status: int | None = None,
                 endpoint_valid: bool | None = None,
                 waf_blocked: bool | None = None) -> dict[str, Any]:
    host = (host or "").strip().lower()
    endpoint = endpoint or f"https://{host}/"
    path = coverage.normalize_path(endpoint)
    params = [name for name in _params(observed_parameters) if _param_ok(name)]
    body_params = [name for name in _params(observed_body_parameters)
                   if _param_ok(name)]
    parsed_endpoint = urlparse(endpoint)
    request_params = [name for name, _value in
                      parse_qsl(parsed_endpoint.query, keep_blank_values=False)
                      if _param_ok(name)]
    method = (method or "GET").upper()
    kind = url_kind or "observed"
    verified = bool(http_verified) or (
        discovery_source in {"openbot.browser", "http.observe", "watch.http"}
        and observed_status is not None)
    url_params = observed_url_parameters(endpoint)
    functionality = known_functionality or _functionality(
        host, path, params, title, methods or (method,),
        endpoint=endpoint, verified=verified)
    if verified and kind == "inferred":
        kind = "observed"
    score = 0.0
    if kind == "observed":
        score += 0.30
    elif kind == "historical":
        score += 0.15
    if verified:
        score += 0.30
    elif observed_status:
        score += 0.03
    if params:
        score += 0.15
    if content_type or title:
        score += 0.10 if verified else 0.02
    if functionality != "unknown":
        score += 0.10
    if supporting_evidence:
        score += 0.05
    if kind == "inferred":
        score = min(score, 0.30)
    elif not verified:
        # A crawl/JS reference is real evidence of a URL, but not of a live
        # endpoint.  It cannot carry high existence confidence until observed.
        score = min(score, 0.65)
    if confidence_score is not None:
        score = float(confidence_score)
    score = max(0.0, min(1.0, score))
    if endpoint_valid is False:
        score = min(score, 0.25)
    return {
        "intel_id": _endpoint_key(program, host, path, method),
        "program": program, "host": host,
        "normalized_endpoint": path,
        "endpoint": endpoint,
        "method": method,
        "methods": sorted({str(item).upper() for item in methods if item} | {method}),
        "discovery_source": discovery_source,
        "url_kind": kind,
        "last_observed": last_observed or _now(),
        "observed_status": observed_status,
        "content_type": content_type or "",
        "observed_parameters": params,
        "observed_body_parameters": body_params,
        "observed_request_parameters": request_params,
        "observed_url_parameters": url_params,
        "authentication_required": authentication_required,
        "authentication_origin": authentication_origin or "",
        "known_functionality": functionality,
        "observation_level": ("http_verified" if verified
                              else "crawl_reference" if kind == "observed"
                              else kind),
        "final_status": final_status,
        "endpoint_valid": endpoint_valid,
        "waf_blocked": bool(waf_blocked) if waf_blocked is not None else None,
        "observed_object_ids": observed_object_ids(endpoint),
        "supporting_evidence": list(supporting_evidence)[:12],
        "confidence_score": round(score, 3),
        "change_events": int(change_events or 0),
        "previously_tested_hypotheses": _prior_summary(list(previous)),
        "updated_at": _now(),
    }


def from_endpoint(ep: dict[str, Any], *, program: str,
                  http_doc: dict[str, Any] | None = None,
                  changes: int = 0,
                  prior_tasks: list[dict[str, Any]] | None = None,
                  behavior: dict[str, Any] | None = None,
                  source: str = "watch.endpoints",
                  params_override: Iterable[str] | None = None,
                  body_params_override: Iterable[str] | None = None) -> dict[str, Any]:
    host = (ep.get("subdomain") or "").strip().lower()
    path = ep.get("path") or "/"
    endpoint = (ep.get("example_url") or ep.get("endpoint") or
                ((http_doc or {}).get("url")) or f"https://{host}{path}")
    params = _params(list(params_override) if params_override is not None
                     else _observed_params(ep))
    methods = ep.get("methods") or ep.get("method") or []
    if isinstance(methods, str):
        methods = [methods]
    # The host-level http row describes one path (normally "/").  Never copy
    # its status onto a different crawled path.
    http_doc = _http_for_path(http_doc, path)
    status = _status((http_doc or {}).get("status_code"))
    ctype = _content_type(http_doc)
    title = _text((http_doc or {}).get("title"))
    last = ep.get("last_update") or (http_doc or {}).get("last_update")
    auth_required = ep.get("auth_required")
    if auth_required is None:
        auth_required = ep.get("authenticated")
    if auth_required is None:
        auth_required = ep.get("requires_auth")
    record = build_record(
        program=program, host=host, endpoint=endpoint,
        method=str(methods[0]).upper() if methods else "GET",
        discovery_source=source, last_observed=last,
        observed_status=status, content_type=ctype,
        observed_parameters=params, title=title,
        observed_body_parameters=(list(body_params_override)
                                  if body_params_override is not None else ()),
        authentication_required=(bool(auth_required) if auth_required is not None else None),
        authentication_origin=(http_doc or {}).get("auth_origin") or "",
        supporting_evidence=[
            f"{source}:{host}{path}",
            f"hit_count={int(ep.get('hit_count') or 0)}",
            *([f"http_status={status}"] if status else []),
            *([f"content_type={ctype}"] if ctype else []),
            *([f"change_events_14d={changes}"] if changes else []),
        ],
        previous=prior_tasks or [], url_kind=_url_kind(ep, http_doc, source),
        methods=methods, change_events=changes,
        http_verified=bool(http_doc and status is not None),
    )
    # Body-pool records already identify an exact observed method. A path-only
    # snapshot may describe a GET shell or another POST body at the same path.
    captured = ep.get("_observed_intel")
    if isinstance(captured, dict):
        behavior = captured
    if behavior:
        record = merge_behavior(record, behavior)
    return record


def effective_observation(record: dict[str, Any], *, at=None) -> dict[str, Any]:
    """Use a fresh baseline, while respecting newer measured access denials."""
    merged = dict(record)
    baseline = record.get("baseline_observation") or {}
    denial = record.get("access_observation") or {}
    now = _naive(at or _now())

    def fresh(row, seconds):
        value = row.get("at")
        if isinstance(value, str):
            from datetime import datetime
            try:
                value = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return False
        return bool(value and row.get("evidence_path") and
                    0 <= (now - _naive(value)).total_seconds() <= seconds)

    selected = baseline if fresh(baseline, 7 * 86400) else {}
    # A newer measured access denial must override an older 200 baseline even
    # when the denial is older than 24h.  Otherwise a stale 200 resurrects an
    # endpoint that already returned 403, creating a Task that the dispatch
    # recheck immediately blocks again.
    if fresh(denial, 7 * 86400) and (not selected or str(denial.get("at")) >= str(selected.get("at"))):
        selected = denial
    # A real authenticated discovery GET (for example 404 after a previous
    # 401) is the current application observation.  Do not let an older access
    # denial mask it and resurrect the same dead endpoint every cycle.
    latest = record.get("latest_observation") or {}
    if (latest.get("role") != "security_probe" and fresh(latest, 7 * 86400) and
            (not selected or str(latest.get("at")) >= str(selected.get("at")))):
        selected = latest
    if selected:
        for key in ("observed_status", "final_status", "content_type", "endpoint_valid",
                    "waf_blocked", "authentication_required", "blocking", "evidence_path",
                    "confidence_score"):
            if key in selected:
                merged[key] = selected[key]
        # A failed security probe returns 400/422 and used to leave its low
        # confidence on an endpoint whose fresh baseline is 200.  Do not let a
        # probe invalidate existence; a fresh successful baseline is the
        # stronger observation.
        status = selected.get("observed_status") or selected.get("final_status")
        if (selected is baseline and selected.get("endpoint_valid") is not False
                and isinstance(status, int) and 200 <= status < 400):
            merged["confidence_score"] = max(
                float(merged.get("confidence_score") or 0), 0.7)
        merged["last_observed"] = selected["at"]
        merged["observation_level"] = "http_verified"
        merged["selected_observation"] = {key: selected.get(key) for key in
                                          ("role", "at", "evidence_path", "provenance")}
    elif baseline:
        merged["observation_level"] = "stale_observation"
    return merged


def merge_behavior(record: dict[str, Any], behavior: dict[str, Any]) -> dict[str, Any]:
    """Behavior evidence is stronger than a static recon row."""
    behavior = effective_observation(behavior)
    merged = dict(record)
    for key in ("observed_status", "content_type", "method", "last_observed",
                "known_functionality", "authentication_required",
                "authentication_origin"):
        if behavior.get(key) in (None, "", []):
            continue
        # A stale "unknown" must not erase a function derived from a real
        # observed URL/path (for example a live inventory search route).
        if key == "known_functionality" and str(behavior[key]).lower() == "unknown" \
                and str(merged.get(key) or "unknown").lower() != "unknown":
            continue
        merged[key] = behavior[key]
    params = list(merged.get("observed_parameters") or [])
    for item in behavior.get("observed_parameters") or []:
        if item not in params:
            params.append(item)
    merged["observed_parameters"] = params
    merged["observed_body_parameters"] = list(dict.fromkeys(
        list(merged.get("observed_body_parameters") or []) +
        list(behavior.get("observed_body_parameters") or [])))
    url_params = list(merged.get("observed_url_parameters") or
                      observed_url_parameters(merged.get("endpoint") or ""))
    for item in (behavior.get("observed_url_parameters") or
                 observed_url_parameters(behavior.get("endpoint") or "")):
        if item not in url_params:
            url_params.append(item)
    merged["observed_url_parameters"] = url_params
    for key in ("semantic_oracle", "semantic_oracle_evidence", "semantic_oracle_at",
                "semantic_oracle_reason", "semantic_oracle_detail",
                "browser_capture_id", "browser_evidence_path",
                "request_body_template", "request_body_schema", "request_content_type",
                "request_provenance", "input_processing_evidence", "observed_network_inputs",
                "prerequisite_failure", "investigation_context", "observed_response_fields",
                "input_behavior_evidence", "input_behavior_summary",
                "input_behavior_updated_at"):
        if key in behavior:
            merged[key] = behavior[key]
    for key in ("baseline_observation", "latest_probe", "access_observation", "selected_observation"):
        if key in behavior:
            merged[key] = behavior[key]
    merged["discovery_source"] = behavior.get("discovery_source") or "openbot.browser"
    merged["url_kind"] = "observed"
    merged["observation_level"] = "http_verified"
    # The observed URL carries the real query values. The Watch row often has
    # only a path or a template, which would hide a concrete url parameter.
    if behavior.get("endpoint"):
        merged["endpoint"] = behavior["endpoint"]
    if behavior.get("method"):
        merged["methods"] = [str(behavior["method"]).upper()]
    for key in ("final_status", "endpoint_valid", "waf_blocked",
                "observed_object_ids"):
        if behavior.get(key) not in (None, "", []):
            merged[key] = behavior[key]
    merged["supporting_evidence"] = list(dict.fromkeys(
        list(behavior.get("supporting_evidence") or []) +
        list(merged.get("supporting_evidence") or [])))[:12]
    merged["confidence_score"] = max(float(merged.get("confidence_score") or 0),
                                     float(behavior.get("confidence_score") or 0.9))
    if merged.get("endpoint_valid") is False or merged.get("final_status") in (404, 410):
        merged["confidence_score"] = min(float(merged["confidence_score"]), 0.25)
    if str(merged.get("known_functionality") or "unknown").lower() == "unknown":
        merged["known_functionality"] = _functionality(
            merged.get("host") or "", coverage.normalize_path(
                merged.get("endpoint") or "/"),
            merged.get("observed_parameters") or [], str(merged.get("title") or ""),
            merged.get("methods") or (merged.get("method") or "GET",),
            endpoint=merged.get("endpoint") or "",
            verified=merged.get("observation_level") == "http_verified")
    merged["observed_url_parameters"] = list(dict.fromkeys(
        list(merged.get("observed_url_parameters") or []) +
        observed_url_parameters(merged.get("endpoint") or "")))
    merged["observed_request_parameters"] = [
        name for name, _value in parse_qsl(
            urlparse(merged.get("endpoint") or "").query, keep_blank_values=False)
        if _param_ok(name)]
    merged["observed_network_inputs"] = observed_network_inputs(merged)
    merged["updated_at"] = _now()
    return merged


def score(record: dict[str, Any], category: str, *, session_ready: bool = False,
          two_accounts: bool = False, resource_ready: bool = False,
          weights: dict[str, int] | None = None) -> dict[str, Any]:
    weights = weights or priority_weights()
    verified = record.get("observation_level") == "http_verified"
    if category in TWO_ACCOUNT_CATEGORIES:
        if two_accounts and resource_ready:
            auth_context = 100
        elif two_accounts:
            auth_context = 75
        elif session_ready:
            auth_context = 45
        else:
            auth_context = 0
    elif category in AUTH_CATEGORIES:
        auth_context = 100 if (session_ready and verified) else (25 if session_ready else 0)
    else:
        # Authentication is not required for XSS/SSRF/injection; a public page
        # must not receive a high "auth context" component for existing.
        auth_context = 70 if verified else (35 if record.get("observed_status") else 20)
    components = {
        "business_impact": _business_impact(
            category, record.get("normalized_endpoint") or "/",
            record.get("observed_parameters") or [], record.get("methods") or [],
            host=record.get("host") or ""),
        "existence": int(round(float(record.get("confidence_score") or 0) * 100)),
        "auth_context": auth_context,
        "testability": _testability(category, record, two_accounts, session_ready,
                                    resource_ready=resource_ready),
        "freshness": _freshness(int(record.get("change_events") or 0),
                                record.get("last_observed")),
        "coverage": _coverage_component(record.get("previously_tested_hypotheses") or []),
    }
    # Discovery value: a real application response with fields and more than
    # one object is more useful than an empty shell.  A measured benign input
    # differential is stronger than a declared parameter, but it is not a
    # vulnerability and never bypasses the quality gate.
    if record.get("observed_response_fields"):
        components["business_impact"] = min(100, components["business_impact"] + 4)
    if len(record.get("observed_object_ids") or []) >= 2:
        components["business_impact"] = min(100, components["business_impact"] + 4)
    if record.get("input_behavior_evidence"):
        components["testability"] = min(100, components["testability"] + 4)
    total_weight = sum(max(0, int(weights.get(key, 0))) for key in components) or 1
    total = sum(components[key] * max(0, int(weights.get(key, 0)))
                for key in components) / total_weight
    # A URL seen only in crawl/JS, or a low-value docs/marketing page, is a
    # candidate for enrichment, never a high-priority security test.
    if not verified:
        total = min(total, 55)
    if components["business_impact"] < 40:
        total = min(total, 48)
    # A host-wide access-denial cooldown is a strong selection signal. Keep
    # the historical candidate in Target Intelligence, but do not rank it as
    # an actionable hunt unless this exact path has a recent healthy exchange.
    from . import coverage
    program = str(record.get("program") or "")
    host = str(record.get("host") or "")
    if program and host and coverage.host_blocked(program, host):
        total = min(total, 20)
    # A public identifier is not evidence of an authorization boundary.
    if (category == "WATCH_IDOR_BAC"
            and record.get("authentication_required") is False
            and not record.get("authorization_boundary_evidence")):
        total = min(total, 20)
    return {"score": int(round(max(0, min(100, total)))),
            "components": components, "weights": weights}


def priority_weights() -> dict[str, int]:
    raw = config.get("BUGHUNT_PRIORITY_WEIGHTS", "")
    weights = dict(DEFAULT_WEIGHTS)
    for part in (raw or "").split(","):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        try:
            weights[key.strip()] = max(0, int(value.strip()))
        except ValueError:
            continue
    return weights


def quality_gate(record: dict[str, Any], item: dict[str, Any], *,
                 session_ready: bool = False,
                 two_accounts: bool = False,
                 resource_ready: bool = False) -> dict[str, Any]:
    record = effective_observation(record)
    missing: list[str] = []
    category = str(item.get("category") or "").upper()
    status = record.get("observed_status")
    final_status = record.get("final_status")
    verified = record.get("observation_level") == "http_verified"
    # DOM / client-side XSS short-circuit. A jsflow-traced source->sink flow in
    # a fetched JS asset is tested by REPRODUCING it in a real browser: its
    # "input" is a client-side URL source (location.hash/search/name), never a
    # server request parameter, and there is no server HTML response to reflect
    # into. The server-reflected-XSS requirements (observed request param, HTML
    # response context, http-verified server endpoint, recent server application
    # evidence) therefore do not apply and must not strand a real DOM lead in
    # needs_review. Keep only the universal safety checks (in-scope host, no
    # active host access-denial cooldown) and require a genuine jsflow flow; the
    # strict confirmation is the browser agent reproducing the flow.
    if category == "WATCH_XSS" and (
            str(item.get("behavior") or "").lower() == "dom_xss"
            or str(item.get("created_by") or "") == "dom_xss_lane"
            or any("jsflow" in str(ref) for ref in (item.get("evidence_references") or []))):
        from . import auth as _auth
        dprogram = str(record.get("program") or item.get("program_name") or "")
        dhost = str(record.get("host") or item.get("subdomain") or item.get("asset") or "")
        dmissing: list[str] = []
        if dhost and dprogram and not _auth.host_in_program_scope(dprogram, dhost):
            dmissing.append("host_outside_program_scope")
        if dprogram and dhost and coverage.host_blocked(dprogram, dhost):
            dmissing.append("active_host_access_denial_cooldown")
        has_flow = (str(item.get("behavior") or "").lower() == "dom_xss"
                    or any("jsflow" in str(ref) for ref in (item.get("evidence_references") or [])))
        if not has_flow:
            dmissing.append("dom_flow_evidence_missing")
        return {"ok": not dmissing, "missing": dmissing,
                "action": "hunt" if not dmissing else "discovery",
                "category": category, "verified": True,
                "confidence": record.get("confidence_score"),
                "auth_level": "anonymous", "anonymous_eligible": True,
                "session_ready": bool(session_ready),
                "two_accounts": bool(two_accounts),
                "resource_ready": bool(resource_ready)}
    # Re-read legacy observation artifacts too: HTTP 400/200 authentication
    # envelopes were previously stored with authentication_required=false.
    from . import evidence
    evidence_paths = [record.get("evidence_path") or ""] + list(
        (record.get("request_provenance") or {}).get("response_evidence") or [])
    observed = evidence.exchanges([path for path in evidence_paths if path])
    prerequisite = record.get("prerequisite_failure") or next((
        evidence.prerequisite_failure(row) for row in observed
        if row.get("role") != "security_probe" and evidence.prerequisite_failure(row)), "")
    auth_blocked = bool(record.get("authentication_required") or
                        "auth" in prerequisite)
    if prerequisite:
        missing.append("application_prerequisite_not_met")
    if record.get("url_kind") == "inferred":
        missing.append("endpoint_not_observed")
    if float(record.get("confidence_score") or 0) < 0.55:
        missing.append("low_existence_confidence")
    if (status in (404, 410) or final_status in (404, 410)
            or record.get("endpoint_valid") is False):
        missing.append("endpoint_not_found")
    if record.get("waf_blocked"):
        missing.append("waf_blocked_observation")
    program = str(record.get("program") or item.get("program_name") or "")
    host = str(record.get("host") or item.get("subdomain") or item.get("asset") or "")
    if program and host and coverage.host_blocked(program, host):
        missing.append("active_host_access_denial_cooldown")
    if status in (401, 403, 429):
        missing.append("fresh_access_denial")
    if status in (403, 406, 429) and record.get("waf_blocked") is None:
        # Legacy observations did not classify WAF vs authorization denial.
        # Re-observe before trusting a 403 as a testable boundary.
        missing.append("waf_status_unclassified")
    # A crawl/JS reference is real but unverified.  Every security test needs
    # one observed HTTP/browser behavior first; Discovery runs instead.
    if not verified:
        missing.append("endpoint_not_verified")
    # A historical status code, even HTTP 200, is not a current application
    # baseline. Require a recent retained exchange for this exact host/path/
    # method whose response body demonstrates an application response.
    if category in SECURITY_CATEGORIES and not recent_application_evidence(
            record, observed):
        missing.append("recent_application_evidence_missing")
    try:
        request_template = json.loads(str(record.get("request_body_template") or "{}"))
    except (TypeError, ValueError):
        request_template = {}
    if (isinstance(request_template, dict)
            and request_template.get("refreshCache") is True):
        # This field may change cache state. Do not replay a retained template
        # as "read-only" without independent semantics establishing safety.
        missing.append("read_only_template_not_established")
    if (category == "WATCH_IDOR_BAC"
            and record.get("authentication_required") is False
            and not record.get("authorization_boundary_evidence")):
        missing.append("public_object_boundary_unproven")
    if (record.get("known_functionality") or "unknown") == "unknown":
        missing.append("functionality_unknown")
    if not _text(item.get("vulnerability_hypothesis")):
        missing.append("hypothesis_missing")
    if not _text(item.get("baseline_plan")):
        missing.append("baseline_missing")
    if not _text(item.get("validation_criteria")):
        missing.append("validation_criteria_missing")

    # Level 1 is anonymous.  XSS/SSRF/injection never wait for an account.
    # IDOR/BOLA and the other authorization categories require a real
    # principal; an anonymous redirect or public object is not an ownership
    # boundary.  An unauthenticated public-form mass-assignment test may still
    # run, but only when an object-binding/write surface was observed.
    anonymous_eligible = (
        (category in ANONYMOUS_CATEGORIES and not auth_blocked) or
        (category == "WATCH_MASS_ASSIGNMENT" and
         record.get("authentication_required") is False))
    if not anonymous_eligible:
        if not session_ready:
            missing.append("auth_context_missing")
        elif category in TWO_ACCOUNT_CATEGORIES:
            if not two_accounts:
                # Level 2: one verified principal is enough to start bounded
                # discovery.  It is not a cross-account comparison yet.
                missing.append("second_account_session_missing")
            elif not resource_ready:
                # profileId alone is never an owned resource.  Level 3 needs an
                # observed object with ownership evidence.
                missing.append("owned_resource_not_observed")
    if prerequisite and session_ready:
        missing.append("authenticated_behavior_not_observed")

    params = record.get("observed_parameters") or []
    body_params = record.get("observed_body_parameters") or []
    request_params = list(dict.fromkeys(
        (record.get("observed_request_parameters")
         if "observed_request_parameters" in record else params) + body_params))
    methods = {str(value).upper() for value in (record.get("methods") or [])
               if str(value).strip()}
    if category == "WATCH_MASS_ASSIGNMENT":
        write_surface = bool(methods & WRITE_METHODS or body_params)
        if not write_surface:
            missing.append("object_binding_surface_not_observed")
        if not (params or body_params):
            missing.append("object_binding_input_not_observed")
    if category == "WATCH_BUSINESS_LOGIC":
        functionality = str(record.get("known_functionality") or "").lower()
        path = str(record.get("normalized_endpoint") or "").lower()
        workflow = any(word in functionality or word in path for word in (
            "workflow", "checkout", "cart", "order", "quote", "invoice",
            "payment", "coupon", "price", "quantity", "invite", "approval",
            "registration", "subscription", "transaction", "business"))
        if not workflow:
            missing.append("workflow_not_observed")
    if category == "WATCH_XSS":
        content_type = str(record.get("content_type") or "").lower()
        functionality = str(record.get("known_functionality") or "").lower()
        explicit_non_html = (any(marker in content_type for marker in
                                 ("json", "text/plain", "xml"))
                             and "html" not in content_type)
        html_context = ("html" in content_type or
                        functionality.startswith("web page") or
                        bool(record.get("input_behavior_evidence")) or
                        not explicit_non_html)
        if not html_context:
            # A JSON/plain API response is not an XSS execution context by
            # itself.  Six sibling body-parameter probes on outlet JSON APIs
            # all returned INCONCLUSIVE because the marker could never be
            # rendered.  Keep the endpoint for discovery/DOM evidence instead
            # of manufacturing another equivalent test.
            missing.append("xss_execution_context_not_observed")
    if category in {"WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION"}             and not (params or body_params):
        missing.append("input_not_observed")
    if category in {"WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION"} \
            and not request_params:
        # Names copied from crawl/x8 are not a concrete observed request input.
        missing.append("observed_request_input_missing")
    if category == "WATCH_SSRF" and not observed_network_inputs(record):
        missing.append("url_fetch_parameter_not_observed")
    if category == "WATCH_INJECTION":
        network_names = {name for name in request_params
                         if str(name).lower() in {"host", "hostname", "domain", "server", "url", "uri"}}
        selected = str(item.get("test_parameter") or item.get("parameter") or "")
        if network_names and (not selected or selected in network_names) and not \
                ({str(name).lower() for name in request_params} & _SEARCH_PARAMS):
            # DNS/TLS/fetch behavior supports a network-input hypothesis. It
            # supplies no independent parser/interpreter context for injection.
            missing.append("injection_processing_context_not_observed")
    if category == "WATCH_INJECTION" and record.get("semantic_oracle") is False:
        # The observed response is only an app shell / no product data or
        # application error.  Do not turn HTTP 200 into a semantic-injection
        # testing licence.
        missing.append("semantic_processing_not_observed")
    if category == "WATCH_INJECTION" and isinstance(status, int) and not 200 <= status < 300:
        missing.append("successful_processing_baseline_not_observed")
    if category == "WATCH_INJECTION" and observed and not any(
            evidence.application_response(row) for row in observed if row.get("role") != "security_probe"):
        missing.append("successful_processing_baseline_not_observed")
    if category == "WATCH_INJECTION" \
            and record.get("known_functionality") == "Search/catalog application interface" \
            and not ({str(item).lower() for item in request_params} & _SEARCH_PARAMS):
        # A search route without a search-like input in the observed request is
        # still an enrichment target, not an injection test.
        missing.append("search_input_not_observed_in_request")
    if category == "WATCH_IDOR_BAC" and verified and not record.get("observed_object_ids"):
        # A "{id}" template alone is not an object.  The identifier must come
        # from a real crawled/observed URL.
        missing.append("object_identifier_not_observed")
    if category == "WATCH_FILE_UPLOAD" and not any(
            word in (record.get("normalized_endpoint") or "").lower()
            for word in ("upload", "attachment", "avatar", "import", "file")):
        missing.append("upload_surface_not_observed")

    missing = list(dict.fromkeys(missing))
    auth_only = {"auth_context_missing", "second_account_session_missing",
                 "owned_resource_not_observed", "ownership_evidence_missing"}
    blocking = set(missing) - auth_only
    single_discovery = bool(
        session_ready and ({"second_account_session_missing",
                            "owned_resource_not_observed"} & set(missing)))
    if ({"public_object_boundary_unproven",
         "read_only_template_not_established"} & set(missing)):
        action = "defer_boundary"
    elif not anonymous_eligible and not session_ready:
        # No principal means no usable authorization boundary.  Do not spend an
        # anonymous read-only Discovery request on a login wall: that produced
        # hundreds of low-value WATCH_ENRICHMENT tasks (mostly IDOR/BAC) which
        # returned 401/302 and never became a real test.  Keep the candidate as
        # a durable auth-deferred item until Level 2 is ready.
        action = "defer_auth"
    elif blocking:
        action = "enrichment"
    elif "auth_context_missing" in missing:
        action = "defer_auth"
    elif single_discovery:
        action = "single_principal_discovery"
    else:
        action = "hunt"
    if anonymous_eligible:
        auth_level = "anonymous"
    elif category in TWO_ACCOUNT_CATEGORIES and two_accounts and resource_ready:
        auth_level = "two_principal"
    elif session_ready:
        auth_level = "single_principal"
    else:
        auth_level = "none"
    return {"ok": not missing, "missing": missing,
            "action": action, "category": category,
            "verified": verified,
            "confidence": record.get("confidence_score"),
            "auth_level": auth_level,
            "anonymous_eligible": anonymous_eligible,
            "session_ready": bool(session_ready),
            "two_accounts": bool(two_accounts),
            "resource_ready": bool(resource_ready)}


def recent_application_evidence(record: dict[str, Any], rows: list[dict[str, Any]],
                                *, max_age: timedelta = timedelta(days=7)) -> bool:
    """Whether a recent retained exchange reached the selected app surface."""
    from . import evidence
    expected_host = str(record.get("host") or "").lower()
    expected_path = coverage.normalize_path(
        record.get("normalized_endpoint") or urlparse(record.get("endpoint") or "").path or "/")
    expected_method = str(record.get("method") or "GET").upper()
    now = _naive(_now())
    for row in rows:
        parsed = urlparse(str(row.get("url") or ""))
        if (str(row.get("method") or "GET").upper() != expected_method
                or (parsed.hostname or "").lower() != expected_host
                or coverage.normalize_path(parsed.path or "/") != expected_path
                or row.get("role") == "security_probe"
                or not evidence.application_response(row)):
            continue
        observed_at = row.get("at")
        if isinstance(observed_at, str):
            try:
                observed_at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
            except ValueError:
                continue
        if observed_at is None:
            continue
        age = now - _naive(observed_at)
        if timedelta(0) <= age <= max_age:
            return True
    return False


INPUT_EVIDENCE_GAPS = {
    "observed_request_input_missing",
    "xss_execution_context_not_observed",
    "semantic_processing_not_observed",
    "url_fetch_parameter_not_observed",
    "new_input_behavior_not_observed",
    "object_binding_surface_not_observed",
    # The specialist release gate (hypotheses.needs_processing_control) reports
    # this when the selected input has no measured control.  Without it here the
    # discovery lane does not recognise the gap as acquirable, so the candidate
    # is parked forever: the gate refuses to dispatch and no duplicate
    # enrichment may be created.  That is the evidence-acquisition deadlock.
    "baseline_and_control_for_selected_input",
    "reflection_or_execution_observation",
}

# Transition names for the observed-surface → specialist-test lane.  These are
# recorded on the discovery Task so the path is auditable end to end without a
# new scheduler.
WORKFLOW_STAGES = (
    "OBSERVED_SURFACE",
    "MISSING_CONTROL",
    "BOUNDED_EVIDENCE_ACQUISITION",
    "CONTROL_OBSERVED",
    "SECURITY_HYPOTHESIS",
    "SPECIALIST_TEST",
    "VALIDATOR",
)


def needs_input_behavior(record: dict[str, Any], gate: dict[str, Any],
                         category: str) -> bool:
    """A verified endpoint whose selected input has not been measured yet.

    This is discovery eligibility, not security-test eligibility: the next
    task may send one benign baseline/control observation, never an attack
    payload, and the strict quality gate still decides whether a hunt follows.
    """
    missing = set(gate.get("missing") or [])
    return bool(missing & INPUT_EVIDENCE_GAPS) and not needs_semantic_oracle(
        record, gate, category)


def needs_semantic_oracle(record: dict[str, Any], gate: dict[str, Any],
                          category: str) -> bool:
    """True for a verified search API whose only remaining gap is the oracle.

    A 200 with product data proves the endpoint, not that the selected sort or
    filter is processed.  Without one benign control the Injection gate is
    correct to stop, but the old pipeline then returned the same completed
    discovery task forever (``discovery_already_attempted``).  This predicate
    opens exactly one bounded oracle discovery.
    """
    return (str(category or "").upper() == "WATCH_INJECTION"
            and record.get("semantic_oracle") is False
            and "semantic_processing_not_observed" in (gate.get("missing") or [])
            and not record.get("oracle_attempted"))


def record_semantic_oracle(task: dict[str, Any], details: dict[str, Any],
                           evidence: Iterable[str] | None = None) -> bool:
    """Persist a Discovery Agent's measured semantic-oracle result.

    The Agent may not have a CLI primitive for this field; the result details
    are the authoritative structured output.  Accept only an explicit boolean
    and bind it to the exact task/endpoint evidence.
    """
    value = details.get("semantic_oracle")
    if not isinstance(value, bool):
        return False
    record = None
    intel_id = (task.get("target_intel") or {}).get("intel_id")
    if intel_id:
        record = db.target_intel().find_one({"intel_id": intel_id}, {"_id": 0})
    if not record:
        record = db.target_intel().find_one(
            {"host": str(task.get("asset") or "").lower(),
             "normalized_endpoint": coverage.normalize_path(task.get("endpoint") or "/")},
            {"_id": 0})
    if not record:
        return False
    reason = str(details.get("oracle_observed_behavior") or
                 details.get("observed_behavior") or details.get("test_coverage") or "")[:1500]
    record.update({
        "semantic_oracle": value,
        "semantic_oracle_at": db.iso(db.utcnow()),
        "semantic_oracle_reason": reason,
        "semantic_oracle_evidence": list(evidence or [])[:20],
        "oracle_attempted": True,
        "updated_at": db.iso(db.utcnow()),
    })
    db.target_intel().update_one({"intel_id": record["intel_id"]}, {"$set": record})
    return True


def _header_content_type(row: dict[str, Any]) -> str:
    raw = row.get("headers") or ""
    try:
        headers = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        headers = {}
    if not isinstance(headers, dict):
        return ""
    for key, value in headers.items():
        if str(key).lower() == "content-type":
            return str(value).split(";", 1)[0].strip().lower()
    return ""


def _semantic_body(row: dict[str, Any]) -> str:
    """Visible/normalized response material for a semantic comparison.

    A dynamic CSRF token must not make two renderings of the same catalogue
    look like different application behavior.  HTML is reduced to visible
    text; JSON is compared as raw bounded text.
    """
    body = str(row.get("response_body") or "")
    content_type = _header_content_type(row)
    if "html" in content_type:
        body = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", body)
        # The retained HTML is bounded at 16 KB and may end inside a tag.
        # Remove that incomplete tail before stripping complete tags; otherwise
        # a CSRF token from a truncated hidden input looks like visible text.
        tail = body.rfind("<")
        if tail > 0 and ">" not in body[tail:]:
            body = body[:tail]
        body = re.sub(r"(?s)<[^>]+>", " ", body)
        body = re.sub(r"(?i)\b(?:value|name|id)\s*=\s*\"[^\"]*\"", " ", body)
        body = html.unescape(body)
        body = re.sub(r"\s+", " ", body).strip()
    return body[:20000]


def _semantic_signature(row: dict[str, Any]) -> dict[str, Any]:
    body = _semantic_body(row)
    return {
        "status": row.get("status"),
        "title": str(row.get("title") or "").strip()[:240],
        "content_type": _header_content_type(row),
        "semantic_sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
        "body_sha256": row.get("body_sha256") or "",
        "body_length": len(body),
    }


_SENSITIVE_BEHAVIOR_INPUT = re.compile(
    r"(?:pass(?:word|wd)?|pwd|secret|token|authorization|auth|cookie|session|"
    r"csrf|xsrf|otp|totp|mfa|api[-_]?key|credential|private[-_]?key)", re.I)


def _behavior_input_type(value: Any) -> str:
    text = str(value or "").strip()
    if re.fullmatch(r"\d{3,}", text):
        return "numeric_object_id"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    text, re.I):
        return "uuid_object_id"
    return "string"


def _behavior_label(parameter: str, location: str, method: str,
                    details: dict[str, Any]) -> str:
    structured = details.get("test_coverage")
    entries = (structured.get("tests") if isinstance(structured, dict)
               else structured if isinstance(structured, list) else [])
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        if (str(entry.get("parameter") or "").lower() == parameter.lower()
                and str(entry.get("location") or "") == location
                and str(entry.get("method") or method) == method
                and str(entry.get("behavior") or "").strip()):
            return str(entry["behavior"])[:120]
    return "observed_input_differential"


def _task_test_validity(task: dict[str, Any]) -> dict[str, Any]:
    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    validity = result.get("test_validity")
    if isinstance(validity, dict):
        return validity
    return task.get("test_validity") if isinstance(task.get("test_validity"), dict) else {}


def _record_for_behavior(task: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any] | None:
    program = str(task.get("program_name") or "")
    host = str(task.get("asset") or "").lower()
    path = coverage.normalize_path(task.get("endpoint") or "/")
    method = str(task.get("method") or baseline.get("method") or "GET").upper()
    record = get(program, host, path, method)
    if record:
        return record
    if not program or not host or not baseline:
        return None
    # A historical Task may predate the Intel record.  Reconstruct it from the
    # actual retained baseline exchange; never from the task summary.
    try:
        record = record_http_observation(
            program, host, str(baseline.get("url") or task.get("endpoint") or ""),
            method=method, status=baseline.get("status"),
            content_type=_header_content_type(baseline),
            title=str(baseline.get("title") or ""),
            evidence_path=str(baseline.get("evidence_path") or ""),
            response_body=str(baseline.get("response_body") or ""),
            role="discovery", task_id=str(task.get("task_id") or ""),
            observed_at=baseline.get("at") or None)
    except Exception:
        return None
    return record


def record_input_behavior(task: dict[str, Any], details: dict[str, Any] | None = None,
                          evidence_paths: Iterable[str] | None = None, *,
                          dry_run: bool = False) -> dict[str, Any]:
    """Convert a retained baseline/control differential into reusable Intel.

    This is deliberately narrower than vulnerability validation.  It records
    only what the original exchanges show: one observed input changed, both
    sides reached the application, and whether the visible response differed.
    It never creates a Finding, stages a Candidate, sets an authorization
    boundary, or changes the original task conclusion.
    """
    from . import evidence

    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    details = details if isinstance(details, dict) else (result.get("details") or {})
    paths = list(dict.fromkeys(str(path) for path in
                              (evidence_paths or evidence.evidence_paths(task)) if path))
    task_id = str(task.get("task_id") or "")
    if task_id:
        # The result often cites only the final probe artifact.  Existing
        # observation telemetry retains the baseline/control sibling paths for
        # the same Task; use it instead of asking the owner or Agent to copy
        # paths by hand.
        try:
            paths.extend(str(row.get("evidence_path")) for row in
                         db.db()["http_observations"].find(
                             {"task_id": task_id},
                             {"_id": 0, "evidence_path": 1}).sort("at", 1)
                         if row.get("evidence_path"))
        except Exception:
            pass
        paths = list(dict.fromkeys(path for path in paths if path))
    if not paths:
        return {"accepted": [], "rejected": [], "entries": 0, "records": []}
    rows = evidence.exchanges(paths)
    host = str(task.get("asset") or "").lower()
    path = coverage.normalize_path(task.get("endpoint") or "/")
    method = str(task.get("method") or "GET").upper()
    surface_rows = [row for row in rows
                    if (urlparse(row.get("url") or "").hostname or "").lower() == host
                    and coverage.normalize_path(urlparse(row.get("url") or "").path or "/") == path
                    and str(row.get("method") or "GET").upper() == method]
    baselines = [row for row in surface_rows if row.get("role") == "baseline"]
    if not baselines:
        baselines = [row for row in surface_rows if row.get("role") == "discovery"]
    if not baselines:
        return {"accepted": [], "rejected": [{"reason": "no retained baseline exchange"}],
                "entries": 0, "records": []}
    baseline = baselines[0]
    if not evidence.application_response(baseline):
        return {"accepted": [], "rejected": [
            {"reason": "baseline did not reach the application"}],
            "entries": 0, "records": []}
    if not baseline.get("at") or not _header_content_type(baseline):
        return {"accepted": [], "rejected": [
            {"reason": "baseline lacks retained exchange timestamp or content type"}],
            "entries": 0, "records": []}
    baseline_inputs = evidence.inputs(baseline)
    baseline_sig = _semantic_signature(baseline)
    validity = _task_test_validity(task)
    conclusion = str(result.get("conclusion") or task.get("conclusion") or "").upper()
    entries: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for row in surface_rows:
        role = str(row.get("role") or "")
        if role not in {"control", "security_probe"} or row is baseline:
            continue
        if not row.get("at") or not _header_content_type(row):
            rejected.append({"url": row.get("url"), "role": role,
                             "reason": "comparison lacks retained exchange timestamp or content type"})
            continue
        if evidence.prerequisite_failure(row):
            rejected.append({"url": row.get("url"), "role": role,
                             "reason": evidence.prerequisite_failure(row)})
            continue
        current = evidence.inputs(row)
        changed = [field for field in baseline_inputs.keys() | current.keys()
                   if baseline_inputs.get(field) != current.get(field)]
        if len(changed) != 1:
            rejected.append({"url": row.get("url"), "role": role,
                             "reason": "expected exactly one changed input"})
            continue
        location, parameter = changed[0]
        if _SENSITIVE_BEHAVIOR_INPUT.search(str(parameter)):
            rejected.append({"url": row.get("url"), "role": role,
                             "reason": "sensitive input is not retained as behavior evidence"})
            continue
        value = current.get(changed[0])
        before_value = baseline_inputs.get(changed[0])
        if before_value in (None, "") or value in (None, ""):
            rejected.append({"url": row.get("url"), "role": role,
                             "reason": "changed input has no concrete baseline/comparison value"})
            continue
        sig = _semantic_signature(row)
        changed_response = (sig["status"] != baseline_sig["status"]
                            or sig["title"] != baseline_sig["title"]
                            or sig["semantic_sha256"] != baseline_sig["semantic_sha256"])
        numeric_equivalence = False
        try:
            numeric_equivalence = (str(before_value).isdigit()
                                   and str(value).isdigit()
                                   and int(str(before_value)) == int(str(value)))
        except (TypeError, ValueError):
            numeric_equivalence = False
        if role == "control" and not changed_response and numeric_equivalence:
            behavior = "numeric_equivalence"
        elif changed_response and role == "control":
            behavior = "distinct_application_object"
        elif changed_response:
            behavior = "input_fallback_or_rejection"
        else:
            behavior = "equivalent_response"
        entry = {
            "key": hashlib.sha256(json.dumps([
                parameter.lower(), location, method, role,
                str(before_value), str(value),
                baseline_sig["semantic_sha256"], sig["semantic_sha256"]],
                sort_keys=True).encode()).hexdigest()[:32],
            "program": str(task.get("program_name") or ""),
            "host": host, "endpoint": str(task.get("endpoint") or ""),
            "parameter": parameter.lower(), "location": location, "method": method,
            "test_role": role, "behavior": _behavior_label(parameter, location, method, details),
            "input_type": _behavior_input_type(value),
            "baseline_value": config.redact(str(before_value))[:200],
            "comparison_value": config.redact(str(value))[:200],
            "value_sha256": hashlib.sha256(str(value).encode()).hexdigest(),
            "baseline_value_sha256": hashlib.sha256(str(before_value).encode()).hexdigest(),
            "input_behavior_observed": bool(changed_response or numeric_equivalence),
            "response_changed": bool(changed_response),
            "semantic_effect": behavior,
            "baseline": baseline_sig, "comparison": sig,
            "baseline_request": {"method": method, "url": baseline.get("url")},
            "comparison_request": {"method": method, "url": row.get("url")},
            "evidence": [str(baseline.get("evidence_path") or ""),
                         str(row.get("evidence_path") or "")],
            "evidence_path": str(baseline.get("evidence_path") or ""),
            "test_oracle": details.get("test_oracle") if isinstance(
                details.get("test_oracle"), dict) else {},
            "original_conclusion": conclusion,
            "security_behavior_reached": bool(validity.get("security_behavior_reached")),
            "security_behavior_evaluated": bool(validity.get("hypothesis_evaluated")),
            "vulnerability_claim": False,
            "confidence": 0.8 if changed_response and role == "control" else
                         0.7 if numeric_equivalence else 0.5,
            "provenance": {
                "task_id": task.get("task_id"), "agent_id": task.get("agent_id") or "",
                "category": task.get("category") or "", "source": "retained_task_evidence",
                "at": db.iso(db.utcnow()),
            },
        }
        entries.append(entry)
    if not entries:
        return {"accepted": [], "rejected": rejected, "entries": 0, "records": []}
    if dry_run:
        return {"accepted": entries, "rejected": rejected, "entries": len(entries),
                "records": [], "dry_run": True}
    record = _record_for_behavior(task, baseline)
    if not record or not record.get("intel_id"):
        return {"accepted": [], "rejected": rejected + [
            {"reason": "no target-intel record could be reconstructed"}],
            "entries": 0, "records": []}
    existing = list(record.get("input_behavior_evidence") or [])
    by_key = {str(item.get("key")): item for item in existing if isinstance(item, dict)}
    first_seen = {str(item.get("key")): item.get("first_seen") for item in existing
                  if isinstance(item, dict)}
    for entry in entries:
        entry["first_seen"] = first_seen.get(entry["key"]) or entry["provenance"]["at"]
        by_key[entry["key"]] = entry
    merged = list(by_key.values())[-50:]
    summary = {
        "count": len(merged),
        "parameters": sorted({str(item.get("parameter") or "") for item in merged
                              if item.get("parameter")}),
        "methods": sorted({str(item.get("method") or "") for item in merged
                           if item.get("method")}),
        "last_observed": max((str(item.get("provenance", {}).get("at") or "")
                              for item in merged), default=""),
        "vulnerability_claims": sum(1 for item in merged
                                    if item.get("vulnerability_claim") is True),
    }
    db.target_intel().update_one(
        {"intel_id": record["intel_id"]},
        {"$set": {"input_behavior_evidence": merged,
                  "input_behavior_summary": summary,
                  "input_behavior_updated_at": db.iso(db.utcnow())}})
    return {"accepted": entries, "rejected": rejected, "entries": len(entries),
            "records": [{"intel_id": record["intel_id"], "summary": summary}]}


def backfill_input_behavior(program: str | None = None, *,
                            task_ids: Iterable[str] | None = None,
                            limit: int = 500, dry_run: bool = False) -> dict[str, Any]:
    """Reconstruct measured input behavior from retained completed Tasks."""
    query: dict[str, Any] = {
        "status": {"$in": ["completed", "needs_review", "failed"]},
        "category": {"$in": sorted(SECURITY_CATEGORIES |
                                   {"WATCH_ENRICHMENT", "WATCH_DISCOVERY",
                                    "WATCH_INVESTIGATION"})},
        "test_mode": {"$ne": True},
        "lab_context": {"$exists": False},
        "result.evidence.0": {"$exists": True},
    }
    if program:
        query["program_name"] = program
    if task_ids:
        query["task_id"] = {"$in": list(task_ids)}
    tasks_seen = 0
    entries = 0
    records: dict[str, dict[str, Any]] = {}
    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for task in db.tasks().find(query, {"_id": 0}).sort("finished_at", -1).limit(
            max(1, int(limit))):
        tasks_seen += 1
        outcome = record_input_behavior(task, dry_run=dry_run)
        entries += int(outcome.get("entries") or 0)
        accepted.extend(outcome.get("accepted") or [])
        rejected.extend(outcome.get("rejected") or [])
        for row in outcome.get("records") or []:
            records[str(row.get("intel_id"))] = row
    return {"program": program or "all", "tasks_seen": tasks_seen,
            "entries_recovered": entries, "records_updated": len(records),
            "records": list(records.values()), "accepted": accepted,
            "rejected": rejected[:100], "dry_run": bool(dry_run)}


def attach(item: dict[str, Any], *, program: str, info: dict[str, Any],
           changes: int, prior_tasks: list[dict[str, Any]] | None,
           behavior: dict[str, Any] | None,
           session_ready: bool, two_accounts: bool,
           resource_ready: bool = False,
           params: Iterable[str] | None = None,
           body_params: Iterable[str] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    record = from_endpoint(item, program=program, http_doc=info,
                           changes=changes, prior_tasks=prior_tasks,
                           behavior=behavior, params_override=params,
                           body_params_override=body_params)
    scored = score(record, item.get("category") or "", session_ready=session_ready,
                   two_accounts=two_accounts, resource_ready=resource_ready)
    gate = quality_gate(record, item, session_ready=session_ready,
                        two_accounts=two_accounts, resource_ready=resource_ready)
    item = dict(item)
    item["legacy_priority"] = item.get("priority")
    item["priority"] = scored["score"]
    item["priority_components"] = scored["components"]
    item["priority_weights"] = scored["weights"]
    item["intel"] = record
    item["intel_confidence"] = record.get("confidence_score")
    item["quality_gate"] = gate
    item["auth_level"] = gate.get("auth_level")
    item["resource_ready"] = bool(resource_ready)
    item["discovery_required"] = not gate["ok"]
    return item, record


def persist_deferred_candidates(items: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Persist auth-ready hypotheses without creating blocked hunt tasks.

    The state lives beside the existing Target Intelligence record.  Repeated
    scheduler scans update the same candidate field and therefore cannot grow
    an unbounded blocked-task queue.
    """
    operations = []
    seen: set[str] = set()
    for item in items:
        record = item.get("intel") if isinstance(item.get("intel"), dict) else {}
        intel_id = record.get("intel_id")
        if not intel_id:
            continue
        candidate = str(item.get("candidate_id") or hypotheses.candidate_id(item))
        if candidate in seen:
            continue
        seen.add(candidate)
        gate = item.get("quality_gate") if isinstance(item.get("quality_gate"), dict) else {}
        state = {
            "candidate_id": candidate,
            "category": str(item.get("category") or ""),
            "status": "deferred_auth",
            "gate_action": gate.get("action") or "defer_auth",
            "gate_missing": list(gate.get("missing") or []),
            "evidence_fingerprint": hypotheses.evidence_fingerprint(item),
            "method": record.get("method") or "GET",
            "observed_parameters": list(record.get("observed_parameters") or []),
            "observation_level": record.get("observation_level"),
            "last_observed": record.get("last_observed"),
            "requires_auth": True,
            "auth_level": item.get("auth_level") or gate.get("auth_level"),
            "resource_ready": bool(item.get("resource_ready") or
                                   gate.get("resource_ready")),
            "auth_account": item.get("auth_account") or "",
            "task_id": None,
        }
        insert = dict(record)
        insert.setdefault("first_seen", record.get("updated_at") or _now())
        operations.append(UpdateOne(
            {"intel_id": intel_id},
            {"$setOnInsert": insert,
             "$set": {f"candidate_states.{candidate}": state}},
            upsert=True))
    if not operations:
        return {"seen": 0, "matched": 0, "modified": 0, "upserted": 0}
    result = db.target_intel().bulk_write(operations, ordered=False)
    return {"seen": len(seen), "matched": int(result.matched_count),
            "modified": int(result.modified_count),
            "upserted": int(result.upserted_count)}


def mark_candidate_task(item: dict[str, Any], task_id: str) -> None:
    """Link a previously deferred candidate to the task actually created."""
    record = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    intel_id = record.get("intel_id")
    if not intel_id:
        return
    candidate = str(item.get("candidate_id") or hypotheses.candidate_id(item))
    prefix = f"candidate_states.{candidate}"
    db.target_intel().update_one(
        {"intel_id": intel_id, prefix: {"$exists": True}},
        {"$set": {f"{prefix}.status": "task_created",
                  f"{prefix}.task_id": task_id,
                  f"{prefix}.released_at": _now()}})


def upsert(record: dict[str, Any]) -> None:
    if not record.get("intel_id"):
        return
    existing = db.target_intel().find_one(
        {"intel_id": record["intel_id"]},
        {"observation_level": 1, "observed_status": 1, "content_type": 1,
         "observed_parameters": 1, "known_functionality": 1,
         "observed_object_ids": 1, "final_status": 1, "endpoint_valid": 1,
         "waf_blocked": 1,
         "confidence_score": 1, "supporting_evidence": 1, "evidence_path": 1,
         "semantic_oracle": 1, "semantic_oracle_evidence": 1,
         "semantic_oracle_at": 1, "baseline_observation": 1,
         "latest_probe": 1, "access_observation": 1, "latest_observation": 1,
         "observed_body_parameters": 1, "request_body_template": 1,
         "request_content_type": 1, "request_provenance": 1,
         "input_processing_evidence": 1, "observed_network_inputs": 1})
    observation = record.get("observation")
    if observation:
        # Never allow a security payload to redefine the known-good endpoint.
        for key in ("baseline_observation", "latest_probe", "access_observation"):
            if existing and existing.get(key):
                record[key] = existing[key]
        record["latest_observation"] = observation
        role = observation["role"]
        if role == "security_probe":
            record["latest_probe"] = observation
        if (role == "baseline" and observation.get("evidence_path") and
                observation.get("endpoint_valid") and
                200 <= (observation.get("final_status") or 0) < 400):
            previous = record.get("baseline_observation") or {}
            if str(observation["at"]) >= str(previous.get("at") or ""):
                record["baseline_observation"] = observation
        if (observation.get("evidence_path") and observation.get("final_status") in (401, 403, 429)
                or observation.get("waf_blocked") and observation.get("evidence_path")):
            previous = record.get("access_observation") or {}
            if str(observation["at"]) >= str(previous.get("at") or ""):
                record["access_observation"] = observation
        selected = effective_observation(record)
        record.update(selected)
        if role == "security_probe" and not record.get("baseline_observation"):
            record["observation_level"] = "probe_only"
    if existing and existing.get("observation_level") == "http_verified" \
            and record.get("observation_level") != "http_verified":
        # Never downgrade a live browser/HTTP observation back to recon data.
        for key in ("observed_status", "content_type", "observed_parameters",
                    "known_functionality", "observed_object_ids", "final_status",
                    "endpoint_valid", "waf_blocked", "confidence_score",
                    "supporting_evidence", "evidence_path", "semantic_oracle",
                    "semantic_oracle_evidence", "semantic_oracle_at",
                    "observed_body_parameters", "request_body_template",
                    "request_content_type", "request_provenance",
                    "input_processing_evidence", "observed_network_inputs"):
            if existing.get(key) not in (None, "", []):
                record[key] = existing[key]
        record["observation_level"] = "http_verified"
    db.target_intel().update_one(
        {"intel_id": record["intel_id"]},
        {"$set": record,
         "$setOnInsert": {"first_seen": record.get("updated_at") or _now()}},
        upsert=True)


def get(program: str, host: str, endpoint: str, method: str | None = None) -> dict[str, Any] | None:
    query = {"program": program, "host": (host or "").lower(),
             "normalized_endpoint": coverage.normalize_path(endpoint)}
    if method:
        query["method"] = str(method).upper()
        return db.target_intel().find_one(query, {"_id": 0})
    # An agent asking for a path without a method needs the most useful
    # observation, not an arbitrary GET (which may be a 405 shell while the
    # real POST observation carries the body schema).
    rows = list(db.target_intel().find(query, {"_id": 0}).limit(20))
    if not rows:
        return None
    rows.sort(key=lambda row: (
        1 if row.get("observed_body_parameters") else 0,
        1 if row.get("request_body_template") else 0,
        1 if str(row.get("method") or "").upper() != "GET" else 0,
        1 if row.get("observation_level") == "http_verified" else 0,
        str(row.get("updated_at") or ""),
    ), reverse=True)
    return rows[0]


def snapshot(program: str) -> dict[tuple[str, str], dict[str, Any]]:
    """Latest behavior record per host/path for cheap in-memory merging."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for row in db.target_intel().find(
            {"program": program, "$and": [
                {"$or": [
                    {"observation_level": "http_verified"},
                    {"discovery_source": {"$in": ["openbot.browser", "http.observe"]}},
                ]},
                # A 400 error page built from a Watch row is not a live input
                # surface just because the row once had a status attached.
                # Real HTTP observations keep their full auth/WAF semantics.
                {"$or": [
                    {"discovery_source": {"$in": ["openbot.browser", "http.observe"]}},
                    {"final_status": {"$gte": 200, "$lt": 400}},
                ]},
            ]},
            {"_id": 0}).sort("updated_at", 1):
        out[(row.get("host") or "", row.get("normalized_endpoint") or "/")] = row
    return out


def build_program(program: str, limit: int = 5000, offset: int = 0) -> dict[str, Any]:
    """Persist intelligence records for the top recon endpoints of a program."""
    http = {}
    for doc in db.watch()["http"].find({"program_name": program},
                                       {"subdomain": 1, "tech": 1, "title": 1,
                                        "url": 1, "status_code": 1, "headers": 1,
                                        "last_update": 1}):
        http[(doc.get("subdomain") or "").lower()] = doc
    changes: dict[str, int] = {}
    try:
        for row in db.watch()["change_event"].aggregate([
                {"$match": {"program_name": program, "created_at": {
                    "$gte": _now().replace(tzinfo=None) - timedelta(days=14)}}},
                {"$group": {"_id": "$subdomain", "n": {"$sum": 1}}},
                {"$limit": 5000}]):
            changes[row["_id"]] = min(4, row["n"])
    except Exception:
        pass
    prior: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in db.tasks().find({"program_name": program}, {
            "task_id": 1, "asset": 1, "endpoint": 1, "category": 1,
            "status": 1, "evidence_criterion": 1, "result.conclusion": 1,
            "result.test_validity": 1, "result.validation_outcome": 1,
            "target_intel.evidence_fingerprint": 1,
            "finished_at": 1, "created_at": 1}):
        key = ((row.get("asset") or "").lower(),
               coverage.normalize_path(row.get("endpoint") or "/"),
               row.get("category") or "")
        prior.setdefault(key, []).append({
            "task_id": row.get("task_id"), "category": row.get("category"),
            "status": row.get("status"), "tested":
                row.get("evidence_criterion") == coverage.TESTED_WITH_EVIDENCE,
            "criterion": row.get("evidence_criterion"),
            "conclusion": (row.get("result") or {}).get("conclusion"),
            "coverage_eligible": ((row.get("result") or {}).get("test_validity") or {}).get("coverage_eligible"),
            "coverage_outcome": ((row.get("result") or {}).get("test_validity") or {}).get("coverage_outcome"),
            "test_validity": ((row.get("result") or {}).get("test_validity") or {}).get("status"),
            "evidence_revision": ((row.get("target_intel") or {}).get("evidence_fingerprint") or ""),
            "finished_at": row.get("finished_at"), "created_at": row.get("created_at")})
    written = 0
    # Persist intelligence for observed-input and object surfaces first; the
    # rest of the crawl corpus is not a testable target by itself.
    cursor = db.watch()["endpoints"].find(
        {"program_name": program, "$or": [
            {"params_from_crawl": {"$exists": True, "$ne": []}},
            {"path": {"$regex": r"\{id\}|/[0-9]{2,}(/|$)"}}]},
        {"_id": 0}).sort("hit_count", -1).skip(max(0, offset)).limit(max(1, limit))
    for ep in cursor:
        host = (ep.get("subdomain") or "").lower()
        path = ep.get("path") or "/"
        if _noise_path(path):
            continue
        norm = coverage.normalize_path(path)
        # Prior tests are keyed by (host, path, category); a single endpoint can
        # have results under several specialist categories.
        prior_rows = [row for (h, p, _category), rows in prior.items()
                      if h == host and p == norm for row in rows]
        record = from_endpoint(ep, program=program, http_doc=http.get(host),
                               changes=changes.get(host, 0),
                               prior_tasks=prior_rows,
                               source="watch.endpoints",
                               params_override=_observed_params(ep))
        upsert(record)
        written += 1
    return {"program": program, "written": written, "offset": offset}


def stats(program: str | None = None) -> dict[str, Any]:
    query = {"program": program} if program else {}
    total = db.target_intel().count_documents(query)
    by_source: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    high = 0
    with_input_behavior = 0
    input_behavior_entries = 0
    for row in db.target_intel().find(query, {"discovery_source": 1, "url_kind": 1,
                                               "confidence_score": 1,
                                               "input_behavior_evidence": 1}):
        source = row.get("discovery_source") or "unknown"
        kind = row.get("url_kind") or "unknown"
        by_source[source] = by_source.get(source, 0) + 1
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if float(row.get("confidence_score") or 0) >= 0.7:
            high += 1
        behaviors = row.get("input_behavior_evidence") or []
        if behaviors:
            with_input_behavior += 1
            input_behavior_entries += len(behaviors)
    return {"program": program or "all", "total": total, "high_confidence": high,
            "with_input_behavior_evidence": with_input_behavior,
            "input_behavior_entries": input_behavior_entries,
            "by_source": by_source, "by_kind": by_kind}


def _body_parameter_names(body: str, content_type: str = "") -> list[str]:
    """JSON/form body keys from a real observed request body."""
    return [str(key) for key in request_body_values(body, content_type)
            if str(key).strip()][:80]


def _response_structure(response_body: str, content_type: str = "") -> tuple[list[str], list[str]]:
    """Extract bounded field names and object identifiers from a JSON response.

    This is evidence for a later hypothesis (for example an observed object
    class), not a vulnerability claim.  Values are capped and redacted by the
    normal evidence path; only short identifiers are retained.
    """
    if "json" not in str(content_type or "").lower():
        return [], []
    try:
        payload = json.loads(response_body)
    except (ValueError, TypeError):
        return [], []
    rows = payload if isinstance(payload, list) else (
        payload.get("data") if isinstance(payload, dict) and
        isinstance(payload.get("data"), list) else [payload])
    rows = [row for row in rows if isinstance(row, dict)][:20]
    fields: list[str] = []
    ids: list[str] = []
    for row in rows:
        for key in row.keys():
            name = str(key)
            if name not in fields and len(name) <= 60:
                fields.append(name)
        for key in ("id", "uuid", "guid", "owner_id", "user_id", "account_id",
                    "project_id", "invoice_id", "order_id", "customer_id"):
            value = row.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                text = str(value).strip()
                if len(text) <= 64 and text not in ids:
                    ids.append(text)
    return fields[:60], ids[:20]


def record_http_observation(program: str, host: str, url: str, *,
                             method: str = "GET", status: int | None = None,
                             content_type: str = "", title: str = "",
                             location: str = "", source: str = "http.observe",
                             evidence_path: str = "",
                             final_status: int | None = None,
                             final_url: str = "",
                             endpoint_valid: bool | None = None,
                             waf_blocked: bool | None = None,
                             body: str = "",
                             request_content_type: str = "",
                             response_body: str = "",
                             request_evidence_path: str = "",
                             response_evidence_path: str = "",
                             body_parameters: Iterable[str] | None = None,
                             role: str = "discovery", task_id: str = "",
                             observed_at=None, blocking: dict | None = None,
                             authentication_required: bool | None = None) -> dict[str, Any]:
    from .evidence import ROLES
    if role not in ROLES:
        raise ValueError("invalid observation role")
    parsed = urlparse(url if "://" in url else f"https://{url}")
    params = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    body_params = list(body_parameters or _body_parameter_names(body, request_content_type))
    final_status = final_status if final_status is not None else status
    if endpoint_valid is None:
        endpoint_valid = final_status not in (404, 410)
    record = build_record(
        program=program, host=host, endpoint=url, method=method,
        last_observed=observed_at,
        discovery_source=source, observed_status=status,
        content_type=content_type, observed_parameters=params, title=title,
        observed_body_parameters=body_params,
        authentication_required=(authentication_required if
                                 authentication_required is not None else
                                 (final_status == 401 or
                                  (final_status == 403 and not waf_blocked))
                                 if final_status else None),
        supporting_evidence=[f"{method} {url}", f"status={status}",
                             *([f"final_status={final_status}"] if final_status != status else []),
                             *([f"final_url={final_url[:160]}"] if final_url else []),
                             *([f"location={location[:120]}"] if location else []),
                             *([f"content_type={content_type}"] if content_type else [])],
        url_kind="observed", confidence_score=0.88 if endpoint_valid else 0.20,
        http_verified=True, final_status=final_status,
        endpoint_valid=endpoint_valid, waf_blocked=waf_blocked)
    attach_request_metadata(
        record, body=body, request_content_type=request_content_type,
        response_body=response_body,
        request_evidence=[request_evidence_path or evidence_path],
        response_evidence=[response_evidence_path or evidence_path], role=role)
    # A GET/HEAD observation must not erase a previously captured JSON body
    # schema/template.  Preserve the body inputs unless the new request brings
    # its own body.
    previous = db.target_intel().find_one({"intel_id": record.get("intel_id")}, {"_id": 0})
    if previous:
        if not body_params:
            record["observed_body_parameters"] = list(
                previous.get("observed_body_parameters") or [])
        for key in ("request_body_template", "request_body_schema", "request_content_type",
                    "request_provenance", "input_processing_evidence", "observed_network_inputs"):
            if (not body or role == "security_probe") and previous.get(key):
                record[key] = previous[key]
        if previous.get("observed_object_ids") and not record.get("observed_object_ids"):
            record["observed_object_ids"] = list(previous["observed_object_ids"])
    response_fields, response_ids = _response_structure(response_body, content_type)
    if response_fields:
        record["observed_response_fields"] = response_fields
    if response_ids:
        record["observed_object_ids"] = list(dict.fromkeys(
            list(record.get("observed_object_ids") or []) + response_ids))[:20]
    from . import evidence as _evidence
    failure = _evidence.prerequisite_failure({"status": final_status, "response_body": response_body})
    record["prerequisite_failure"] = failure
    if "auth" in failure:
        record["authentication_required"] = True
    if (role != "security_probe" and body_params and status == 200 and not failure and
            "json" in (content_type or "").lower()):
        # A successful POST with a concrete JSON body and JSON response is a
        # real application-response oracle, not a static shell.
        record["semantic_oracle"] = True
        record["semantic_oracle_at"] = db.iso(db.utcnow())
        record["semantic_oracle_evidence"] = [evidence_path] if evidence_path else []
        record["semantic_oracle_reason"] = (
            "observed JSON application response for a POST body with concrete inputs")
    shell_text = (response_body or "").lower()
    if (role != "security_probe" and status == 200
            and "html" in (content_type or "").lower()
            and any(marker in shell_text for marker in _CLIENT_SHELL_MARKERS)):
        # A client-side shell returns no server-side result for the observed
        # input.  Treating it as a semantic oracle lets type/redirect probes
        # pass the Injection gate and consume Hunter capacity without reaching
        # application processing.
        record["semantic_oracle"] = False
        record["semantic_oracle_at"] = db.iso(db.utcnow())
        record["semantic_oracle_evidence"] = [evidence_path] if evidence_path else []
        record["semantic_oracle_reason"] = (
            "client-side application shell; no server-side result observed")
        record["supporting_evidence"].append("client_side_shell=true")
    if evidence_path:
        record["evidence_path"] = evidence_path
    record["observed_network_inputs"] = observed_network_inputs(record)
    record["observation"] = {
        **{key: record.get(key) for key in ("observed_status", "final_status", "content_type",
            "endpoint_valid", "waf_blocked", "authentication_required")},
        "role": role, "at": observed_at or _now(), "evidence_path": evidence_path,
        "provenance": source, "task_id": task_id, "method": method.upper(), "url": url,
        "request_body_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "blocking": blocking or {},
    }
    upsert(record)
    # Target-agnostic yield tracking: did this observation expose a testable
    # signal (an input param, object id or semantic oracle)? A template that is
    # observed repeatedly across hosts and never yields is suppressed by scoring
    # (template_yield). Behavioral only — no host/program is special-cased.
    try:
        from . import template_yield as _ty
        _yielded = bool(record.get("observed_parameters") or
                        record.get("observed_body_parameters") or
                        record.get("observed_object_ids") or
                        record.get("semantic_oracle"))
        _ty.record(program, record.get("normalized_endpoint") or url, yielded=_yielded)
    except Exception:
        pass
    # Program-agnostic ownership correlation. Fires only for a task-bound
    # AUTHENTICATED observation carrying a JSON body (the broker
    # authenticated-HTTP route calls this with authentication_required=True and
    # the task's auth_account), so owned resources are established for IDOR/BOLA
    # on ANY program, not just Dell. Cheap-gated on a JSON-shaped body; never
    # fails the observation record.
    if response_body and task_id and str(response_body).lstrip()[:1] in ("{", "["):
        try:
            _task = db.tasks().find_one(
                {"task_id": task_id}, {"_id": 0, "auth_account": 1}) or {}
            _acct = _task.get("auth_account")
            if _acct:
                from . import ownership_correlation, auth as _auth
                _doc = (_auth.resolve_identity(host, _acct) or {}).get("doc") or {}
                _markers = [str(_doc.get(_k)) for _k in
                            ("identity_marker", "username", "email", "login")
                            if _doc.get(_k)]
                ownership_correlation.correlate_and_record(
                    program=program, target=host, account=_acct, url=url,
                    method=method,
                    status=(final_status if final_status is not None else status),
                    body=response_body, content_type=content_type,
                    identity_markers=_markers, session_key=task_id)
        except Exception:
            pass
    return record


def ingest_investigation(task: dict, details: dict, paths: Iterable[str]) -> dict:
    """Convert cited transport observations into ordinary Intel/research input.

    Surface declarations are pointers, never proof. All methods, input values,
    bodies and responses below come from the original exchanges. No traffic,
    task dispatch or authentication is performed by this conversion.
    """
    from . import evidence, hypotheses
    program, host = task.get("program_name") or "", task.get("asset") or ""
    result = {"accepted": [], "rejected": [], "hypotheses": []}
    surfaces = details.get("discovered_surfaces") or []
    if not isinstance(surfaces, list):
        result["rejected"].append({"reason": "discovered_surfaces must be an array"})
        return result
    for surface in surfaces[:20]:
        if not isinstance(surface, dict):
            continue
        url = str(surface.get("url") or surface.get("endpoint") or "")
        method = str(surface.get("method") or "GET").upper()
        refs = surface.get("evidence") or surface.get("evidence_references") or []
        if isinstance(refs, str):
            refs = [refs]
        refs = list(dict.fromkeys(list(paths) + list(refs)))
        rows = evidence.exchanges(refs)
        matching = [row for row in rows if row["url"] == url and row["method"] == method
                    and row.get("role") != "security_probe"]
        if urlparse(url).hostname != host or not auth.host_in_program_scope(program, host) or not matching:
            result["rejected"].append({"url": url, "method": method,
                                       "reason": "no matching in-scope original observation"})
            continue
        row = matching[-1]
        source_time = row.get("at")
        if isinstance(source_time, str) and source_time:
            from datetime import datetime
            try:
                source_time = datetime.fromisoformat(source_time.replace("Z", "+00:00"))
            except ValueError:
                source_time = None
        if not source_time:
            original = db.db()["http_observations"].find_one({"evidence_path": row["evidence_path"]}) or {}
            source_time = original.get("at")
        if not source_time:
            result["rejected"].append({"url": url, "method": method,
                                       "reason": "original observation time unavailable; do not fabricate freshness"})
            continue
        headers = _headers(row.get("headers"))
        record = record_http_observation(
            program, host, url, method=method, status=row["status"],
            content_type=headers.get("content-type") or headers.get("Content-Type") or "",
            evidence_path=row["evidence_path"], body=row.get("request_body") or "",
            request_content_type=row.get("request_content_type") or surface.get("request_content_type") or "",
            response_body=row.get("response_body") or "", role="discovery",
            task_id=row.get("task_id") or task["task_id"], observed_at=source_time)
        context = {"source_task_id": task["task_id"], "evidence": [row["evidence_path"]],
                   "exchange_id": row["exchange_id"], "response_status": row["status"],
                   "session_requirements": surface.get("session_requirements") or {},
                   "workflow": str(surface.get("workflow") or "")[:2000],
                   "resource_identifiers": record.get("observed_object_ids") or [],
                   "original_task_id": row.get("task_id") or ""}
        record["investigation_context"] = context
        if surface.get("authentication_required") is True:
            record["authentication_required"] = True
        upsert(record)
        result["accepted"].append({"intel_id": record["intel_id"], "url": url, "method": method,
                                    "original_evidence": row["evidence_path"]})
        proposals = surface.get("security_hypotheses") or []
        for proposal in proposals[:5] if isinstance(proposals, list) else []:
            if not isinstance(proposal, dict):
                continue
            source_category = str(proposal.get("category") or "").upper()
            # Common vulnerability labels map to the existing specialist;
            # this never maps unrelated behavior (e.g. redirect -> injection).
            from .findings import SPECIALIST_BY_CATEGORY
            category = SPECIALIST_BY_CATEGORY.get(source_category, source_category)
            parameter = str(proposal.get("parameter") or "").lower()
            location = str(proposal.get("location") or "query").lower()
            required = hypotheses.HYPOTHESIS_KEYS + ("baseline_plan", "validation_criteria")
            if (category not in hypotheses.SECURITY_ROLES or
                    not all(str(proposal.get(key) or "").strip() for key in required) or
                    (location, parameter) not in evidence.inputs(row)):
                result["rejected"].append({"url": url, "category": category,
                                           "reason": "hypothesis/oracle incomplete or input absent from original request"})
                continue
            key = hashlib.sha256(json.dumps([task["task_id"], url, method, category,
                                              location, parameter, proposal.get("behavior")], sort_keys=True).encode()).hexdigest()
            ownership_context = {}
            if proposal.get("security_boundary"):
                ownership_context["security_boundary"] = config.redact(str(proposal["security_boundary"]))[:300]
            if proposal.get("behavior_revision"):
                revision_refs = proposal.get("behavior_revision_evidence") or []
                revision_rows = evidence.exchanges(revision_refs) if isinstance(revision_refs, list) else []
                revision_rows = [observed for observed in revision_rows if observed["url"] == url
                                 and observed["method"] == method and observed["role"] != "security_probe"]
                changed = any(evidence.inputs(a) == evidence.inputs(b) and
                              (a["status"], a.get("body_sha256") or a.get("response_body")) !=
                              (b["status"], b.get("body_sha256") or b.get("response_body"))
                              for a in revision_rows for b in revision_rows)
                if not changed:
                    result["rejected"].append({"url": url, "category": category,
                        "reason": "behavior revision lacks changed original responses for the same baseline input"})
                    continue
                ownership_context.update(behavior_revision=config.redact(str(proposal["behavior_revision"]))[:300],
                                         behavior_revision_evidence=revision_refs)
            if ownership_context:
                key = hashlib.sha256((key + json.dumps(ownership_context, sort_keys=True)).encode()).hexdigest()
            doc = {key: config.redact(str(proposal[key])) for key in required}
            doc.update({"investigation_key": key, "investigation_task_id": task["task_id"],
                        "program": program, "host": host, "endpoint": url, "category": category,
                        "source_category": source_category,
                        "method": method, "test_method": method, "test_location": location,
                        "test_parameter": parameter, "test_behavior": str(proposal.get("behavior") or ""),
                        "params": record.get("observed_request_parameters") or [],
                        "body_params": record.get("observed_body_parameters") or [],
                        "target_intel": record, "evidence_references": [row["evidence_path"]],
                        "title": str(proposal["vulnerability_hypothesis"])[:200],
                        "confidence": 0.7, "created_at": db.utcnow()})
            doc.update(ownership_context)
            doc["metadata"] = ownership_context
            db.research().update_one({"investigation_key": key}, {"$setOnInsert": doc}, upsert=True)
            result["hypotheses"].append({"key": key, "category": category, "parameter": parameter})
    return result


def backfill_response_structure(program: str | None = None, *,
                                limit: int = 500) -> dict[str, Any]:
    """Extract object identifiers/fields from retained JSON response evidence.

    This replays stored evidence only; it sends no target traffic.  It exists so
    an observation made before response-shape extraction can still become a
    qualified hypothesis instead of being lost.
    """
    query: dict[str, Any] = {
        "observation_level": "http_verified",
        "content_type": {"$regex": "json", "$options": "i"},
        "evidence_path": {"$exists": True, "$ne": ""},
        "$or": [{"observed_object_ids": {"$exists": False}},
                {"observed_object_ids": []}],
    }
    if program:
        query["program"] = program
    updated = 0
    scanned = 0
    for record in db.target_intel().find(query, {"_id": 0}).limit(limit):
        scanned += 1
        path = str(record.get("evidence_path") or "")
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")[:400000]
        except OSError:
            continue
        match = re.search(r"(?m)^RESPONSE_BODY_JSON:\s*(.+)$", text)
        if not match:
            continue
        try:
            payload_text = json.loads(match.group(1))
        except (ValueError, TypeError):
            continue
        fields, ids = _response_structure(payload_text,
                                          record.get("content_type") or "application/json")
        if not fields and not ids:
            continue
        db.target_intel().update_one(
            {"intel_id": record.get("intel_id")},
            {"$set": {"observed_response_fields": fields,
                      "observed_object_ids": ids,
                      "structure_backfilled_at": db.iso(),
                      "structure_backfill_source": path}})
        updated += 1
    return {"at": db.iso(), "program": program, "scanned": scanned,
            "updated": updated}


def observed_search_redirect(source: str, destination: str, status: int,
                             content_type: str, title: str) -> bool:
    """A same-origin search rewrite with its real query value preserved.

    This does not accept generic 200 redirects, sign-in, probes/health, or URL
    templates. It recognises the observed query-to-search-path workflow only.
    """
    a,b=urlparse(source),urlparse(destination)
    if (a.scheme not in {'http','https'} or b.scheme!='https' or a.hostname!=b.hostname or
            status!=200 or 'html' not in content_type.lower() or
            not re.search(r'(^|/)search(/|$)',b.path,re.I) or not re.search(r'\bsearch\b',title,re.I)):
        return False
    values=[v.strip() for k,v in parse_qsl(a.query) if k.lower()=='q']
    segments=[unquote(v).strip() for v in b.path.split('/') if v]
    return bool(len(values)==1 and len(values[0])>=3 and not re.search(r'[{}<>]',values[0]) and
                values[0] in segments)


def reclassify_retained(*, program: str | None = None,
                        host: str | None = None, limit: int = 200,
                        apply: bool = False) -> dict[str, Any]:
    """Re-derive a stored block classification from its own retained artifact.

    Sends no request.  A stored ``blocking`` verdict can predate a classifier
    fix, and then it keeps asserting something the retained exchange contradicts
    (the outlet.us.dell.com Akamai denials were stored as
    ``authentication_required=true`` / ``waf_blocked=false``).  Only the fields
    the artifact itself determines are recomputed; observation time, evidence
    path, status and endpoint validity are untouched.
    """
    from . import evidence as _evidence, http_policy
    query: dict[str, Any] = {"observation_level": "http_verified",
                             "evidence_path": {"$exists": True, "$ne": None}}
    if program:
        query["program"] = program
    if host:
        query["host"] = host.lower()
    cursor = db.target_intel().find(query, {"_id": 0})
    cursor = cursor.limit(max(1, limit)) if hasattr(cursor, "limit") else cursor
    rows = list(cursor)[:max(1, limit)]
    changed: list[dict[str, Any]] = []
    examined = 0
    for record in rows:
        paths = [record.get("evidence_path") or ""] + list(
            (record.get("request_provenance") or {}).get("response_evidence") or [])
        exchanges = _evidence.exchanges([p for p in dict.fromkeys(paths) if p])
        if not exchanges:
            continue
        recorded = record.get("observed_status")
        # Re-derive only from the exchange the record actually describes.  An
        # evidence list can hold several artifacts (an older 200 and a newer
        # 403); taking an arbitrary one silently rewrote a 403 as a success.
        row = next((item for item in exchanges
                    if item.get("status") == recorded), None)
        if row is None:
            continue
        if not isinstance(row.get("status"), int):
            continue
        # A truncated excerpt can omit the marker that produced the original
        # verdict (a 16 KB Indeed body hid its Cloudflare challenge), so absence
        # of a marker in a partial body proves nothing.  Only a complete body
        # may overturn a stored classification, and only in the direction the
        # artifact actually supports.
        if row.get("body_complete") is not True:
            continue
        examined += 1
        decision = http_policy.classify(row["status"], row.get("headers"),
                                        row.get("response_body") or "")
        before = record.get("blocking") or {}
        kind_changed = str(before.get("kind") or "") != decision["kind"]
        waf = decision["kind"] == "BLOCKED_WAF"
        auth_denied = decision["kind"] == "AUTH_DENIED"
        # Never strip a stored vendor block just because a re-read of the same
        # artifact did not re-detect the marker.  Only a complete body that
        # positively shows an application response, or a real authentication
        # denial, may replace it.
        if (str(before.get("kind") or "") == "BLOCKED_WAF" and not waf
                and decision["kind"] != "RESPONSE" and not auth_denied):
            continue
        # A vendor block cannot be evidence of an application principal
        # requirement, so a waf verdict must clear that claim; an AUTH_DENIED
        # verdict is the only one that may set it.
        auth_changed = (bool(record.get("authentication_required")) !=
                        (auth_denied or (bool(record.get("authentication_required"))
                                         and not waf)))
        if not kind_changed and not auth_changed:
            continue
        change = {
            "intel_id": record.get("intel_id"), "program": record.get("program"),
            "host": record.get("host"),
            "endpoint": record.get("normalized_endpoint"),
            "status": row["status"],
            "before": {"kind": before.get("kind"),
                       "waf_blocked": record.get("waf_blocked"),
                       "authentication_required": record.get("authentication_required")},
            "after": {"kind": decision["kind"], "vendor": decision["vendor"],
                      "signals": decision["signals"],
                      "waf_blocked": waf,
                      "authentication_required": decision["kind"] == "AUTH_DENIED"},
            "evidence_path": record.get("evidence_path"),
            "at": db.iso(),
        }
        changed.append(change)
        if apply:
            update: dict[str, Any] = {
                "blocking": decision, "waf_blocked": waf,
                "classification_correction": change}
            if waf:
                # An edge denial never proves the application required a
                # principal; drop the inherited claim only when the artifact
                # itself is a vendor block.
                update["authentication_required"] = False
                update["prerequisite_failure"] = "waf_prerequisite_rejected"
            elif decision["kind"] == "AUTH_DENIED":
                update["authentication_required"] = True
            db.target_intel().update_one({"intel_id": record.get("intel_id")},
                                         {"$set": update})
            db.event("", "intel_reclassified", change, actor="validity-audit")
    return {"examined": examined, "changed": len(changed), "apply": bool(apply),
            "changes": changed}


def verified_path_survives_host_cooldown(program: str, host: str,
                                         endpoint: str) -> bool:
    """Return true only for a recent, exact-path healthy HTTP observation."""
    path = coverage.normalize_path(urlparse(endpoint).path or endpoint or "/")
    record = db.target_intel().find_one(
        {"program": program, "host": (host or "").lower(),
         "normalized_endpoint": path, "observation_level": "http_verified"},
        {"_id": 0, "endpoint_valid": 1, "waf_blocked": 1,
         "observed_status": 1, "final_status": 1, "last_observed": 1,
         "updated_at": 1})
    if not record or record.get("endpoint_valid") is False \
            or record.get("waf_blocked") is True:
        return False
    status = record.get("final_status") or record.get("observed_status")
    if status in (403, 406, 404, 410, 429):
        return False
    observed = record.get("last_observed") or record.get("updated_at")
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


def observe_http(program: str, host: str, url: str, *, method: str = "GET",
                 account: str | None = None, wait_ms: int = 1500,
                 ua_profile: str | None = None, compare_ua: bool = False,
                 max_requests: int = 5,
                 capture_excerpt: bool = False, body: str = "",
                 content_type: str = "application/json", role: str = "discovery",
                 task_id: str = "", headers: dict[str, str] | None = None) -> dict[str, Any]:
    """One read-only observation. Authenticated calls go through the Broker."""
    host = (host or "").strip().lower()
    parsed = urlparse(url if "://" in url else f"https://{host}")
    if not auth.host_in_program_scope(program, host):
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "host outside program scope"}
    if (parsed.hostname or '').lower() != host:
        return {"ok": False, "result": "OUT_OF_SCOPE", "reason": "URL host does not match --host"}
    transport_block = coverage.host_transport_blocked(program, host)
    if transport_block:
        return {"ok": False, "result": "NOT_SENT",
                "reason": "active_transport_cooldown",
                "detail": transport_block.get("reason") or "",
                "cooldown_until": transport_block.get("until"),
                "request_count": 0}
    from . import lab_scope
    request_guard = None
    request_headers = dict(headers or {})
    response_hook = None
    if lab_scope.enabled():
        problem = lab_scope.url_problem(url, task_id=task_id, program=program)
        if problem:
            return {"ok": False, "result": "OUT_OF_SCOPE", "reason": problem,
                    "request_count": 0}
        if account:
            return {"ok": False, "result": "OUT_OF_SCOPE",
                    "reason": "production Broker accounts are disabled in the lab context",
                    "request_count": 0}
        sensitive_headers = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
        if any(key.lower() in sensitive_headers for key in request_headers):
            return {"ok": False, "result": "TOOL_ERROR",
                    "reason": "lab credentials are managed in the task-local session"}
        def request_guard(current_url: str) -> str | None:
            issue = lab_scope.url_problem(current_url, task_id=task_id, program=program)
            if issue:
                return issue
            return None if lab_scope.reserve(task_id) else "lab request budget exhausted"
        body = lab_scope.expand_identity_placeholders(task_id, body)
        request_headers = {**lab_scope.request_session_headers(task_id), **request_headers}
        response_hook = lambda response_headers, response_body: \
            lab_scope.capture_response_session(task_id, response_headers, response_body)
    elif request_headers or method.upper() in {"PUT", "PATCH"}:
        return {"ok": False, "result": "TOOL_ERROR",
                "reason": "custom headers and write methods are available only in the isolated lab"}
    cooldown = coverage.host_blocked(program,host)
    if cooldown and str(cooldown.get('outcome') or '') in {'waf_block','access_denied'}:
        # A clean SOCKS5 egress bypasses the reputation/IP WAF for this host, so
        # the datacenter-IP WAF cooldown does not apply here; observe() routes
        # the request through that proxy instead. Rate-limit cooldowns are
        # per-target (not IP-based) and must still hold, so only waf_block /
        # access_denied outcomes are cleared, and only when the host is actually
        # proxy-routed.
        from . import http_policy as _hp
        try:
            if _hp._waf_egress_proxies(host):
                cooldown = None
        except Exception:
            pass
    if cooldown and not verified_path_survives_host_cooldown(program, host, url):
        return {'ok':False,'result':'NOT_SENT','reason':'active_host_cooldown',
                'cooldown_until':cooldown.get('until'),'request_count':0}
    if account:
        if method.upper() != "GET" or body or role != "discovery":
            return {"ok": False, "result": "TOOL_ERROR", "request_count": 0,
                    "reason": "authenticated Browser observation cannot silently replay an HTTP method/body; "
                              "use bb auth request with this Task ID, exact method/body and existing Broker session"}
        if compare_ua or ua_profile:
            return {"ok": False, "result": "TOOL_ERROR", "reason": "authenticated browser uses its existing context UA"}
        if not auth.session_active(
                (auth.resolve_identity(host, account) or {}).get("origin") or host,
                account):
            return {"ok": False, "result": "BLOCKED_AUTH", "reason": "no active session"}
        rendered = auth.broker_call("/v1/browser", "POST", {
            "target": host, "account": account, "url": url,
            "wait_ms": max(0, min(int(wait_ms), 15000)), "script": None}, timeout=120)
        if rendered.get("error") or rendered.get("http_status"):
            return {"ok": False, "result": "TOOL_ERROR",
                    "reason": str(rendered.get("detail") or rendered.get("error"))[:500]}
        records = record_browser_result(program, host, rendered, account=account)
        return {"ok": True, "result": "OBSERVED", "records": len(records),
                "behavior": {key: rendered.get(key) for key in
                             ("final_url", "title", "request_count", "api_request_count")}}
    from . import http_policy
    from .evidence import ROLES
    if role not in ROLES:
        raise ValueError("invalid observation role")
    target_url = url if "://" in url else f"https://{url}"
    request_content_type = content_type
    result = http_policy.observe(
        target_url, method=method, profile=ua_profile or config.get('BUGHUNT_HTTP_UA_PROFILE'),
        compare=compare_ua, max_requests=max_requests,
        # Successful observed form/JSON exchanges need bounded response
        # material too; otherwise their processing evidence disappears on the
        # default path. Transport, request budget and stop policy stay intact.
        capture_excerpt=bool(capture_excerpt or body),
        body=body, content_type=content_type,
        allowed=lambda target: auth.host_in_program_scope(program, target),
        request_guard=request_guard, request_headers=request_headers,
        response_hook=response_hook, task_id=task_id)
    config.ensure_dirs()
    path = (config.REPORTS / 'evidence' / task_id if lab_scope.enabled()
            else config.REPORTS / 'evidence' / 'intel')
    path.mkdir(parents=True, exist_ok=True)
    evidence = path / f"{db.utcnow():%Y%m%dT%H%M%S%f}-{hashlib.sha1(url.encode()).hexdigest()[:8]}.txt"
    evidence.write_text(f"OBSERVATION_ROLE: {role}\nTASK_ID: {task_id}\n" +
                        http_policy.evidence_text(result), encoding='utf-8')
    evidence.chmod(0o640)
    # Append-only telemetry keeps UA/status/attempt counts after target_intel
    # advances to the next observation. No cookies or raw bodies are stored.
    db.db()['http_observations'].insert_one({
        'at':db.utcnow(),'program':program,'host':host,'evidence_path':str(evidence),
        'role':role,'task_id':task_id,
        'request_attempts':result['request_count'],
        'responses_received':sum(bool(x.get('status')) for x in result['exchanges']),
        'comparison_performed':result['comparison_performed'], 'stop_reason':result['stop_reason'],
        'exchanges':[{k:(config.redact(str(v)) if isinstance(v,str) else v)
                      for k,v in x.items() if k not in ('headers','body_excerpt','response_body')}
                     for x in result['exchanges']]})
    exchanges = result['exchanges']
    responses = [row for row in exchanges if row.get('status')]
    if not responses or exchanges[-1].get('error'):
        reason_text = str((exchanges[-1].get('error') if exchanges
                           else result.get('stop_reason')) or result.get('stop_reason') or '')
        lowered = reason_text.lower()
        transport_failure = any(marker in lowered for marker in (
            'ssl', 'tls', 'handshake', 'proxyerror', 'proxy error', 'timeout',
            'timed out', 'connection reset', 'connection refused',
            'name or service', 'nodename nor servname', 'temporary failure',
            'unreachable', 'no route to host', 'network is down'))
        if transport_failure:
            coverage.record_transport_failure(
                program, host, reason_text, task_id=task_id,
                hours=6)
        return {'ok':False,'result':'TOOL_ERROR','reason':reason_text,
                'evidence_path':str(evidence), **result}
    first, last = responses[0], responses[-1]
    initial_status, final_status = first['status'], last['status']
    final_url, title = last['url'], last['title']
    content_type = (last['headers'].get('Content-Type') or last['headers'].get('content-type') or '').split(';')[0].lower()
    location = first['headers'].get('Location') or first['headers'].get('location') or ''
    final_path = urlparse(final_url).path or ""
    soft_404 = bool(re.search(r"(^|/)(404|not[-_]?found)([/.?#]|$)", final_path, re.I)
                    or re.search(r"\b404\b|not found", title, re.I))
    endpoint_valid = final_status not in (404, 410) and not soft_404
    diagnosis = last['diagnosis']
    if diagnosis['kind'] == 'NOT_SENT':
        return {**result, 'ok': False, 'result': 'NOT_SENT',
                'reason': 'task_transport_not_admitted', 'evidence_path': str(evidence),
                'request_count': 0, 'status': final_status}
    waf_blocked = diagnosis['kind'] == 'BLOCKED_WAF'
    redirected = coverage.normalize_path(final_url) != coverage.normalize_path(url) or urlparse(final_url).hostname != host
    search_rewrite = redirected and observed_search_redirect(url,final_url,final_status,content_type,title)
    response_body_text = (last.get('response_body') or last.get('body_excerpt') or '')
    application_validation = _application_validation_response(
        final_status, content_type, response_body_text)
    endpoint_valid = endpoint_valid and (not redirected or search_rewrite) and (
        not result['stop_reason'] or application_validation) and final_status not in (404, 410)
    record = record_http_observation(
        program, host, url, method=method, status=initial_status,
        content_type=content_type, title=title, location=location,
        evidence_path=str(evidence), final_status=final_status,
        final_url=final_url, endpoint_valid=endpoint_valid,
        waf_blocked=waf_blocked,
        body=lab_scope.redact_body(body) if lab_scope.enabled() else body,
        request_content_type=request_content_type,
        response_body=response_body_text,
        role=role, task_id=task_id, blocking=diagnosis)
    record['client_observation'] = {key:result[key] for key in ('request_count','comparison_performed','stop_reason')}
    record['canonical_search_redirect'] = bool(search_rewrite)
    record['blocking'] = diagnosis
    if application_validation:
        # The route exists and parsed the request; its typed rejection is an
        # observable input-processing behaviour, not a missing endpoint.
        record['application_validation_response'] = True
        record['known_functionality'] = "Application API input validation surface"
    if diagnosis['kind'] == 'AUTH_DENIED': record['authentication_required'] = True
    upsert(record)
    # Any completed HTTP exchange proves the transport recovered, even if the
    # application/WAF denied the request.
    coverage.clear_transport_failure(program, host)
    if waf_blocked or diagnosis['kind'] in ('RATE_LIMITED','ACCESS_DENIED_UNCLASSIFIED'):
        retry_after=last['headers'].get('Retry-After') or last['headers'].get('retry-after') or ''
        try:
            wait_seconds=max(0,int(retry_after))
        except ValueError:
            try:
                from email.utils import parsedate_to_datetime
                wait_seconds=max(0,int((parsedate_to_datetime(retry_after)-db.utcnow()).total_seconds()))
            except (ValueError,TypeError):
                wait_seconds=0
        coverage.record({'program_name':program,'asset':host,'endpoint':url,'category':'WATCH_ENRICHMENT'},
                        tested=False, outcome='waf_block' if waf_blocked else 'rate_limited' if diagnosis['kind']=='RATE_LIMITED' else 'access_denied', retry_after_seconds=wait_seconds)
    if application_validation and not redirected:
        outcome = 'OBSERVED'
    else:
        outcome = diagnosis['kind'] if diagnosis['stop'] else ('INCONCLUSIVE' if result['stop_reason'] else ('REDIRECTED' if redirected else ('OBSERVED' if endpoint_valid else 'ENDPOINT_NOT_FOUND')))
    return {"ok": True, "result": outcome,
            "record": record, "evidence_path": str(evidence),
            "status": initial_status, "final_status": final_status,
            "final_url": final_url, **result}


def record_browser_result(program: str, host: str,
                          rendered: dict[str, Any],
                          account: str = "") -> list[dict[str, Any]]:
    responses = {}
    for item in rendered.get("responses") or []:
        responses[(item.get("method"), item.get("url"))] = item
    # Program-agnostic ownership correlation: when the observation ran under an
    # authenticated account, learn the account's identity markers once so each
    # API response can be checked for a same-object owner field that matches
    # the principal (establishes owned resources for IDOR/BOLA on ANY program,
    # not just Dell). Markers are looked up from the account record.
    identity_markers: list[str] = []
    if account:
        try:
            from . import auth
            doc = (auth.resolve_identity(host, account) or {}).get("doc") or {}
            for _key in ("identity_marker", "username", "email", "login"):
                _val = doc.get(_key)
                if _val:
                    identity_markers.append(str(_val))
        except Exception:
            identity_markers = []
    records = []
    for req in rendered.get("requests") or []:
        url = req.get("url") or ""
        parsed = urlparse(url)
        if parsed.hostname and parsed.hostname.lower() != host.lower():
            if not parsed.hostname.lower().endswith("." + host.lower()):
                continue
        resp = responses.get((req.get("method"), url)) or {}
        status = _status(resp.get("status"))
        record = record_http_observation(
            program, parsed.hostname or host, url,
            method=req.get("method") or "GET", status=status,
            content_type=resp.get("content_type") or "",
            title=rendered.get("title") or "", source="openbot.browser",
            response_body=resp.get("excerpt") or "")
        record["supporting_evidence"].append(
            f"browser_page={rendered.get('final_url')}")
        record["supporting_evidence"].append(
            f"api={bool(req.get('api'))}")
        page_url = str(rendered.get("final_url") or "")
        if page_url and re.search(r"(^|/)(404|not[-_]?found)([/.?#]|$)",
                                  urlparse(page_url).path or "", re.I):
            record["endpoint_valid"] = False
            record["final_status"] = record.get("observed_status")
            record["confidence_score"] = min(
                float(record.get("confidence_score") or 0), 0.25)
        upsert(record)
        records.append(record)
        if account and (req.get("api") or
                        "json" in str(resp.get("content_type") or "").lower()):
            # Ownership correlation must never fail the observation record.
            try:
                from . import ownership_correlation
                ownership_correlation.correlate_and_record(
                    program=program, target=host, account=account,
                    url=url, method=req.get("method") or "GET",
                    status=status, body=resp.get("excerpt") or "",
                    content_type=resp.get("content_type") or "",
                    identity_markers=identity_markers)
            except Exception:
                pass
    return records


def ensure_task_intel(task: dict[str, Any]) -> dict[str, Any]:
    """Attach/refresh the intel gate for an existing queued task.

    Legacy tasks created before the intelligence engine are enriched from
    Watch data once.  If the task still fails the gate, the dispatcher does not
    send it to a specialist.
    """
    from . import tasks

    category = str(task.get("category") or "").upper()
    if category not in SECURITY_CATEGORIES:
        return task
    if (task.get("test_mode") or task.get("created_by") == "test"
            or testmode.is_test_target(task.get("asset") or "",
                                       program=task.get("program_name") or None)):
        update = {"quality_gate": {"ok": True, "missing": [], "action": "hunt",
                                   "reason": "test_mode"},
                  "quality_gate_passed": True, "intel_confidence": 1.0}
        db.tasks().update_one({"task_id": task["task_id"]}, {"$set": update})
        return {**task, **update}
    program = task.get("program_name") or ""
    host = (task.get("asset") or "").strip().lower()
    endpoint = task.get("endpoint") or f"https://{host}/"
    path = coverage.normalize_path(endpoint)
    method = str(task.get("method") or
                 (task.get("target_intel") or {}).get("method") or "GET").upper()
    http_doc = db.watch()["http"].find_one(
        {"program_name": program, "subdomain": host},
        {"subdomain": 1, "title": 1, "url": 1, "status_code": 1, "headers": 1,
         "last_update": 1}) or {}
    prior_rows = []
    for row in db.tasks().find(
            {"program_name": program, "asset": host,
             "category": task.get("category")},
            {"task_id": 1, "category": 1, "endpoint": 1, "status": 1,
             "evidence_criterion": 1, "result.conclusion": 1,
             "finished_at": 1, "created_at": 1}).limit(40):
        if coverage.normalize_path(row.get("endpoint") or "/") != path:
            continue
        prior_rows.append({
            "task_id": row.get("task_id"), "category": row.get("category"),
            "status": row.get("status"),
            "tested": row.get("evidence_criterion") == coverage.TESTED_WITH_EVIDENCE,
            "criterion": row.get("evidence_criterion"),
            "conclusion": (row.get("result") or {}).get("conclusion"),
            "finished_at": row.get("finished_at"), "created_at": row.get("created_at")})
    ep = {"subdomain": host, "path": path, "example_url": endpoint,
          "params_from_crawl": [], "hit_count": 1}
    watch_ep = db.watch()["endpoints"].find_one(
        {"program_name": program, "subdomain": host, "path": path},
        {"params": 1, "params_from_crawl": 1, "params_from_x8": 1,
         "param_records": 1, "hit_count": 1}) or {}
    if watch_ep:
        ep.update({"params": watch_ep.get("params") or [],
                   "params_from_crawl": watch_ep.get("params_from_crawl") or [],
                   "params_from_x8": watch_ep.get("params_from_x8") or [],
                   "param_records": watch_ep.get("param_records") or [],
                   "hit_count": watch_ep.get("hit_count") or 1})
    else:
        ep["params_from_crawl"] = list(task.get("observed_parameters") or [])
    # A prior browser/HTTP observation is stronger than recon; merge it rather
    # than rebuilding a crawl-only record over it. Prefer the task's exact
    # method (POST API), then fall back to any verified record for the path.
    behavior = db.target_intel().find_one(
        {"program": program, "host": host, "normalized_endpoint": path,
         "method": method, "observation_level": "http_verified"},
        {"_id": 0})
    if method == "GET" and (not behavior or
                            (behavior.get("final_status") or behavior.get("observed_status"))
                            in (404, 405)):
        # A GET shell/405 is not the useful record for a POST API that has a
        # verified body observation. Prefer the non-GET record with inputs.
        post = db.target_intel().find_one(
            {"program": program, "host": host, "normalized_endpoint": path,
             "method": {"$ne": "GET"}, "observation_level": "http_verified",
             "observed_body_parameters": {"$exists": True, "$ne": []}},
            {"_id": 0}, sort=[("updated_at", -1)])
        if post:
            behavior = post
            method = str(post.get("method") or method).upper()
    if not behavior:
        behavior = db.target_intel().find_one(
            {"program": program, "host": host, "normalized_endpoint": path,
             "observation_level": "http_verified"}, {"_id": 0})
    ep["method"] = method
    ep["methods"] = [method]
    body_params = list((behavior or {}).get("observed_body_parameters") or [])
    record = from_endpoint(ep, program=program, http_doc=http_doc,
                           prior_tasks=prior_rows, behavior=behavior,
                           params_override=_observed_params(ep),
                           body_params_override=body_params)
    item = dict(task)
    item.setdefault("baseline_plan", (task.get("hypothesis") or {}).get(
        "baseline_plan") or "")
    item.setdefault("validation_criteria", (task.get("hypothesis") or {}).get(
        "validation_criteria") or "")
    if not item["baseline_plan"]:
        from . import hypotheses
        item["baseline_plan"] = hypotheses.BASELINE_PLANS.get(category, "")
    if not item["validation_criteria"]:
        from . import hypotheses
        item["validation_criteria"] = hypotheses.VALIDATION_CRITERIA.get(category, "")
    # Re-check live sessions at dispatch, not at task-creation time.
    active, _origin = live_accounts(program)
    names = {str(row.get("account") or "") for row in active}
    task_account = str(task.get("authenticated_account") or task.get("auth_account") or "")
    session_ready = bool(names) and (not task_account or task_account in names)
    two_accounts = len(names) >= 2
    gate = quality_gate(record, item,
                        session_ready=session_ready,
                        two_accounts=two_accounts)
    update = {
        "method": method,
        "target_intel": record,
        "intel_confidence": record.get("confidence_score"),
        "quality_gate": gate,
        "quality_gate_passed": bool(gate.get("ok")),
        "baseline_plan": item["baseline_plan"],
        "validation_criteria": item["validation_criteria"],
        "updated_at": _now(),
    }
    db.tasks().update_one({"task_id": task["task_id"]}, {"$set": update})
    updated = dict(task)
    updated.update(update)
    return updated


def ensure_single_principal_discovery_task(
        item: dict[str, Any], *, session_ready: bool,
        auth_account: str = "", auth_origin: str = "",
        resource_ready: bool = False) -> str | None:
    """Queue bounded, read-only Level-2 discovery when one session exists.

    This is the alternative to waiting for a second account.  It never sends a
    cross-account request and never creates a finding.  A missing resource is
    an observation to record (``RESOURCE_NOT_OBSERVED``), not a reason to stop
    anonymous hunting.
    """
    if not session_ready:
        return None
    from . import tasks

    gate = item.get("quality_gate") or {}
    category = str(item.get("category") or "").upper()
    program = item.get("program_name") or ""
    host = item.get("subdomain") or item.get("asset") or ""
    endpoint = item.get("endpoint") or ""
    path = item.get("path") or coverage.normalize_path(endpoint)
    if not program or not host or not endpoint:
        return None
    if coverage.host_blocked(program, host):
        return None
    if _noise_path(path):
        return None
    open_query = {
        "category": "WATCH_ENRICHMENT",
        "status": {"$in": ["queued", "assigned", "running"]},
        "metadata.auth_discovery": True,
        "test_mode": {"$ne": True},
    }
    if db.tasks().count_documents(open_query) >= 5:
        return None
    if db.tasks().find_one({**open_query, "asset": host}):
        return None
    role = {
        "WATCH_IDOR_BAC": "WATCH_IDOR_BAC",
        "WATCH_BUSINESS_LOGIC": "WATCH_BUSINESS_LOGIC",
        "WATCH_MASS_ASSIGNMENT": "WATCH_MASS_ASSIGNMENT",
        "WATCH_FILE_UPLOAD": "WATCH_FILE_UPLOAD",
        "WATCH_AUTH_SESSION": "WATCH_AUTH_SESSION",
    }.get(category, "WATCH_PRIORITIZER")
    origin = auth_origin or ""
    brief = (
        "SINGLE-PRINCIPAL AUTHENTICATED DISCOVERY (read-only) — this is not a "
        "cross-account authorization test and it cannot create a finding.\n"
        f"Program: {program}\nHost: {host}\nEndpoint: {endpoint}\n"
        f"Verified session account: {auth_account}\nAuthentication origin: {origin}\n"
        f"Readiness level: SINGLE_PRINCIPAL_READY; resource evidence: "
        f"{'OWNERSHIP_VERIFIED' if resource_ready else 'RESOURCE_NOT_OBSERVED'}\n"
        f"Why it was not dispatched as a hunt: {', '.join(gate.get('missing') or [])}\n\n"
        "Use the existing Broker Playwright-Dell backend (never a new browser, "
        "scanner or cross-account request):\n"
        f"  bb auth browser --target {origin or host} --account {auth_account} "
        f"--url \"{endpoint}\"\n"
        "If the exact endpoint needs one read-only observation first:\n"
        f"  bb intel observe --program {program} --host {host} --url \"{endpoint}\" "
        f"--account {auth_account}\n\n"
        "Allowed: observe authenticated APIs, inspect safe read-only workflows, "
        "extract permitted resource identifiers into protected Vault refs, and "
        "record the actual principal and endpoint provenance. Separate principal "
        "identifiers (for example profileId) from resource identifiers (orders, "
        "quotes, carts, documents). Do NOT treat profileId alone as an owned "
        "resource. Do NOT create orders, carts, addresses or any object. Do NOT "
        "send a request as another account. Do NOT modify data.\n\n"
        "Then inspect the pseudonymous result:\n"
        f"  bb auth resources --program {program} --host {host}\n"
        f"  bb intel show --program {program} --host {host} --path \"{path}\"\n"
        "Report RESOURCE_NOT_OBSERVED honestly when no account-owned object is "
        "present; continue other hunting lanes instead of waiting. If the "
        "session is rejected, report NO_USABLE_SESSION and stop.\n"
        "Finish: bb task result <this-task> --status completed --summary \"...\" "
        "--evidence <observation.evidence_path> --details "
        "'{\"observed_behavior\":\"...\",\"test_coverage\":\"read-only authenticated "
        "discovery\",\"conclusion\":\"DISCOVERY_COMPLETE\",\"confidence\":0.0,"
        "\"resource_state\":\"RESOURCE_NOT_OBSERVED|OWNERSHIP_VERIFIED\"}'"
    )
    task, _made = tasks.create(
        program=program, asset=host, endpoint=endpoint,
        category="WATCH_ENRICHMENT", agent_role=role,
        title=f"Single-principal discovery: {path}",
        brief=brief, priority=45, created_by="intel-readiness",
        parameter="auth_discovery", max_requests=25, timeout_minutes=30,
        metadata={"candidate_id": item.get("candidate_id") or
                  hypotheses.candidate_id(item),
                  "discovery_for": category,
                  "auth_discovery": True,
                  "readiness_level": "SINGLE_PRINCIPAL_READY",
                  "auth_account": auth_account,
                  "auth_origin": origin,
                  "quality_gate": gate})
    return task.get("task_id")


_AUTH_SURFACE_NOISE = re.compile(
    r"(?:^|/)(?:identity|idp|oauth2?|openid-connect|realms|saml2?|sso|login|logout|signin|sign-in|"
    r"register|signup|sign-up|forgotpassword|forgot-password|resetpassword|"
    r"reset-password|changepassword|change-password|otp|mfa|2fa|captcha)"
    r"(?:/|$|\?|\.)", re.I)
_AUTH_SURFACE_WORKFLOW = re.compile(
    r"(?:myaccount|account|profil(?:e|s)?|order|cart|quote|saved|address|payment|"
    r"subscription|entitlement|warranty|invoice|renewal|licen[cs]e|"
    r"download|delivery|supportcase)", re.I)
_BROWSER_REQUEST_RE = re.compile(
    r"^API_REQUEST\s+\d+\s+(GET)\s+(/\S*?)(?:\s+query_names=|\s*$)", re.M)


def _auth_surface_candidates(program: str, origin: str,
                             limit: int = 200) -> list[dict[str, Any]]:
    """Exact, already observed application surfaces for one verified account.

    This deliberately does not invent sibling routes.  It prefers verified
    Target Intel responses (real status/content type) and, second, Watch
    endpoint rows that already carry a concrete path and a high observation
    count.  The Scheduler still performs the read-only observation and the
    Broker still re-checks session, host, method, path and budget.
    """
    origin = str(origin or "").strip().lower()
    if not origin:
        return []
    now = _now()
    candidates: dict[str, dict[str, Any]] = {}
    verified_paths: set[str] = set()

    def add(url: str, *, host: str, path: str, method: str, source: str,
            status: Any, content_type: str, score: int, reason: str,
            evidence: str = "") -> None:
        url = str(url or "").strip()
        if not url.startswith("https://"):
            return
        parsed = urlparse(url)
        if (parsed.hostname or "").lower() != host:
            return
        if _AUTH_SURFACE_NOISE.search(path or ""):
            return
        if _noise_path(path or "/"):
            return
        key = f"{method.upper()} {host}{coverage.normalize_path(path or '/')}"
        if key in candidates:
            return
        candidates[key] = {
            "program": program, "host": host, "url": url,
            "path": coverage.normalize_path(path or "/"),
            "method": method.upper(), "source": source,
            "status": status, "content_type": content_type or "",
            "score": score, "reason": reason, "evidence": evidence,
        }

    # 1) Verified, recent, successful authenticated application responses.
    query = {
        "program": program,
        "host": origin,
        "authentication_required": True,
        "observation_level": "http_verified",
        "endpoint_valid": {"$ne": False},
        "waf_blocked": {"$ne": True},
        "method": {"$in": ["GET", "HEAD"]},
    }
    for record in db.target_intel().find(query, {
            "endpoint": 1, "normalized_endpoint": 1, "method": 1,
            "final_status": 1, "observed_status": 1, "content_type": 1,
            "last_observed": 1, "evidence_path": 1, "observed_parameters": 1,
            "observed_body_parameters": 1, "observed_response_fields": 1,
            "observed_object_ids": 1, "known_functionality": 1,
    }).sort("last_observed", -1).limit(400):
        status = record.get("final_status") or record.get("observed_status")
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            continue
        if not (200 <= status_int < 300):
            continue
        stamp = record.get("last_observed")
        if isinstance(stamp, str):
            try:
                stamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            except ValueError:
                stamp = None
        stamp = _naive(stamp)
        age_hours = None
        if stamp is not None:
            try:
                age_hours = (_naive(now) - stamp).total_seconds() / 3600
                if age_hours > 7 * 24:
                    continue
            except TypeError:
                age_hours = None
        # A response observed in the last day is already fresh.  Re-reading it
        # today spends a Task request without changing the evidence; prefer an
        # unobserved resource surface instead.
        if age_hours is not None and age_hours < 24:
            continue
        path = str(record.get("normalized_endpoint") or
                   urlparse(str(record.get("endpoint") or "")).path or "/")
        verified_paths.add(coverage.normalize_path(path))
        content_type = str(record.get("content_type") or "")
        score = 40
        if "json" in content_type.lower():
            score += 20
        if _AUTH_SURFACE_WORKFLOW.search(path):
            score += 15
        if record.get("observed_response_fields"):
            score += 10
        _obj_params = [str(p).lower() for p in
                       (list(record.get("observed_parameters") or []) +
                        list(record.get("observed_body_parameters") or []))]
        try:
            from .idor_lane import _is_object_ref
            _has_objref_param = any(_is_object_ref(p) for p in _obj_params)
        except Exception:
            _has_objref_param = False
        try:
            from . import ownership_correlation as _oc
            _is_identity_ep = _oc._is_identity_endpoint(path, program)
        except Exception:
            _is_identity_ep = False
        if _has_objref_param:
            # A request carrying an object-reference PARAMETER (certId,
            # accountId, documentId, ...) is the true IDOR/BOLA surface — the
            # identifier an attacker tampers with. Steer the single-principal
            # executor's bounded budget here: observing it records the OWNED
            # object that unblocks the IDOR quality gate.
            score += 30
        elif record.get("observed_object_ids") and not _is_identity_ep:
            # A NON-identity endpoint that returned a concrete object id is a
            # secondary owned-object surface. The identity page (/user/me,
            # /profile) is EXCLUDED on purpose: its object id is the principal's
            # OWN id, not a testable object, so re-observing it never advances
            # IDOR coverage. (A flat observed_object_ids boost wrongly ranked the
            # identity page first.)
            score += 12
        add(str(record.get("endpoint") or ""), host=origin, path=path,
            method=str(record.get("method") or "GET"), source="verified",
            status=status_int, content_type=content_type, score=score,
            reason=("verified authenticated application response "
                    f"{status_int} {content_type or 'unknown content type'}"),
            evidence=str(record.get("evidence_path") or ""))

    # 2) Exact GET requests that a real authenticated browser made during a
    #    retained capture.  These are network observations, not generated
    #    names.  A resource surface (cards/addresses/saved items/orders) that
    #    was requested by the application itself is a better next read than a
    #    guessed sibling route.
    try:
        evidence_root = config.REPORTS / "evidence"
        dirs = sorted((path for path in evidence_root.glob(f"{origin}-*")
                       if path.is_dir()),
                      key=lambda path: path.stat().st_mtime, reverse=True)[:4]
        seen_browser: set[str] = set()
        for directory in dirs:
            files = sorted(directory.glob("*.txt"),
                           key=lambda path: path.stat().st_mtime,
                           reverse=True)[:80]
            for file in files:
                try:
                    text = file.read_text(errors="replace")
                except OSError:
                    continue
                for match in _BROWSER_REQUEST_RE.finditer(text):
                    path = match.group(2).split("?", 1)[0]
                    if not path or "{" in path or "%" in path:
                        continue
                    if path in seen_browser:
                        continue
                    seen_browser.add(path)
                    if not _AUTH_SURFACE_WORKFLOW.search(path):
                        continue
                    if not (API_PATH.search(path) or
                            re.match(r"^/(?:myaccount|buyer/mdcpcf|account|"
                                     r"profile)(?:/|$)", path, re.I)):
                        continue
                    score = 40
                    if re.search(r"(?:saved|orders?|address|payment|cards?|"
                                 r"subscription|entitlement|invoice|quote|"
                                 r"cart|warranty)", path, re.I):
                        score += 20
                    if re.search(r"(?:manifest|nginit|config|loader|locales|"
                                 r"version)(?:/|$)", path, re.I):
                        # App bootstrap/config, not an owned data object.
                        score -= 15
                    add(f"https://{origin}{path}", host=origin, path=path,
                        method="GET", source="browser_request", status=None,
                        content_type="", score=score,
                        reason=("exact GET observed in a retained authenticated "
                                "browser capture; not yet re-verified in a Task"),
                        evidence=str(file))
    except Exception:
        # Evidence discovery is advisory; the remaining candidates still work.
        pass

    # 3) Watch-observed concrete paths in the same authenticated origin.
    #    These are real recon rows, not generated sibling guesses.  They are
    #    ranked below a verified response and are still one bounded GET.
    for row in db.watch()["endpoints"].find(
            {"program_name": program, "subdomain": origin},
            {"path": 1, "example_url": 1, "hit_count": 1}).sort(
                "hit_count", -1).limit(1200):
        path = str(row.get("path") or "/")
        normalized = coverage.normalize_path(path)
        if normalized in verified_paths:
            continue
        if not _AUTH_SURFACE_WORKFLOW.search(path):
            continue
        # Only real application namespaces, never marketing/learn pages that
        # merely contain a workflow word in their slug.
        if not (API_PATH.search(path) or
                re.match(r"^/(?:myaccount|buyer/mdcpcf|account|profile)(?:/|$)",
                         path, re.I)):
            continue
        try:
            hits = int(row.get("hit_count") or 0)
        except (TypeError, ValueError):
            hits = 0
        if hits < 20:
            continue
        score = 25 + min(10, hits // 25)
        if re.search(r"(?:saved|orders?|address|payment|subscription|"
                     r"entitlement|invoice|quote|cart|warranty)", path, re.I):
            score += 20
        if re.search(r"(?:manifest|nginit|config|loader|locales|version)"
                     r"(?:/|$)", path, re.I):
            # A loader/config path is not an owned data object; a real JS
            # loader returned by /ma-saved-items/api/loader was verified and
            # carried no resource identifiers.
            score -= 20
        add(str(row.get("example_url") or f"https://{origin}{path}"),
            host=origin, path=path, method="GET", source="observed_url",
            status=None, content_type="", score=score,
            reason=f"observed Watch endpoint (hit_count={hits}); not yet verified in Task",
            evidence=f"watch.endpoints:{origin}{path}")

    rows = list(candidates.values())
    rows.sort(key=lambda item: (-int(item.get("score") or 0),
                               str(item.get("path") or "")))
    return rows[:limit]


def ensure_authenticated_surface_tasks(limit: int = 1) -> list[dict[str, Any]]:
    """Queue one exact-surface authenticated read-only observation.

    The old authenticated discovery path replayed stale identity/404 guesses
    or used a host-level task whose endpoint Guard pins to ``/``.  This path
    selects a concrete application response that a real account has already
    produced, records the exact method/path, and lets the existing Scheduler
    deliver it to the existing Security Research Agent.  It never guesses a
    route, never sends a write and never creates a finding.
    """
    if db.get_state("paused", False):
        return []
    from . import openbot, readiness, tasks
    if not openbot.role_available("WATCH_SECURITY_RESEARCH"):
        return []
    try:
        max_open = max(1, config.get_int("BUGHUNT_AUTH_SURFACE_MAX_OPEN", 1))
    except (TypeError, ValueError):
        max_open = 1
    open_query = {
        "category": "WATCH_ENRICHMENT",
        "status": {"$in": ["queued", "assigned", "running"]},
        "metadata.auth_surface_discovery": True,
        "test_mode": {"$ne": True},
    }
    if db.tasks().count_documents(open_query) >= max_open:
        return []
    created: list[dict[str, Any]] = []
    for program in db.program_names():
        if len(created) >= limit:
            break
        active, origin = live_accounts(program)
        if not active:
            continue
        account = str(active[0].get("account") or "")
        if not account:
            continue
        try:
            state = readiness.session_readiness(origin, account).get("state")
        except Exception:
            continue
        if state not in {"ACTIVE", "REFRESHABLE"}:
            continue
        for candidate in _auth_surface_candidates(program, origin):
            if len(created) >= limit:
                break
            url = candidate["url"]
            path = candidate["path"]
            cooldown = coverage.host_blocked(program, origin)
            if (cooldown and not verified_path_survives_host_cooldown(
                    program, origin, url)):
                # A WAF/access-denied cooldown is a real stop signal.  Do not
                # manufacture a Task that dispatch would immediately convert
                # into blocked_waf; an exact healthy path may still proceed.
                continue
            prior = db.tasks().find_one({
                "program_name": program,
                "asset": origin,
                "endpoint": url,
                "metadata.auth_surface_discovery": True,
            }, {"_id": 0, "task_id": 1, "status": 1, "created_at": 1})
            if prior:
                stamp = _naive(prior.get("created_at"))
                age_ok = False
                try:
                    age_ok = bool(stamp and (_naive(now := _now()) - stamp) <
                                  timedelta(hours=12))
                except TypeError:
                    age_ok = False
                if prior.get("status") in {"queued", "assigned", "running"} or age_ok:
                    continue
            brief = (
                "AUTHENTICATED APPLICATION SURFACE — bounded read-only discovery.\n"
                "This is not a vulnerability test and cannot create a finding.\n"
                f"Program: {program}\nHost: {origin}\n"
                f"Verified account: {account}\n"
                f"Exact observed surface: {candidate['method']} {url}\n"
                f"Baseline evidence: {candidate['reason']}\n"
                f"Original evidence: {candidate.get('evidence') or 'none'}\n\n"
                "Use only the existing Broker session and the exact method/path above:\n"
                f"  bb auth request --task-id <this-task> --target {origin} "
                f"--account {account} --method {candidate['method']} --url \"{url}\" "
                "--max-bytes 40000 --describe-binding\n"
                "Run the exact returned --prepare command as ONE native exec call, then "
                "the same command without --prepare ONCE. Do not follow redirects, do not "
                "change the path, do not add parameters and do not try a guessed sibling.\n\n"
                "Record from the actual response: status, content-type, whether it is a "
                "real application response or an auth/login/error shell, any object id and "
                "any explicit owner/principal field. The Broker automatically extracts "
                "same-response resource identifiers into pseudonymous refs when the "
                "response is identity-verified JSON.\n"
                "If the response is 404/410, a placeholder resource, a login/auth page, "
                "or an empty SPA shell with no data, report ENDPOINT_NOT_FOUND or "
                "RESOURCE_NOT_OBSERVED and STOP. Do not infer ownership from profileId, "
                "Browser Profile or a pseudonymous principal id. Do not propose a "
                "security hypothesis from a missing/empty object.\n"
                "Finish: bb task result <this-task> --status completed --summary \"...\" "
                "--evidence <observe.evidence_path> --details <json> with "
                "baseline_request, test_request, actual_response, expected_behavior, "
                "observed_behavior, test_coverage, conclusion=DISCOVERY_COMPLETE|"
                "ENDPOINT_NOT_FOUND|RESOURCE_NOT_OBSERVED|BLOCKED_AUTH and confidence."
            )
            task, _made = tasks.create(
                program=program, asset=origin, endpoint=url,
                category="WATCH_ENRICHMENT",
                agent_role="WATCH_SECURITY_RESEARCH",
                title=f"Authenticated surface: {path}",
                brief=brief, priority=47, created_by="auth-surface-discovery",
                parameter="authenticated_surface", max_requests=3,
                timeout_minutes=20, auth_required=True, auth_target=origin,
                auth_account=account, authenticated_account=account,
                quality_gate_passed=True,
                quality_gate={"ok": True, "action": "discovery",
                              "missing": [], "category": "WATCH_ENRICHMENT"},
                target_intel={"method": candidate["method"],
                              "host": origin,
                              "normalized_endpoint": path,
                              "endpoint": url,
                              "observed_status": candidate.get("status"),
                              "content_type": candidate.get("content_type"),
                              "known_functionality": "authenticated application surface"},
                metadata={"discovery_observation": True, "auth_discovery": True,
                          "auth_surface_discovery": True,
                          "surface_source": candidate["source"],
                          "surface_reason": candidate["reason"],
                          "baseline_status": candidate.get("status"),
                          "baseline_content_type": candidate.get("content_type"),
                          "auth_account": account, "auth_origin": origin})
            if _made:
                created.append({"task_id": task.get("task_id"),
                                "program": program, "host": origin,
                                "endpoint": url, "account": account,
                                "source": candidate["source"]})
    return created


_DISCOVERY_TERMINAL = {
    "completed", "failed", "cancelled", "timeout", "rejected",
    "blocked_waf", "blocked_rate_limit", "not_sent", "needs_review",
}
_DISCOVERY_RETRY_CONCLUSIONS = {
    "TOOL_ERROR", "NOT_SENT", "INCONCLUSIVE", "ACCESS_DENIED_UNCLASSIFIED",
    "RATE_LIMITED", "BLOCKED_AUTH", "BLOCKED_WAF", "ENDPOINT_NOT_FOUND",
}
_DISCOVERY_RETRY_STATUSES = {
    "failed", "blocked_waf", "blocked_rate_limit", "not_sent",
}
_DISCOVERY_REFRESH_FIELDS = {
    "task_id", "endpoint", "method", "target_intel", "metadata", "status",
    "created_at", "finished_at", "result",
}


def _discovery_refresh_hours() -> int:
    try:
        return max(1, config.get_int("BUGHUNT_DISCOVERY_REFRESH_HOURS", 12))
    except (TypeError, ValueError):
        return 12


def _discovery_refresh_due(prior: dict[str, Any], *,
                           record: dict[str, Any]) -> bool:
    """Whether a terminated Discovery should be refreshed, not reused forever.

    The seven-day evidence rule correctly refuses a stale security test.  It
    must not deadlock the candidate behind the same completed/failed Discovery
    task: Watch then has no route to obtain the fresh observation the gate
    requires.  Refresh one bounded read-only Discovery after an interval, and
    only when the prior attempt did not leave current same-surface evidence.
    """
    status = str(prior.get("status") or "").lower()
    if status not in _DISCOVERY_TERMINAL:
        return False
    if status in {"cancelled", "rejected", "needs_review"}:
        # An explicit operator decision is not a retry signal.
        return False
    stamp = prior.get("finished_at") or prior.get("created_at")
    conclusion = str((prior.get("result") or {}).get("conclusion") or "").upper()
    refresh_hours = _discovery_refresh_hours()
    if conclusion == "ENDPOINT_NOT_FOUND":
        # A bounded 404/410 observation is durable.  Do not spend another
        # request on the same method/path until the ordinary seven-day
        # freshness window has elapsed.
        refresh_hours = max(refresh_hours, 7 * 24)
    elif conclusion == "DISCOVERY_COMPLETE":
        # A completed discovery should be retried only when its evidence has
        # aged out, not on the shorter transport-error interval.
        refresh_hours = max(refresh_hours, 24)
    if stamp is not None:
        try:
            if _naive(_now()) - _naive(stamp) < timedelta(hours=refresh_hours):
                return False
        except (TypeError, ValueError):
            pass
    if status in _DISCOVERY_RETRY_STATUSES or conclusion in \
            _DISCOVERY_RETRY_CONCLUSIONS:
        return True
    if conclusion != "DISCOVERY_COMPLETE":
        return False
    content_type = str(record.get("content_type") or "").lower()
    inputs = list(record.get("observed_parameters") or []) + list(
        record.get("observed_body_parameters") or [])
    if ("html" in content_type and not inputs
            and not record.get("semantic_oracle")):
        # A completed one-shot observation of a static HTML page leaves no
        # input or semantic question for the same read-only request to answer.
        # Do not spend another target request on it; a JavaScript/workflow
        # investigation is a different task with its own evidence.
        return False
    # A completed Discovery that still did not yield current application
    # evidence (or whose evidence aged out of the seven-day window) needs a
    # refresh.  A completed Discovery with current evidence is reused.
    from . import evidence
    paths = [str(prior.get("evidence_path") or "")]
    paths += [str(path) for path in
              (prior.get("result") or {}).get("evidence") or []]
    prior_record = prior.get("target_intel") or {}
    if prior_record.get("evidence_path"):
        paths.append(str(prior_record["evidence_path"]))
    rows = evidence.exchanges([path for path in paths if path])
    return not recent_application_evidence(record, rows)


def ensure_enrichment_task(item: dict[str, Any], action: str = "enrichment") -> str | None:
    """Queue read-only Discovery instead of sending an unsupported hunt."""
    if action != "enrichment":
        return None
    from . import tasks

    gate = item.get("quality_gate") or {}
    if "read_only_template_not_established" in (gate.get("missing") or []):
        return None
    program = item.get("program_name") or ""
    host = item.get("subdomain") or item.get("asset") or ""
    endpoint = item.get("endpoint") or ""
    path = item.get("path") or coverage.normalize_path(endpoint)
    if not program or not host or not endpoint:
        return None
    from . import run_budget
    parent_run_id = run_budget.run_id_for_task(item)
    if parent_run_id and run_budget.get(parent_run_id).get("status") != "open":
        run_budget.log_event(parent_run_id, "child_task_not_created",
                             task_id=str(item.get("task_id") or ""),
                             source="scheduler_enrichment",
                             note="parent owner run is not open")
        return None
    if coverage.host_blocked(program, host):
        return None
    if coverage.host_transport_blocked(program, host):
        return None
    if _noise_path(path):
        # Do not manufacture discovery work for assets, crawler spam or
        # generated bundle URLs that can never become a real input surface.
        return None
    # Different nonce/object values must not manufacture discovery tasks for
    # the same measured surface. A new method or newly observed input remains
    # independent. Reuse history without turning it into negative coverage.
    from urllib.parse import parse_qsl
    record = item.get("intel") or item.get("target_intel") or {}
    oracle_goal = needs_semantic_oracle(record, gate, item.get("category") or "")
    input_goal = needs_input_behavior(record, gate, item.get("category") or "")
    method = str(item.get("method") or record.get("method") or "GET").upper()
    inputs = {str(p).lower() for p in (record.get("observed_parameters") or [])}
    inputs.update(k.lower() for k, _v in parse_qsl(urlparse(endpoint).query))
    inputs.update(str(p).lower() for p in record.get("observed_body_parameters") or [])
    if item.get("_weak_param_discovery") and item.get("test_parameter"):
        inputs.add(str(item["test_parameter"]).lower())
    if not inputs and error_page_route(endpoint):
        return None
    # Identity planes are outside this evidence-acquisition lane.  This must
    # run before prior-task reuse, otherwise a historical SSO discovery is
    # returned forever and occupies a discovery slot.
    if _sso_identity_surface(endpoint, record):
        return None
    if _AUTH_SURFACE_NOISE.search(urlparse(endpoint).path or ""):
        return None
    refresh_of = ""
    for prior in db.tasks().find(
            {"program_name": program, "asset": host, "category": "WATCH_ENRICHMENT",
             "auth_discovery": {"$ne": True}, "metadata.auth_discovery": {"$ne": True}},
            {"_id": 0, **{field: 1 for field in _DISCOVERY_REFRESH_FIELDS}}).sort(
                "created_at", -1).limit(200):
        old_record = prior.get("target_intel") or {}
        old_meta = prior.get("metadata") or {}
        old_method = str(old_meta.get("method") or prior.get("method") or old_record.get("method") or "GET").upper()
        if (old_method != method or coverage.normalize_path(prior.get("endpoint") or "/")
                != coverage.normalize_path(endpoint)):
            continue
        old_inputs = {str(p).lower() for p in old_meta.get("discovery_inputs") or []}
        old_inputs.update(str(p).lower() for p in old_record.get("observed_parameters") or [])
        old_inputs.update(str(p).lower() for p in old_record.get("observed_body_parameters") or [])
        old_inputs.update(k.lower() for k, _v in parse_qsl(urlparse(prior.get("endpoint") or "").query))
        prior_status = str(prior.get("status") or "").lower()
        if prior_status in {"cancelled", "rejected"}:
            # An operator closed this lane; a new discovery would ignore that
            # decision.
            return None
        if prior_status == "needs_review":
            # A pending review is already queued.  Returning its id prevents
            # the capacity scanner from manufacturing a duplicate Task on the
            # same surface every tick while the review waits.
            return prior["task_id"]
        if inputs <= old_inputs:
            prior_goal = str(old_meta.get("discovery_goal") or "")
            prior_oracle = bool(old_meta.get("oracle_attempted"))
            if oracle_goal and prior_goal != "semantic_oracle" and not prior_oracle:
                # One bounded control task may follow a baseline-only
                # discovery; otherwise the candidate dead-ends and no Hunter
                # ever gets to test the search/sort input.
                continue
            if input_goal and prior_goal not in {"input_behavior",
                                                 "weak_input_observation",
                                                 "semantic_oracle"}:
                # The prior discovery verified the endpoint but did not
                # measure the selected input.  One bounded input-behavior
                # observation is the distinct next step.
                continue
            if item.get("_weak_param_discovery") and prior_goal != "weak_input_observation":
                # The earlier discovery recorded the endpoint but not the weak
                # input in its observation. Allow one param-aware follow-up.
                continue
            if _discovery_refresh_due(prior, record=record):
                # The prior bounded observation is terminal and did not leave
                # current same-surface evidence. Refresh instead of returning
                # that dead end forever; open_count below still bounds work.
                refresh_of = str(prior.get("task_id") or "")
                continue
            return prior["task_id"]
    open_count = db.tasks().count_documents({
        "category": "WATCH_ENRICHMENT",
        "status": {"$in": ["queued", "assigned", "running"]}})
    if open_count >= 5:
        return None
    import shlex
    observe_endpoint = endpoint
    weak_param = ""
    if item.get("_weak_param_discovery") and method in {"GET", "HEAD"}:
        weak_param = str(item.get("test_parameter") or "").strip()
        if weak_param and f"{weak_param}=" not in observe_endpoint:
            separator = "&" if "?" in observe_endpoint else "?"
            observe_endpoint = f"{observe_endpoint}{separator}{weak_param}=1"
    # Authenticated discovery must use the existing Broker session.  The old
    # command always observed anonymously, so auth-gated APIs returned 401 and
    # never became testable hypotheses.
    auth_account = str(item.get("auth_account") or "")
    if not auth_account and record.get("authentication_required"):
        active, _origin = live_accounts(program)
        auth_account = str((active[0] if active else {}).get("account") or "")
    # Identity planes (login/OAuth/SSO transitions) are not application
    # workflows.  Observing them produced empty exchanges (status 0) and
    # never a testable hypothesis; authentication itself is out of scope.
    # The concrete failure was an authenticated replay of a sitemap-derived
    # /identity/global/in/{uuid} URL that returned 404.  Do not spend another
    # Task request on that class of path.
    if _sso_identity_surface(endpoint, record):
        return None
    if _AUTH_SURFACE_NOISE.search(urlparse(endpoint).path or ""):
        return None
    observe_args = ["bb", "intel", "observe", "--program", program,
                    "--host", host, "--url", observe_endpoint, "--method", method,
                    "--role", "discovery", "--max-requests", "5",
                    "--capture-excerpt"]
    authenticated = bool(auth_account and record.get("authentication_required"))
    if authenticated:
        # Preflight the account's actual host scope.  A discovery Task the
        # Broker is guaranteed to refuse (account scoped to another host)
        # burns a specialist round-trip and produces only a refusal record.
        ident = auth.resolve_identity(host, auth_account) or {}
        account_doc = ident.get("doc") or {}
        allowed = [str(h).lower() for h in (account_doc.get("allowed_hosts") or [])]
        if allowed and not _host_matches_allowed(urlparse(endpoint).hostname or host, allowed):
            return None
    if auth_account and record.get("authentication_required"):
        observe_args.extend(["--account", auth_account])
    if authenticated:
        if method not in {"GET", "HEAD"}:
            return None
        observe_command = (
            "bb auth request --task-id <this-task> --target "
            f"{auth.resolve_identity(host, auth_account).get('origin') if auth.resolve_identity(host, auth_account) else host} "
            f"--account {auth_account} --method {method} --url {endpoint} "
            "--max-bytes 20000 --describe-binding\n"
            "Run the exact returned --prepare command in ONE native exec call, then "
            "the same command without --prepare ONCE.")
    elif method not in {"GET", "HEAD"}:
        template = record.get("request_body_template")
        content_type = record.get("request_content_type")
        if template is None or not content_type:
            observe_command = ("NOT_SENT: recover the observed request body and Content-Type "
                               "before this method can execute; never substitute GET.")
        else:
            observe_args.extend(["--body", str(template), "--content-type", str(content_type)])
            observe_command = shlex.join(observe_args)
    else:
        observe_command = shlex.join(observe_args)
    brief = (
        "TARGET DISCOVERY / ENRICHMENT — do not treat this as a vulnerability test.\n"
        f"Program: {program}\nHost: {host}\nEndpoint: {endpoint}\n"
        f"Authentication: {'existing Broker session for ' + auth_account if auth_account and record.get('authentication_required') else 'anonymous'}\n"
        f"Why it was not dispatched: {', '.join(gate.get('missing') or [])}\n\n"
        "Verify the endpoint with the least intrusive read-only observation:\n"
        f"  {observe_command}\n"
        + (f"This is a weak-input discovery: add exactly `{weak_param}=1` once to "
           f"the recorded URL (already included above) and record whether the "
           f"response changes or reflects it. No attack payload.\n"
           if weak_param else "")
        + "Use --task-id with this task ID. Preserve the recorded method/body; "
        "missing request metadata is a NOT_SENT dependency.\n"
        "Then inspect the record:\n"
        f"  bb intel show --program {program} --host {host} --path \"{item.get('path') or '/'}\"\n"
        "Record only what was observed: method, status, content-type, parameters, "
        "authentication behavior and the exact evidence path. Do not send attack "
        "payloads and do not create a finding from discovery alone.\n"
        "DISCOVERY RESULT RULE: a 404/410, a placeholder/UUID resource, or an "
        "authentication/login shell is ENDPOINT_NOT_FOUND or BLOCKED_AUTH. Do not "
        "describe it as an open-redirect/XSS/IDOR candidate and do not propose a "
        "hypothesis from a missing object. A benign input that only appears in a "
        "form action/HTML echo without changing application behavior is reflection, "
        "not input_behavior_observed. Leave input_behavior_observed=false and record "
        "the missing semantic signal.\n"
        f"Finish: bb task result <this-task> --status completed --summary \"...\" "
        "--evidence <observe.evidence_path> --details <json>. For successful discovery "
        "include baseline_request, test_request (same read-only observation if no probe was sent), "
        "actual_response, expected_behavior, observed_behavior, test_coverage, conclusion=DISCOVERY_COMPLETE "
        "and confidence. For WAF stop: conclusion=BLOCKED_WAF, stop_reason, observed_behavior, "
        "test_coverage and confidence; never invent an unsent probe. Include observe.request_count."
    )
    if input_goal:
        brief += (
            "\n\nINPUT BEHAVIOR STEP — read-only, at most 2 new requests:\n"
            "1) Replay the recorded baseline exactly (same method, every field).\n"
            "2) Change ONLY the selected observed input to a benign non-attack value "
            "and record whether it is reflected, changes the response or reaches a "
            "client-side sink. Do not use quotes, angle brackets, javascript: or "
            "any attack payload.\n"
            "3) Record reflection/context evidence and set input_behavior_observed "
            "true only if the input actually changed the response. A no-change "
            "control is an evidence gap, not a vulnerability negative.\n"
        )
    if oracle_goal:
        brief += (
            "\n\nSEMANTIC ORACLE STEP — read-only, at most 2 new requests:\n"
            "1) Replay the recorded baseline exactly (same method, Content-Type and "
            "body; every field preserved). Record status/body digest.\n"
            "2) Send ONE benign control by changing only one search/sort/filter "
            "input to another valid observed value or a non-matching literal. "
            "Keep every other field byte-for-byte. Do NOT use quotes, booleans, "
            "timing, operators, stacked queries or attack payloads.\n"
            "3) Compare result count/order/digest. In --details include "
            "semantic_oracle (true only if the control changes the semantic result), "
            "oracle_baseline_request, oracle_control_request, oracle_observed_behavior, "
            "test_coverage, conclusion=DISCOVERY_COMPLETE and confidence. "
            "If the control does not change the result, set semantic_oracle=false; "
            "do not retry and do not count it as negative coverage.\n"
        )
    # Discovery is the first half of a specialist hypothesis, not a separate
    # queue-manager function.  Routing every enrichment to WATCH_PRIORITIZER
    # serialised the whole pipeline: the dispatcher allows one task per agent,
    # so four programs waiting on discovery still produced one dispatch per
    # tick while seven specialist workers sat idle.  Keep the owning
    # specialist for a real category so discovery can run in parallel across
    # agents; fall back to the Prioritizer for generic/unknown work.
    specialist_roles = {
        "WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION", "WATCH_IDOR_BAC",
        "WATCH_MASS_ASSIGNMENT", "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD",
        "WATCH_AUTH_SESSION", "WATCH_SECURITY_RESEARCH", "WATCH_VALIDATOR",
    }
    # Generic or authenticated evidence acquisition is recon work.  Keep it
    # on Security Research so it cannot occupy a specialist hunt slot.  A
    # hypothesis-specific input/oracle step still stays with its specialist.
    if (record.get("authentication_required") or
            not (oracle_goal or input_goal or item.get("_weak_param_discovery"))):
        discovery_role = "WATCH_SECURITY_RESEARCH"
    else:
        discovery_role = (item.get("category")
                          if item.get("category") in specialist_roles
                          else "WATCH_PRIORITIZER")
    child_metadata = {"candidate_id": item.get("candidate_id") or
                      hypotheses.candidate_id(item),
                      "discovery_for": item.get("category"),
                      "discovery_goal": ("semantic_oracle" if oracle_goal else
                                         "input_behavior" if input_goal else
                                         "weak_input_observation"
                                         if item.get("_weak_param_discovery") else "enrichment"),
                      "oracle_attempted": bool(oracle_goal),
                      "quality_gate": gate, "method": method,
                      # Explicit progression for the observed-surface lane.  This
                      # is bookkeeping on the existing Task, not a new scheduler:
                      # a control gap now has a named, acquirable next step
                      # instead of an inert parked state.
                      "workflow_stage": ("BOUNDED_EVIDENCE_ACQUISITION"
                                         if (input_goal or oracle_goal
                                             or item.get("_weak_param_discovery"))
                                         else "OBSERVED_SURFACE"),
                      "workflow_stage_reason": (list(gate.get("missing") or [])
                                                if (input_goal or oracle_goal)
                                                else []),
                      "acquires_control": bool(input_goal or oracle_goal),
                      "discovery_inputs": sorted(inputs)}
    if parent_run_id:
        child_metadata["run_id"] = parent_run_id
    if refresh_of:
        child_metadata["discovery_refresh_of"] = refresh_of
        child_metadata["discovery_refresh_reason"] = \
            "prior bounded discovery is terminal and left no current " \
            "same-surface application evidence"
    auth_target = ""
    if authenticated:
        ident = auth.resolve_identity(host, auth_account) or {}
        auth_target = str(ident.get("origin") or "")
        if not auth_target:
            return None
    task, made = tasks.create(
        program=program, asset=host, endpoint=endpoint,
        category="WATCH_ENRICHMENT", agent_role=discovery_role,
        title=f"Enrich {item.get('path') or endpoint}",
        brief=brief, priority=25, created_by="intel-gate",
        behavior=("semantic_oracle" if oracle_goal else
                  "input_behavior" if input_goal else
                  "weak_input_observation" if item.get("_weak_param_discovery") else ""),
        auth_required=authenticated, auth_target=auth_target,
        auth_account=auth_account if authenticated else "",
        authenticated_account=auth_account if authenticated else "",
        quality_gate=({'ok': True, 'action': 'discovery',
                       'missing': [], 'category': item.get('category')}
                      if authenticated else gate),
        quality_gate_passed=bool(authenticated),
        max_requests=5, timeout_minutes=30, target_intel={**record, "method": method},
        metadata={**child_metadata,
                  **({'discovery_observation': True, 'auth_discovery': True}
                     if authenticated else {})})
    if parent_run_id:
        if not made and run_budget.run_id_for_task(task) != parent_run_id:
            # Never attach a previously dispatched generic Task to an owner
            # run after the fact. Let the parent remain deferred instead.
            return None
        if made or not run_budget.task_admission_ready(
                parent_run_id, str(task.get("task_id") or "")):
            if (not made and (task.get("status") != "queued" or task.get("agent_id")
                              or task.get("delivery_id") or task.get("assigned_at"))):
                return None
            run_budget.attach(parent_run_id, str(task.get("task_id") or ""))
    return task.get("task_id")


def task_intel_fields(item: dict[str, Any]) -> dict[str, Any]:
    record = item.get("intel") or {}
    gate = item.get("quality_gate") or {}
    return {
        "target_intel": record,
        "intel_confidence": record.get("confidence_score"),
        "quality_gate": gate,
        "quality_gate_passed": bool(gate.get("ok")),
        "baseline_plan": item.get("baseline_plan") or "",
        "validation_criteria": item.get("validation_criteria") or "",
    }


def merge_prior_tasks(rows: Iterable[dict[str, Any]]) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    out: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        host = (row.get("asset") or "").lower()
        path = coverage.normalize_path(row.get("endpoint") or "/")
        category = row.get("category") or ""
        out.setdefault((host, path, category), []).append(row)
    return out
