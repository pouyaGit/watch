"""Deep JS extraction (Phase 1): pull secrets and high-signal endpoints out of the
JavaScript the JS-monitor already fetched and stored (content/js_monitor blobs).

Fully OFFLINE: it re-reads the already-downloaded JS blobs by sha256 and runs
curated regexes. It never contacts a target, so there is zero scan/ban risk. It
is the richer companion to js_monitor's `extract_endpoints` (which only records
`/path` strings on a diff): here we also surface SECRETS (API keys, tokens, JWTs,
private keys) and interesting absolute URLs / sensitive API paths across the whole
file, deduped into the `js_findings` collection for the dashboard.

Design notes:
  * One finding per (program, kind, category, value) — deduped, first/last seen.
  * Secrets store the real value plus a masked preview; the dashboard shows the
    mask by default. Generic key=value matches are marked low-confidence and
    obvious placeholders are dropped to keep false positives down.
  * Endpoints kept are the HIGH-SIGNAL ones (api/admin/internal/graphql/upload…)
    plus absolute URLs to NEW hosts; plain `/path` noise is left to js_monitor.
"""
from __future__ import annotations

import math
import re
from datetime import datetime

from mongoengine import Document
from mongoengine.fields import DateTimeField, IntField, StringField

from urllib.parse import urlsplit

from database.db import Programs, bulk_upsert_urls  # noqa: F401  (opens the Mongo connection)
from database.change_events import record_change
from backend import js_monitor

MAX_PER_FILE = 300


class JsFinding(Document):
    program_name = StringField(required=True)
    kind = StringField(required=True, choices=("secret", "endpoint"))
    category = StringField(required=True)          # e.g. aws_access_key, jwt, api_path
    value = StringField(required=True)             # the matched string (real)
    value_masked = StringField(default="")
    confidence = StringField(default="medium", choices=("high", "medium", "low"))
    context = StringField(default="")              # short surrounding snippet
    js_url = StringField(default="")               # JS asset it was found in
    host = StringField(default="")
    sha256 = StringField(default="")
    first_seen = DateTimeField(default=datetime.now)
    last_seen = DateTimeField(default=datetime.now)
    occurrences = IntField(default=1)

    meta = {
        "collection": "js_findings",
        "indexes": [
            {"fields": ["program_name", "kind", "category", "value"], "unique": True},
            {"fields": ["program_name", "kind", "-last_seen"]},
            {"fields": ["kind", "category"]},
        ],
    }


# ----------------------------------------------------------------- secret rules
# (category, pattern, confidence, capture-group-with-the-secret)
_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str, int], ...] = (
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "high", 1),
    ("aws_secret_key", re.compile(r"(?i)aws[^\n]{0,40}?['\"]([A-Za-z0-9/+=]{40})['\"]"), "medium", 1),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "high", 1),
    ("gcp_oauth_client", re.compile(r"\b([0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)\b"), "medium", 1),
    ("slack_token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,64})\b"), "high", 1),
    ("slack_webhook", re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)"), "high", 1),
    ("github_token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b"), "high", 1),
    ("stripe_key", re.compile(r"\b((?:sk|rk|pk)_live_[0-9A-Za-z]{20,})\b"), "high", 1),
    ("sendgrid_key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), "high", 1),
    ("twilio_sid", re.compile(r"\b(SK[0-9a-fA-F]{32})\b"), "medium", 1),
    ("mapbox_token", re.compile(r"\b(pk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})\b"), "medium", 1),
    ("firebase_fcm", re.compile(r"\b(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140})\b"), "high", 1),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b"), "medium", 1),
    ("private_key", re.compile(
        r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[A-Za-z0-9+/=\s\\n]{40,})"), "high", 1),
    # Generic assignment: api_key / secret / token / password = "..."  (low confidence)
    ("generic_secret", re.compile(
        r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|access[_-]?token|auth[_-]?token|"
        r"secret[_-]?key|x[_-]?api[_-]?key|private[_-]?token|password|passwd|bearer)"
        r"['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-\.=/+]{12,80})['\"]"), "low", 1),
)

# Obvious non-secrets to drop from the generic rule.
_PLACEHOLDER = re.compile(
    r"(?i)^(?:true|false|null|undefined|none|example|changeme|your[_-]?|xxx+|\.\.\.|"
    r"process\.env|import\.meta|\$\{|<%|{{|redacted|placeholder|test|dummy|sample)")

# High-signal endpoint paths worth surfacing (beyond js_monitor's generic /path).
_ENDPOINT_RE = re.compile(
    r"""['"`](/(?:api|v[0-9]+|rest|graphql|gql|internal|admin|debug|actuator|oauth|"""
    r"""auth|login|logout|token|session|user|users|account|accounts|me|profile|"""
    r"""upload|uploads|download|export|import|webhook|callback|payment|invoice|"""
    r"""order|orders|config|settings|key|keys|secret)[A-Za-z0-9_\-./{}:]*)['"`]""")
_ABS_URL_RE = re.compile(r"""['"`](https?://[A-Za-z0-9.\-]+(?:/[^\s'"`<>()]{0,180})?)['"`]""")


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def _mask(v: str) -> str:
    v = v.strip()
    if len(v) <= 10:
        return v[:2] + "***"
    return f"{v[:4]}…{v[-4:]} (len {len(v)})"


def _context(text: str, start: int, end: int, span: int = 60) -> str:
    a = max(0, start - span)
    b = min(len(text), end + span)
    snippet = text[a:b].replace("\n", " ")
    return re.sub(r"\s+", " ", snippet)[:200]


def extract(text: str) -> list[dict]:
    """Return raw findings dicts for one JS body (not yet deduped/persisted)."""
    out: list[dict] = []
    for category, pat, conf, grp in _SECRET_RULES:
        for m in pat.finditer(text):
            val = (m.group(grp) or "").strip()
            if not val:
                continue
            if category == "generic_secret":
                if _PLACEHOLDER.search(val) or _shannon(val) < 3.0:
                    continue
            out.append({"kind": "secret", "category": category, "value": val,
                        "confidence": conf, "context": _context(text, m.start(), m.end())})
            if len(out) >= MAX_PER_FILE:
                return out
    for m in _ENDPOINT_RE.finditer(text):
        out.append({"kind": "endpoint", "category": "sensitive_path",
                    "value": m.group(1), "confidence": "medium",
                    "context": _context(text, m.start(), m.end(), 20)})
        if len(out) >= MAX_PER_FILE:
            return out
    for m in _ABS_URL_RE.finditer(text):
        out.append({"kind": "endpoint", "category": "absolute_url",
                    "value": m.group(1), "confidence": "low",
                    "context": ""})
        if len(out) >= MAX_PER_FILE:
            return out
    return out


def _persist(program: str, js_url: str, host: str, sha: str, raw: list[dict]) -> dict:
    stats = {"secrets": 0, "endpoints": 0, "new": 0}
    now = datetime.now()
    seen: set[tuple[str, str, str]] = set()
    for f in raw:
        key = (f["kind"], f["category"], f["value"])
        if key in seen:
            continue
        seen.add(key)
        existing = JsFinding.objects(program_name=program, kind=f["kind"],
                                     category=f["category"], value=f["value"]).first()
        if existing:
            existing.update(set__last_seen=now, inc__occurrences=1,
                            set__js_url=js_url, set__host=host, set__sha256=sha)
        else:
            JsFinding(program_name=program, kind=f["kind"], category=f["category"],
                      value=f["value"], value_masked=_mask(f["value"]) if f["kind"] == "secret" else f["value"][:120],
                      confidence=f["confidence"], context=f.get("context", ""),
                      js_url=js_url, host=host, sha256=sha,
                      first_seen=now, last_seen=now).save()
            stats["new"] += 1
            if f["kind"] == "secret" and f["confidence"] in ("high", "medium"):
                try:
                    record_change(program, host or js_url, "js_secret",
                                  new_value=f"{f['category']}: {_mask(f['value'])} @ {js_url}")
                except Exception:
                    pass
        stats["secrets" if f["kind"] == "secret" else "endpoints"] += 1
    return stats


def run(program: str | None = None, max_files: int = 500) -> dict:
    """Scan the latest stored version of each monitored JS file and persist findings."""
    q = {"enabled": True}
    if program:
        q["program_name"] = program
    totals = {"files": 0, "secrets": 0, "endpoints": 0, "new": 0, "urls_fed": 0}
    url_entries: list[dict] = []
    seen_urls: set[str] = set()
    for f in js_monitor.JsFile.objects(**q).order_by("-last_changed_at")[:max_files]:
        if not f.sha256:
            continue
        try:
            body = js_monitor.read_blob(f.sha256)
        except Exception:
            body = None
        if not body:
            continue
        raw = extract(body)
        host = f.host or (urlsplit(f.url).hostname or "")
        st = _persist(f.program_name, f.url, host, f.sha256, raw)
        totals["files"] += 1
        for k in ("secrets", "endpoints", "new"):
            totals[k] += st[k]
        # Phase-2 feed-back: turn the host-relative sensitive paths into real
        # in-scope URLs on the JS file's own host so the crawl/param/nuclei
        # pipeline actually TESTS them (not just lists them). Absolute URLs to
        # other hosts are left for the dashboard only (possible third-party).
        if host:
            for item in raw:
                if item["kind"] != "endpoint" or item["category"] != "sensitive_path":
                    continue
                path = item["value"].split("?", 1)[0].split("#", 1)[0]
                full = f"https://{host}{path}"
                if full in seen_urls:
                    continue
                seen_urls.add(full)
                url_entries.append({"program_name": f.program_name, "subdomain": host,
                                    "url": full, "path": path, "params": [],
                                    "source": "js-extract"})
    if url_entries:
        try:
            totals["urls_fed"] = bulk_upsert_urls(url_entries)
        except Exception:
            totals["urls_fed"] = 0
    return totals
