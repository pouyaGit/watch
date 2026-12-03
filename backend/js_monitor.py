"""JavaScript change monitor.

Tracks in-scope JavaScript files over time:

* discovery: JS URLs already found by the crawl (``Urls``) on in-scope hosts,
  capped per program and preferring hosts that are live; plus manual adds.
* fetch: each enabled file is re-downloaded on an interval (no redirects,
  byte cap, text-only). Non-200 / non-JS responses are recorded as status.
* storage: every distinct body is stored once as a gzip blob keyed by sha256
  under ``JS_MONITOR_DIR``. A ``JsVersion`` row is written only when the
  content actually changes, with a segment-level diff summary and the
  endpoints / hosts that were newly introduced by that change.
* events: a ``js_new_file`` / ``js_changed`` ChangeEvent feeds the dashboard's
  Recent Changes page.

Everything is driven by each program's own scopes/ooscopes; nothing here is
specific to a target.
"""
from __future__ import annotations

import difflib
import gzip
import hashlib
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

import requests
from mongoengine import Document, NotUniqueError
from mongoengine.fields import (
    BooleanField, DateTimeField, IntField, ListField, ObjectIdField, StringField,
)

from database.db import Http, Programs, Urls  # noqa: F401  (import also opens the Mongo connection)
from database.change_events import record_change
from utils.recon import env_int, host_of, in_scope, scope_index

JS_DIR = os.getenv("JS_MONITOR_DIR", "/opt/watch/content/js_monitor")
JS_URL_REGEX = r"(?i)\.m?js(\?|#|$)"
USER_AGENT = "Mozilla/5.0 (compatible; watch-jsmon/1.0)"

# Hard bounds so a huge minified bundle cannot stall a run.
MAX_DIFF_CHARS = 2_000_000
MAX_DIFF_ROWS = 600
MAX_ENDPOINTS_PER_VERSION = 100
MAX_HOSTS_PER_VERSION = 50
CANDIDATE_SCAN = 5000
NEVER_CHECKED = datetime(2000, 1, 1)

_SEGMENT_SPLIT = re.compile(r"(?<=[;{},])|\n")
_ENDPOINT_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-.~%/:@+=,{}$]{1,200})["'`]""")
_ABS_URL_RE = re.compile(r"""https?://[A-Za-z0-9._~\-]+(?::\d+)?(?:/[^\s"'`<>\\)]*)?""")


def _interval_hours():
    return env_int("JS_MONITOR_INTERVAL_HOURS", 6)


# ----------------------------------------------------------------- models
class JsFile(Document):
    program_name = StringField(required=True)
    url = StringField(required=True)
    host = StringField()
    path = StringField()
    source = StringField(default="auto", choices=("auto", "manual"))
    enabled = BooleanField(default=True)
    discovered_at = DateTimeField(default=datetime.now)
    next_check_at = DateTimeField(default=NEVER_CHECKED)
    last_checked_at = DateTimeField()
    last_status = StringField()          # ok | http_error | redirect | too_large | not_js | error
    last_http_status = IntField()
    last_error = StringField(default="")
    sha256 = StringField()               # content of the latest stored version
    size = IntField(default=0)
    version_count = IntField(default=0)
    change_count = IntField(default=0)
    last_changed_at = DateTimeField()

    meta = {
        "collection": "js_monitor_files",
        "indexes": [
            {"fields": ["program_name", "url"], "unique": True},
            {"fields": ["enabled", "next_check_at"]},
            {"fields": ["program_name", "-last_changed_at"]},
        ],
    }


class JsVersion(Document):
    file_id = ObjectIdField(required=True)
    program_name = StringField(required=True)
    url = StringField(required=True)
    sha256 = StringField(required=True)
    size = IntField(default=0)
    fetched_at = DateTimeField(default=datetime.now)
    is_initial = BooleanField(default=False)
    added_chars = IntField(default=0)
    removed_chars = IntField(default=0)
    added_endpoints = ListField(StringField(), default=list)
    added_hosts = ListField(StringField(), default=list)

    meta = {
        "collection": "js_monitor_versions",
        "indexes": [
            {"fields": ["file_id", "-fetched_at"]},
            {"fields": ["sha256"]},
            {"fields": ["program_name", "-fetched_at"]},
        ],
    }


class JsMonitorState(Document):
    """One row per target: when its first discovery ran. Files discovered after this
    moment emit js_new_file on their first fetch; earlier ones are the baseline."""
    program_name = StringField(primary_key=True)
    bootstrapped_at = DateTimeField(default=datetime.now)

    meta = {"collection": "js_monitor_state"}


# ----------------------------------------------------------------- helpers
def canonical_url(raw):
    """http(s) URL with lowercase host, default port dropped, no fragment."""
    try:
        parts = urlsplit((raw or "").strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return None
        port = parts.port
    except ValueError:
        return None
    netloc = parts.hostname.lower()
    if port and not ((parts.scheme == "https" and port == 443) or (parts.scheme == "http" and port == 80)):
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


def _blob_path(sha):
    return os.path.join(JS_DIR, sha[:2], sha + ".js.gz")


def _blob_write(sha, body):
    path = _blob_path(sha)
    if os.path.exists(path):
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with gzip.open(tmp, "wb", compresslevel=6) as fh:
        fh.write(body)
    os.replace(tmp, path)


def _blob_text(sha):
    try:
        with gzip.open(_blob_path(sha), "rb") as fh:
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None


def read_blob(sha):
    """Decoded text of a stored version body, or None if the blob is gone."""
    return _blob_text(sha) if sha else None


def _blob_delete_if_unreferenced(sha):
    if sha and JsVersion.objects(sha256=sha).count() == 0:
        try:
            os.remove(_blob_path(sha))
        except OSError:
            pass


def fetch(url, max_bytes, timeout_s):
    """Return (status, http_code, body_bytes|None, error_text). Never follows redirects."""
    try:
        with requests.get(
            url, timeout=timeout_s, stream=True, allow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        ) as resp:
            code = resp.status_code
            if 300 <= code < 400:
                return "redirect", code, None, resp.headers.get("Location", "")[:300]
            if code != 200:
                return "http_error", code, None, ""
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if ctype.startswith("text/html"):
                return "not_js", code, None, ""
            buf = bytearray()
            for chunk in resp.iter_content(65536):
                buf += chunk
                if len(buf) > max_bytes:
                    return "too_large", code, None, f"over {max_bytes} bytes"
            return "ok", code, bytes(buf), ""
    except requests.RequestException as exc:
        return "error", None, None, type(exc).__name__


def _segments(text):
    return [s for s in _SEGMENT_SPLIT.split(text) if s]


def diff_opcodes(old_text, new_text):
    """Segment-level opcodes. Splits on ; { } , and newlines so minified bundles diff usefully."""
    a = _segments(old_text[:MAX_DIFF_CHARS])
    b = _segments(new_text[:MAX_DIFF_CHARS])
    sm = difflib.SequenceMatcher(None, a, b, autojunk=True)
    return a, b, [op for op in sm.get_opcodes() if op[0] != "equal"]


def extract_endpoints(text, exclude_text=""):
    found = []
    seen = set()
    for m in _ENDPOINT_RE.finditer(text):
        ep = m.group(1)
        if ep.startswith("//") or ep in seen or not re.search(r"[A-Za-z]", ep):
            continue
        if ep in exclude_text:
            continue
        seen.add(ep)
        found.append(ep)
        if len(found) >= MAX_ENDPOINTS_PER_VERSION:
            break
    return found


def extract_hosts(text, exclude_text=""):
    hosts = []
    for m in _ABS_URL_RE.finditer(text):
        try:
            netloc = urlsplit(m.group(0)).netloc.lower()
        except ValueError:
            continue
        if netloc and netloc not in hosts and netloc not in exclude_text:
            hosts.append(netloc)
            if len(hosts) >= MAX_HOSTS_PER_VERSION:
                break
    return hosts


def change_summary(old_text, new_text):
    """Return (added_chars, removed_chars, added_endpoints, added_hosts) for old -> new."""
    a, b, ops = diff_opcodes(old_text, new_text)
    added_parts, removed_chars, added_chars = [], 0, 0
    for tag, i1, i2, j1, j2 in ops:
        if tag in ("delete", "replace"):
            removed_chars += sum(len(s) for s in a[i1:i2])
        if tag in ("insert", "replace"):
            chunk = "\n".join(b[j1:j2])
            added_chars += len(chunk)
            added_parts.append(chunk)
    added_text = "\n".join(added_parts)
    # Only report endpoints/hosts that were not already present before the change.
    old_scope = old_text[:MAX_DIFF_CHARS]
    endpoints = extract_endpoints(added_text, exclude_text=old_scope)
    hosts = extract_hosts(added_text, exclude_text=old_scope)
    return added_chars, removed_chars, endpoints, hosts


def build_diff_rows(old_text, new_text):
    """Rows for the UI: {"op": "+"|"-"|" ", "text": str}, changed segments only, capped."""
    a, b, ops = diff_opcodes(old_text, new_text)
    rows = []
    truncated = False
    for tag, i1, i2, j1, j2 in ops:
        for s in a[i1:i2]:
            rows.append({"op": "-", "text": s[:500]})
        for s in b[j1:j2]:
            rows.append({"op": "+", "text": s[:500]})
        if len(rows) >= MAX_DIFF_ROWS:
            truncated = True
            break
    return rows[:MAX_DIFF_ROWS], truncated


# ----------------------------------------------------------------- discovery
def _live_hosts(program):
    coll = Http._get_collection()
    return {host_of(d.get("url") or "") for d in coll.find({"program_name": program}, {"url": 1, "_id": 0})}


def discover(program, scopes, ooscopes, cap):
    """Return up to ``cap`` new (url, host) candidates for ``program``, in-scope only."""
    room = cap - JsFile.objects(program_name=program).count()
    if room <= 0:
        return []
    existing = {f.url for f in JsFile.objects(program_name=program).only("url")}
    live = _live_hosts(program)
    live_first, rest, seen = [], [], set()
    for doc in (Urls.objects(program_name=program, url__regex=JS_URL_REGEX)
                .order_by("-created_date").only("url").limit(CANDIDATE_SCAN)):
        url = canonical_url(doc.url)
        if not url or url in seen or url in existing:
            continue
        seen.add(url)
        host = host_of(url)
        if not in_scope(host, scopes, ooscopes):
            continue
        (live_first if host in live else rest).append((url, host))
    return (live_first + rest)[:room]


def add_file(program, url, source="auto"):
    """Create a watched file. Returns (JsFile, created_bool). Raises ValueError for bad input."""
    url = canonical_url(url)
    if not url:
        raise ValueError("URL must be an absolute http(s) URL")
    program_doc = Programs.objects(program_name=program).first()
    if program_doc is None:
        raise ValueError("target not found")
    host = host_of(url)
    if not in_scope(host, list(program_doc.scopes or []), list(program_doc.ooscopes or [])):
        raise ValueError(f"host {host} is not in scope for {program}")
    existing = JsFile.objects(program_name=program, url=url).first()
    if existing:
        return existing, False
    path = urlsplit(url).path or "/"
    try:
        doc = JsFile(program_name=program, url=url, host=host, path=path, source=source,
                     enabled=True, discovered_at=datetime.now(), next_check_at=NEVER_CHECKED).save()
    except NotUniqueError:
        return JsFile.objects(program_name=program, url=url).first(), False
    return doc, True


# ----------------------------------------------------------------- processing
def _record_outcome(f, status, code, error, now):
    f.last_checked_at = now
    f.last_status = status
    f.last_http_status = code
    f.last_error = (error or "")[:300]
    # Gone files (stale crawl URLs) back off to a weekly re-check; WAF/403 blocks to daily,
    # so a blocked host is not hammered on every interval.
    if status == "http_error" and code in (404, 410):
        delay = timedelta(days=7)
    elif status == "http_error" and code == 403:
        delay = timedelta(days=1)
    else:
        delay = timedelta(hours=_interval_hours())
    f.next_check_at = now + delay
    f.save()


def _store_change(f, body, now, emit_new):
    """Persist a changed body. Returns event tuple or None.

    ``emit_new`` is True only for files discovered after their target's baseline run.
    """
    sha = hashlib.sha256(body).hexdigest()
    if f.sha256 == sha:
        f.size = len(body)
        return None
    _blob_write(sha, body)
    text = body.decode("utf-8", errors="replace")
    prev_sha = f.sha256
    prev_text = _blob_text(prev_sha) if prev_sha else None

    added = removed = 0
    endpoints, hosts = [], []
    if prev_text is not None:
        added, removed, endpoints, hosts = change_summary(prev_text, text)

    JsVersion(
        file_id=f.id, program_name=f.program_name, url=f.url, sha256=sha, size=len(body),
        fetched_at=now, is_initial=prev_sha is None, added_chars=added, removed_chars=removed,
        added_endpoints=endpoints, added_hosts=hosts,
    ).save()

    f.sha256 = sha
    f.size = len(body)
    f.version_count = (f.version_count or 0) + 1
    f.last_changed_at = now
    _prune_versions(f)

    if prev_sha is None:
        if emit_new:
            return ("js_new_file", f, f.path or "/")
        return None
    f.change_count = (f.change_count or 0) + 1
    extra = ""
    if endpoints:
        extra += f"  · endpoints +{len(endpoints)}: " + ", ".join(endpoints[:5])
    if hosts:
        extra += f"  · hosts +{len(hosts)}: " + ", ".join(hosts[:3])
    return ("js_changed", f, f"{f.path or '/'}  (+{added} / -{removed} chars){extra}")


def _prune_versions(f):
    keep = max(env_int("JS_MONITOR_KEEP_VERSIONS", 30), 2)
    old = list(JsVersion.objects(file_id=f.id).order_by("-fetched_at").skip(keep))
    for v in old:
        sha = v.sha256
        v.delete()
        _blob_delete_if_unreferenced(sha)


def delete_file(f):
    for v in JsVersion.objects(file_id=f.id):
        sha = v.sha256
        v.delete()
        _blob_delete_if_unreferenced(sha)
    f.delete()


def _process(f, result, now, boot_at):
    """Apply one fetch result to ``f``. ``boot_at`` is the target's baseline timestamp (or None)."""
    status, code, body, error = result
    if status != "ok":
        _record_outcome(f, status, code, error, now)
        return None
    emit_new = bool(boot_at and f.discovered_at and f.discovered_at > boot_at)
    event = _store_change(f, body, now, emit_new)
    _record_outcome(f, "ok", code, "", now)
    return event


def run_due(program=None, max_fetch=300, force=False, workers=None, now=None):
    """Discover new files, then fetch the due ones. Returns a stats dict."""
    now = now or datetime.now()
    workers = workers or env_int("JS_MONITOR_WORKERS", 4)
    max_bytes = env_int("JS_MONITOR_MAX_BYTES", 5_000_000)
    timeout_s = env_int("JS_MONITOR_TIMEOUT", 15)
    cap = env_int("JS_MONITOR_MAX_PER_PROGRAM", 300)
    stats = {"discovered": 0, "fetched": 0, "changed": 0, "new_files": 0, "errors": 0}

    index = scope_index()
    programs = [program] if program else sorted(index)
    boot_at = {}
    for name in programs:
        if name not in index:
            continue
        scopes, ooscopes = index[name]
        if not scopes:
            continue
        state = JsMonitorState.objects(program_name=name).first()
        if state is None:
            # First discovery for this target: its files are the baseline (no js_new_file events).
            state = JsMonitorState(program_name=name, bootstrapped_at=now).save()
        boot_at[name] = state.bootstrapped_at
        for url, host in discover(name, scopes, ooscopes, cap):
            try:
                JsFile(program_name=name, url=url, host=host, path=urlsplit(url).path or "/",
                       source="auto", enabled=True, discovered_at=now,
                       next_check_at=NEVER_CHECKED).save()
                stats["discovered"] += 1
            except NotUniqueError:
                pass

    if force and program:
        JsFile.objects(program_name=program, enabled=True).update(next_check_at=NEVER_CHECKED)

    query = JsFile.objects(enabled=True, next_check_at__lte=now)
    if program:
        query = query.filter(program_name=program)
    due = list(query.order_by("next_check_at").limit(max_fetch))
    if not due:
        return stats

    events = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(fetch, f.url, max_bytes, timeout_s): f
            for f in due
        }
        for fut in as_completed(futures):
            f = futures[fut]
            try:
                result = fut.result()
            except Exception as exc:  # defensive: a single bad URL must not stop the run
                result = ("error", None, None, type(exc).__name__)
            try:
                event = _process(f, result, now, boot_at.get(f.program_name))
            except Exception as exc:
                stats["errors"] += 1
                _record_outcome(f, "error", None, f"store: {type(exc).__name__}", now)
                continue
            stats["fetched"] += 1
            if result[0] != "ok":
                stats["errors"] += 1
            if event:
                kind, file_doc, text = event
                events.append((file_doc.program_name, file_doc.host or "", kind, "", text))
                if kind == "js_changed":
                    stats["changed"] += 1
                else:
                    stats["new_files"] += 1

    for program_name, host, kind, old, new in events:
        record_change(program_name, host, kind, old, new)
    return stats


def force_check(program):
    """Mark every enabled file of ``program`` as due now (used by the UI 'scan now')."""
    return JsFile.objects(program_name=program, enabled=True).update(next_check_at=NEVER_CHECKED)
