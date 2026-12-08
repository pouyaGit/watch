from mongoengine import Document, StringField, BooleanField, DateTimeField, FloatField, ListField, DictField, IntField, connect
from datetime import datetime
from urllib.parse import urlparse, parse_qs
from pymongo import UpdateOne
from pymongo.errors import BulkWriteError
import tldextract
import os
import config  # noqa: F401 — importing config runs load_dotenv(), populating WATCH_MONGO_URI
import re
from database.notifications import (
    notify_new_live_subdomain,
    notify_updated_live_subdomain_ip,
    notify_updated_live_subdomain_cdn,
    notify_new_http
)
# Change tracking for the dashboard "Recent Changes" timeline. Best-effort:
# database/change_events.record_change()/record_changes() never raise, so the
# crawler write path is unaffected even if event persistence fails.
from database.change_events import (
    build_recon_events,
    record_change,
    record_changes,
)

def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def get_domain_name(url):
    ext = tldextract.extract(url)
    return f"{ext.domain}.{ext.suffix}"

# Connect to MongoDB. The full connection string (with credentials) lives in
# WATCH_MONGO_URI in .env — never hard-coded here. The fallback is a
# no-credential localhost URI so no secret is ever committed to the repo.
connect(
    db='watch',
    host=os.getenv('WATCH_MONGO_URI', 'mongodb://127.0.0.1:27017/watch?authSource=admin'),
)


# Define the Programs model
class Programs(Document):
    program_name = StringField(required=True)
    created_date = DateTimeField(default=datetime.now())
    config = DictField()
    scopes = ListField(StringField(), default=[])
    ooscopes = ListField(StringField(), default=[])
    
    meta = {
        'indexes': [
            {'fields': ['program_name'], 'unique': True}  # Create a unique index on 'name'
        ]
    }

# Define the Subdomains model
class Subdomains(Document):
    program_name = StringField(required=True)
    subdomain = StringField(required=True)
    scope = StringField(required=True)
    providers = ListField(StringField())
    created_date = DateTimeField(default=datetime.now())
    last_update = DateTimeField(default=datetime.now())
    last_takeover_check = DateTimeField()

    meta = {
        'indexes': [
            {'fields': ['program_name', 'subdomain'], 'unique': True},  # Create a unique index on program_name and subdomain
            {'fields': ['program_name', 'last_update']},
            {'fields': ['last_takeover_check']},
            {'fields': ['scope']},
            {'fields': ['providers']},
            {'fields': ['created_date']},
            {'fields': ['program_name', '-created_date']},
        ]
    }

class Http(Document):
    program_name = StringField(required=True)
    subdomain    = StringField(required=True)
    scope        = StringField(required=True)
    ips          = ListField(StringField())
    tech         = ListField(StringField())
    title        = StringField()
    status_code  = IntField()
    headers      = DictField()
    url          = StringField()
    final_url    = StringField()
    favicon    = StringField()
    created_date = DateTimeField(default=datetime.now())
    last_update  = DateTimeField(default=datetime.now())
    last_nuclei_run = DateTimeField()
    last_ffuf_run   = DateTimeField()
    last_bypass_run = DateTimeField()    # set by the 403/404 bypass lane
    fresh_triaged_at = DateTimeField()   # set by the fresh-triage lane (be-first scan)

    meta = {
        'indexes': [
            {'fields': ['program_name', 'subdomain'], 'unique': True},
            {'fields': ['program_name', 'created_date']},
            {'fields': ['created_date']},
            {'fields': ['last_update']},
            {'fields': ['last_nuclei_run']},
            {'fields': ['last_ffuf_run']},
            {'fields': ['last_bypass_run']},
            {'fields': ['fresh_triaged_at']},
        ]
    }

class LiveSubdomains(Document):
    program_name = StringField(required=True)
    subdomain = StringField(required=True)
    scope = StringField(required=True)
    ips = ListField(StringField())
    cdn = StringField()
    created_date = DateTimeField(default=datetime.now())
    last_update = DateTimeField(default=datetime.now())

    meta = {
        'indexes': [
            {'fields': ['program_name', 'subdomain'], 'unique': True},  # Create a unique index on program_name + subdomain
            {'fields': ['program_name', 'created_date']},
            {'fields': ['created_date']},
            {'fields': ['scope']},
        ]
    }

# --- مدل جدید: نتایج کرال ---
class Urls(Document):
    program_name = StringField(required=True)
    subdomain    = StringField(required=True)
    url          = StringField(required=True)
    path         = StringField()
    params       = ListField(StringField())
    sources      = ListField(StringField())      # ["katana", "wayback-robots", ...]
    status_code  = IntField()
    created_date = DateTimeField(default=datetime.now())
    last_update  = DateTimeField(default=datetime.now())
    secret_scanned_at = DateTimeField()
    gf_scanned_at = DateTimeField()

    meta = {
        'indexes': [
            {'fields': ['program_name', 'url'], 'unique': True},
            {'fields': ['program_name', 'path']},
            {'fields': ['program_name', '-created_date']},
            {'fields': ['last_update']},
            {'fields': ['gf_scanned_at']},
        ]
    }

# --- مدل جدید: اندپوینت یکتا (سطح path، نه URL کامل) ---
class Endpoints(Document):
    program_name       = StringField(required=True)
    subdomain          = StringField(required=True)
    path               = StringField(required=True)
    example_url        = StringField()             # یه URL نمونه، برای اجرای x8 روش
    params             = ListField(StringField())          # مجموع همه‌ی پارامترها (کرال + x8)
    params_from_crawl  = ListField(StringField())
    params_from_x8     = ListField(StringField())
    x8_checked         = BooleanField(default=False)
    x8_last_checked    = DateTimeField()
    x8_failed_attempts = IntField(default=0)
    hit_count          = IntField(default=1)       # چندبار این path تو کرال دیده شده
    created_date       = DateTimeField(default=datetime.now)
    last_update        = DateTimeField(default=datetime.now())

    # Method/location provenance for every discovered parameter.
    # Each record: {"name": str, "method": str, "location": str,
    #               "source": "crawl" | "x8"}
    # location vocabulary: "query" | "body". Unsupported X8
    # injection points (path/headers/...) are never stored here.
    param_records      = ListField(DictField(), default=[])

    meta = {
        'indexes': [
            {'fields': ['program_name', 'subdomain', 'path'], 'unique': True},
            {'fields': ['x8_checked']},
            {'fields': ['program_name', '-created_date']},
            {'fields': ['-hit_count']},
        ]
    }

# --- XSS verification findings (production persistence) ---
# One document per processed XSS case, keyed by the deterministic
# case_id produced by XSSCaseBuilder. Presence of a row means the
# case was already verified: duplicate prevention is "skip when the
# case_id already exists" (idempotent re-runs).
class XssFindings(Document):
    """LEGACY / NON-AUTHORITATIVE (Phase P1).

    Historical World A persistence for the disabled watch_xss_verify
    job. Rows may carry POTENTIAL/INCONCLUSIVE statuses, free
    confidence values, and raw payload/evidence strings with no
    version pins. This collection is NEVER an authoritative security
    finding source: 5J findings are never written here, never read
    from here, and never upgraded/downgraded through here. The sole
    historical writer (watch_xss_verify.mongo_persist) belongs to a
    permanently disabled entrypoint. Do not add new writers; do not
    build dashboard/alert/store reads that treat these rows as
    findings. Historical data is preserved as-is; no production Mongo
    migration is introduced in this phase.
    """
    case_id            = StringField(required=True, unique=True)
    finding_id         = StringField()      # primary (first) finding; None when no finding was produced
    finding_ids        = ListField(StringField(), default=[])
    program_name       = StringField(required=True)
    subdomain          = StringField(required=True)
    path               = StringField()
    endpoint           = StringField()      # example_url the case executed against
    method             = StringField(required=True)
    parameter          = StringField()
    parameter_location = StringField(required=True)
    status             = StringField(required=True)   # CONFIRMED / POTENTIAL / INCONCLUSIVE
    confidence         = FloatField(default=0.0)
    finding_count      = IntField(default=0)
    findings           = ListField(DictField(), default=[])   # serialized XSSFinding payloads (evidence for reporting)
    verification_audit = DictField()        # bounded attempt/evidence counts from XSSVerificationAudit
    discovery_evidence = ListField(StringField(), default=[])
    runner             = StringField()      # producing job identity, e.g. "watch_xss_verify"
    created_at         = DateTimeField(default=datetime.now)
    updated_at         = DateTimeField(default=datetime.now)

    meta = {
        'indexes': [
            {'fields': ['program_name', 'status']},
            {'fields': ['-updated_at']},
        ]
    }


FINDING_SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")


class Finding(Document):
    program_name = StringField(required=True)
    scope        = StringField()
    target       = StringField(required=True)
    source       = StringField(required=True)   # nuclei | takeover | secret | content | openBot
    name         = StringField()
    severity     = StringField()
    matched      = StringField()
    extra        = DictField()
    first_seen   = DateTimeField(default=datetime.now)
    last_seen    = DateTimeField(default=datetime.now)
    status       = StringField(default="open")  # open | triaged | false_positive | fixed
    # OpenBot publication fields (optional for existing scanner rows).
    title               = StringField()
    description         = StringField()
    affected_endpoint   = StringField()
    http_method         = StringField()
    evidence_reference  = StringField()
    reproduction_steps  = StringField()
    impact              = StringField()
    validation_status   = StringField()
    agent_id            = StringField()
    agent_role          = StringField()
    task_id             = StringField()
    finding_id          = StringField()
    dedupe_key          = StringField()

    meta = {
        'indexes': [
            {'fields': ['program_name', 'severity']},
            {'fields': ['source']},
            {'fields': ['-first_seen']},
            {'fields': ['target', 'name'], 'unique': True},
            {'fields': ['dedupe_key'], 'unique': True, 'sparse': True,
             'name': 'dedupe_key_unique_sparse'},
        ]
    }


class ScopeRunStatus(Document):
    lane         = StringField(required=True)
    program_name = StringField(required=True)
    scope        = StringField(required=True)
    last_run     = DateTimeField()

    meta = {
        'indexes': [
            {'fields': ['lane', 'scope'], 'unique': True},
        ]
    }


def _bounded(value, limit):
    if value is None:
        return None
    text = str(value)
    return text[:limit]


def _bounded_extra(extra):
    out = {}
    for key, value in list((extra or {}).items())[:20]:
        if isinstance(value, (list, tuple)):
            out[str(key)] = [_bounded(v, 300) for v in list(value)[:10]]
        elif isinstance(value, (int, float, bool)) or value is None:
            out[str(key)] = value
        else:
            out[str(key)] = _bounded(value, 300)
    return out


def upsert_finding(obj):
    """Insert or refresh a Finding keyed on (target, name).

    Returns True only when this call created the row, so callers alert on
    first sight and never again for the same asset/check.
    """
    now = datetime.now()
    severity = obj.get("severity") or "unknown"
    if severity not in FINDING_SEVERITIES:
        severity = "unknown"
    result = Finding._get_collection().update_one(
        {"target": obj["target"], "name": obj.get("name") or ""},
        {
            "$set": {
                "last_seen": now,
                "severity": severity,
                "matched": _bounded(obj.get("matched"), 500) or "",
                "extra": _bounded_extra(obj.get("extra")),
            },
            "$setOnInsert": {
                "program_name": obj["program_name"],
                "scope": obj.get("scope") or "",
                "source": obj["source"],
                "first_seen": now,
                "status": "open",
            },
        },
        upsert=True,
    )
    return result.upserted_id is not None


# Upsert Programs
def upsert_program(program_name, scopes, ooscopes, config):
    program = Programs.objects(program_name=program_name).first()
    
    if program:
        # Update existing program fields
        program.scopes = scopes
        program.ooscopes = ooscopes
        program.config = config
        program.save()
        print(f"[{current_time()}] Synced program: {program.program_name}")
    else:
        # Create new program
        new_program = Programs(
            program_name=program_name,
            created_date=datetime.now(),
            scopes=scopes,
            ooscopes=ooscopes,
            config=config,
        )
        new_program.save()
        print(f"[{current_time()}] Inserted new program: {new_program.program_name}")

# Check if subdomain exists, if not insert, if yes update providers
def upsert_subdomain(program_name, subdomain_name, provider):
    program = Programs.objects(program_name=program_name).first()
    if get_domain_name(subdomain_name) not in program.scopes or subdomain_name in program.ooscopes:
        print(f"[{current_time()}] subdomain is not in scope: {subdomain_name}")
        return True
        
    existing = Subdomains.objects(program_name=program_name, subdomain=subdomain_name).first()
    if existing:
        if provider not in existing.providers:
            existing.providers.append(provider)
            existing.last_update = datetime.now()
            existing.save()
            print(f"[{current_time()}] Updated subdomain: {subdomain_name}")
        else:
            print(f"[{current_time()}] No update needed for subdomain: {subdomain_name}")
    else:
        new_subdomain = Subdomains(
            program_name=program_name,
            subdomain=subdomain_name,
            scope=get_domain_name(subdomain_name),
            providers=[provider],
            created_date=datetime.now(),
            last_update=datetime.now()
        )
        new_subdomain.save()
        print(f"[{current_time()}] Inserted new subdomain: {subdomain_name}")

def upsert_lives(obj):
    # Resolve program safely
    program = Programs.objects(scopes=obj.get('domain')).first()
    program_name = program.program_name if program else "Unknown"

    # Normalize input IPs
    new_ips = obj.get('ips') or []
    if not isinstance(new_ips, list):
        new_ips = [new_ips] if new_ips else []
    new_ips = [ip for ip in new_ips if ip]
    new_ips_sorted = sorted(new_ips)

    # Normalize CDN value
    allowed_cdns = {"Internal", "Cloudflare", "Cloudfront", "Fastly", "Akamai", "Normal"}
    new_cdn = (obj.get('cdn') or "").strip()
    if not new_cdn or new_cdn not in allowed_cdns:
        new_cdn = "Normal"

    existing = LiveSubdomains.objects(subdomain=obj.get('subdomain')).first()

    if existing:
        old_ips_sorted = sorted(existing.ips or [])
        old_cdn = (getattr(existing, "cdn", None) or "").strip() or "Normal"

        changed_ip = False
        changed_cdn = False
        # Update IPs if changed
        if new_ips_sorted != old_ips_sorted:
            existing.ips = new_ips_sorted
            changed_ip = True

        # Update CDN if changed
        if old_cdn != new_cdn:
            existing.cdn = new_cdn
            changed_cdn = True

        existing.last_update = datetime.now()
        existing.save()

        if changed_ip:
            record_change(program_name, obj.get('subdomain'), "ip_changed",
                          ", ".join(old_ips_sorted), ", ".join(new_ips_sorted))
            # notify_updated_live_subdomain_ip(obj.get('subdomain'), program_name)
            print(f"[{current_time()}] Updated Live subdomain: {obj.get('subdomain')} (ips changed)")
        if changed_cdn:
            record_change(program_name, obj.get('subdomain'), "cdn_changed",
                          old_cdn, new_cdn)
            # notify_updated_live_subdomain_cdn(obj.get('subdomain'), program_name, new_cdn)
            print(f"[{current_time()}] Updated Live subdomain: {obj.get('subdomain')} (cdn changed)")
        else:
            print(f"[{current_time()}] Live subdomain unchanged: {obj.get('subdomain')}")

    else:
        new_live_subdomain = LiveSubdomains(
            program_name=program_name,
            subdomain=obj.get('subdomain'),
            scope=obj.get('domain'),
            ips=new_ips_sorted,
            cdn=new_cdn,
            created_date=datetime.now(),
            last_update=datetime.now()
        )
        new_live_subdomain.save()
        record_change(program_name, obj.get('subdomain'), "new_live", "", new_cdn)
        # notify_new_live_subdomain(obj.get('subdomain'), program_name)
        print(f"[{current_time()}] Inserted new live subdomain: {obj.get('subdomain')}")

    return True

def upsert_http(obj):
    program = Programs.objects(scopes=obj.get('scope')).first()
    existing = Http.objects(subdomain=obj.get('subdomain')).first()
    program_name = (
        (existing.program_name if existing else None)
        or (program.program_name if program else "Unknown")
    )

    if existing:
        if obj.get('title') != existing.title:
            record_change(program_name, obj.get('subdomain'),
                          "title_changed", existing.title, obj.get('title'))
            print(f"[{current_time()}] Title changed for {obj.get('subdomain')}: {existing.title} -> {obj.get('title')}")
            existing.title = obj.get('title')

        if obj.get('status_code') != existing.status_code:
            record_change(program_name, obj.get('subdomain'),
                          "status_changed", existing.status_code, obj.get('status_code'))
            print(f"[{current_time()}] Status code changed for {obj.get('subdomain')}: {existing.status_code} -> {obj.get('status_code')}")
            existing.status_code = obj.get('status_code')

        old_tech = sorted(set(existing.tech or []))
        new_tech = sorted(set(obj.get('tech') or []))
        if old_tech != new_tech:
            record_change(program_name, obj.get('subdomain'),
                          "technology_changed", ", ".join(old_tech), ", ".join(new_tech))
            print(f"[{current_time()}] Tech changed for {obj.get('subdomain')}: {old_tech} -> {new_tech}")

        existing.ips = obj.get('ips')
        existing.tech = obj.get('tech')
        existing.headers = obj.get('headers')
        existing.url = obj.get('url')
        existing.final_url = obj.get('final_url')
        existing.favicon = obj.get('favicon')
        existing.last_update = datetime.now()
        existing.save()
    else:
        new_http = Http(
            program_name = program_name,
            subdomain    = obj.get('subdomain'),
            scope        = obj.get('scope'),
            ips          = obj.get('ips'),
            tech         = obj.get('tech'),
            title        = obj.get('title'),
            status_code  = obj.get('status_code'),
            headers      = obj.get('headers'),
            url          = obj.get('url'),
            final_url    = obj.get('final_url'),
            favicon      = obj.get('favicon'),
            created_date = datetime.now(),
            last_update  = datetime.now()
        )
        new_http.save()
        record_change(program_name, obj.get('subdomain'), "new_http", "", obj.get('status_code'))
        notify_new_http(obj.get('subdomain'), program_name)
        print(f"[{current_time()}] Inserted new http: {obj.get('subdomain')}")
    
    return True

def delete_program_and_related(program_name: str):
    # حذف تمام داده‌های وابسته
    sub_count = Subdomains.objects(program_name=program_name).delete()
    live_count = LiveSubdomains.objects(program_name=program_name).delete()
    http_count = Http.objects(program_name=program_name).delete()

    prog_count = Programs.objects(program_name=program_name).delete()

    print(
        f"[{current_time()}] Deleted program '{program_name}' | "
        f"Programs: {prog_count}, Subdomains: {sub_count}, "
        f"LiveSubdomains: {live_count}, Http: {http_count}"
    )

# --- جایگزین upsert_url قبلی کن (خط upsert_endpoint اضافه شده وسطش) ---
def upsert_url(program_name, subdomain, url, source):
    """
    ثبت یا آپدیت یک URL کشف‌شده از کرال، با استخراج خودکار پارامترهای query.
    هم‌زمان کالکشن Endpoints (سطح path، بدون انفجار حجم) رو هم آپدیت می‌کنه.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return False
 
    path = parsed.path or "/"
    params = sorted(set(parse_qs(parsed.query).keys()))
 
    # --- سطح endpoint (dedup شده بر اساس path، نه URL کامل) ---
    try:
        upsert_endpoint(program_name, subdomain, path, url, params)
    except Exception:
        pass
 
    existing = Urls.objects(program_name=program_name, url=url).first()
    if existing:
        changed = False
        if source not in (existing.sources or []):
            existing.sources = (existing.sources or []) + [source]
            changed = True
        new_params = set(params) - set(existing.params or [])
        if new_params:
            existing.params = sorted(set((existing.params or []) + params))
            changed = True
        if changed:
            existing.last_update = datetime.now()
            existing.save()
        return False
 
    Urls(
        program_name=program_name,
        subdomain=subdomain,
        url=url,
        path=path,
        params=params,
        sources=[source],
        created_date=datetime.now(),
        last_update=datetime.now()
    ).save()
    return True
 

_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_NUM_RE  = re.compile(r'^\d+$')
_HEX_RE  = re.compile(r'^[0-9a-fA-F]{16,}$')   # هش‌های طولانی (session id, hash, ...)
_ID_SLUG_RE = re.compile(r'^\d{4,}-.+$')
 
def normalize_path(path):
    """
    Replaces variable segments (numeric ID, UUID, hash, ID+slug) with a
    placeholder so /user/12345/profile and /user/67890/profile collapse into
    one endpoint, and so does /help/articles/123-title-en vs /help/articles/123-title-fr.
    """
    if not path:
        return "/"
    parts = path.split("/")
    normalized = []
    for seg in parts:
        if not seg:
            normalized.append(seg)
        elif _UUID_RE.match(seg):
            normalized.append("{uuid}")
        elif _ID_SLUG_RE.match(seg):
            normalized.append("{id}-slug")
        elif _NUM_RE.match(seg):
            normalized.append("{id}")
        elif _HEX_RE.match(seg):
            normalized.append("{hash}")
        else:
            normalized.append(seg)
    return "/".join(normalized)



# --- تغییر داخل upsert_endpoint: خط اول تابع رو اضافه کن ---
def upsert_endpoint(program_name, subdomain, path, url, params):
    path = normalize_path(path)   # <-- این خط رو اضافه کن، قبل از هر چیز دیگه

    existing = Endpoints.objects(program_name=program_name, subdomain=subdomain, path=path).first()
    if existing:
        changed = False
        if url and not existing.example_url:
            existing.example_url = url
        new_params = set(params) - set(existing.params_from_crawl or [])
        if new_params:
            existing.params_from_crawl = sorted(set((existing.params_from_crawl or []) + params))
            existing.params = sorted(set((existing.params or []) + params))
            _append_param_records(existing, new_params, method="GET", location="query", source="crawl")
            changed = True
            # Genuinely-new params only (never fired for routine updates).
            for p in sorted(new_params):
                record_change(program_name, subdomain, "new_parameter", "", p)
        existing.hit_count = (existing.hit_count or 0) + 1
        if changed:
            existing.last_update = datetime.now()
        existing.save()
        return False

    Endpoints(
        program_name=program_name,
        subdomain=subdomain,
        path=path,
        example_url=url,
        params=params,
        params_from_crawl=params,
        param_records=[
            {
                "name": p,
                "method": "GET",
                "location": "query",
                "source": "crawl",
            }
            for p in params
        ],
        hit_count=1,
    ).save()
    record_change(program_name, subdomain, "new_endpoint", "", path)
    for p in sorted(set(params)):
        record_change(program_name, subdomain, "new_parameter", "", p)
    return True


def _append_param_records(endpoint, param_names, *, method, location, source):
    """
    Append provenance records to an Endpoints row, deduplicated by
    the exact (name, method, location, source) tuple. Records use
    only the bounded deterministic schema:
        {"name": str, "method": str, "location": str, "source": str}
    """
    seen = set()
    for rec in (endpoint.param_records or []):
        if isinstance(rec, dict):
            seen.add(
                (
                    rec.get("name"),
                    rec.get("method"),
                    rec.get("location"),
                    rec.get("source"),
                )
            )
    records = list(endpoint.param_records or [])
    for name in sorted(param_names):
        key = (name, method, location, source)
        if key in seen:
            continue
        seen.add(key)
        records.append(
            {
                "name": name,
                "method": method,
                "location": location,
                "source": source,
            }
        )
    endpoint.param_records = records



# =========================DnsBrute===================================
# extends DnsBruteStatus with static/dynamic run tracking
# ==========================DnsBrute==================================

class DnsBruteStatus(Document):
    program_name      = StringField(required=True)
    domain            = StringField(required=True, unique=True)
    feasible          = BooleanField()          # None = never checked yet
    wildcard_ips      = ListField(StringField())
    last_checked      = DateTimeField()         # feasibility precheck
    last_static_run   = DateTimeField()         # watch_dns_static.py
    last_dynamic_run  = DateTimeField()         # watch_dns_dynamic.py

    meta = {
        'indexes': [
            {'fields': ['domain'], 'unique': True}
        ]
    }


def upsert_dns_brute_status(program_name, domain, feasible, wildcard_ips):
    existing = DnsBruteStatus.objects(domain=domain).first()
    if existing:
        existing.feasible = feasible
        existing.wildcard_ips = sorted(wildcard_ips)
        existing.last_checked = datetime.now()
        existing.save()
    else:
        DnsBruteStatus(
            program_name=program_name,
            domain=domain,
            feasible=feasible,
            wildcard_ips=sorted(wildcard_ips),
            last_checked=datetime.now(),
        ).save()


def mark_static_run(domain):
    DnsBruteStatus.objects(domain=domain).update_one(
        set__last_static_run=datetime.now(), upsert=True
    )


def mark_dynamic_run(domain):
    DnsBruteStatus.objects(domain=domain).update_one(
        set__last_dynamic_run=datetime.now(), upsert=True
    )


def get_feasible_domains_ordered(run_field):
    """
    Returns [(program_name, domain), ...] for domains marked feasible=True,
    ordered least-recently-run first for the given run_field
    ('last_static_run' or 'last_dynamic_run'). Never-run domains come first.
    """
    statuses = list(DnsBruteStatus.objects(feasible=True))
    statuses.sort(key=lambda s: getattr(s, run_field) or datetime.min)
    return [(s.program_name, s.domain) for s in statuses]


def get_feasible_domains_brute_ordered():
    """Feasible domains ordered for the continuous brute worker (watch_brute_worker.py).

    Ordered least-recently-*worked* first, where "worked" is the more recent of
    last_static_run / last_dynamic_run (the worker runs both for a domain in one
    turn, so the two timestamps move together). Never-worked domains sort first.
    Returns [(program_name, domain, last_worked_or_None), ...] so the worker can
    apply a cooldown without a second query.
    """
    out = []
    for s in DnsBruteStatus.objects(feasible=True):
        last_worked = max(
            [t for t in (s.last_static_run, s.last_dynamic_run) if t],
            default=None,
        )
        out.append((s.program_name, s.domain, last_worked))
    out.sort(key=lambda row: row[2] or datetime.min)
    return out

# ============================================================
# Add to db.py -- replaces the per-URL upsert_url() loop in crawl scripts
# with a single bulk_write per domain. This is what actually fixes the
# "MongoDB hangs on 2M URLs" problem -- one query+save per document does
# not scale, bulk_write with server-side $addToSet/$inc does.
# ============================================================

def bulk_store_crawl_results(entries):
    """
    entries: list of dicts {program_name, subdomain, url, path, params, source}
    (params already extracted from the query string by the caller)

    Upserts into both Urls (per full URL) and Endpoints (per normalized path,
    reusing normalize_path so /user/123 and /user/456 collapse into one row)
    using bulk_write, in batches, instead of one round-trip per document.

    Returns the number of genuinely new Urls documents created.
    """
    if not entries:
        return 0

    now = datetime.now()
    urls_coll = Urls._get_collection()
    ep_coll = Endpoints._get_collection()

    url_ops = []
    ep_agg = {}  # (program, subdomain, normalized_path) -> {params:set, example_url, count}

    for e in entries:
        params = e.get("params") or []

        url_ops.append(UpdateOne(
            {"program_name": e["program_name"], "url": e["url"]},
            {
                "$addToSet": {
                    "sources": e["source"],
                    "params": {"$each": params},
                },
                "$set": {
                    "subdomain": e["subdomain"],
                    "path": e["path"],
                    "last_update": now,
                },
                "$setOnInsert": {"created_date": now},
            },
            upsert=True
        ))

        norm_path = normalize_path(e["path"])
        key = (e["program_name"], e["subdomain"], norm_path)
        if key not in ep_agg:
            ep_agg[key] = {"params": set(params), "example_url": e["url"], "count": 1}
        else:
            ep_agg[key]["params"].update(params)
            ep_agg[key]["count"] += 1

    ep_ops = []
    for (program, subdomain, path), data in ep_agg.items():
        params = sorted(data["params"])
        # Crawler-observed query parameters carry GET/query
        # provenance. $addToSet dedupes by the exact record
        # (name, method, location, source).
        param_records = [
            {
                "name": p,
                "method": "GET",
                "location": "query",
                "source": "crawl",
            }
            for p in params
        ]
        ep_ops.append(UpdateOne(
            {"program_name": program, "subdomain": subdomain, "path": path},
            {
                "$addToSet": {
                    "params": {"$each": params},
                    "params_from_crawl": {"$each": params},
                    "param_records": {"$each": param_records},
                },
                "$set": {"example_url": data["example_url"], "last_update": now},
                "$inc": {"hit_count": data["count"]},
                "$setOnInsert": {"created_date": now, "x8_checked": False},
            },
            upsert=True
        ))

    BATCH = 2000
    new_urls = 0

    # Snapshot the existing endpoint state for the keys in this run BEFORE
    # writing, so new_endpoint / new_parameter events can be recorded for
    # genuinely new items only (never for routine hit-count updates).
    ep_keys = list(ep_agg.keys())
    ep_snapshot = _snapshot_endpoint_params(ep_keys)

    for i in range(0, len(url_ops), BATCH):
        try:
            result = urls_coll.bulk_write(url_ops[i:i + BATCH], ordered=False)
            new_urls += result.upserted_count
        except BulkWriteError as bwe:
            # ordered=False means Mongo still applied every valid op in the
            # batch -- only the bad ones failed. Log and keep going instead
            # of crashing the whole crawl run over a handful of bad documents.
            write_errors = bwe.details.get("writeErrors", [])
            print(f"[bulk_store_crawl_results] {len(write_errors)} Urls write errors "
                  f"in batch {i}-{i+BATCH} (continuing): "
                  f"{[we.get('errmsg', '')[:150] for we in write_errors[:3]]}")
            new_urls += bwe.details.get("nUpserted", 0)

    for i in range(0, len(ep_ops), BATCH):
        try:
            ep_coll.bulk_write(ep_ops[i:i + BATCH], ordered=False)
        except BulkWriteError as bwe:
            write_errors = bwe.details.get("writeErrors", [])
            print(f"[bulk_store_crawl_results] {len(write_errors)} Endpoints write errors "
                  f"in batch {i}-{i+BATCH} (continuing): "
                  f"{[we.get('errmsg', '')[:150] for we in write_errors[:3]]}")

    # Record change events for genuinely new endpoints / parameters.
    # ep_snapshot was taken before the write; if it failed (None) we skip
    # event recording to avoid spurious events.
    if ep_snapshot is not None:
        events = build_recon_events(ep_agg, ep_snapshot)
        if events:
            record_changes(events)

    return new_urls


def _snapshot_endpoint_params(keys):
    """Best-effort pre-read of existing endpoint params for the given
    (program, subdomain, path) keys. Returns a dict:
        {(program, subdomain, path): set(param_names)}
    for existing endpoints. A key absent from the dict means the endpoint
    did not exist (```$setOnInsert``` will create it).

    Chunked ($or of 300 clauses) so large crawl runs don't overload the
    query parser. Returns ``None`` on any exception (caller skips event
    recording for that run -- best-effort).
    """
    if not keys:
        return {}
    out = {}
    coll = Endpoints._get_collection()
    try:
        CHUNK = 300
        for i in range(0, len(keys), CHUNK):
            chunk = keys[i:i + CHUNK]
            clauses = [
                {"program_name": p, "subdomain": s, "path": pth}
                for (p, s, pth) in chunk
            ]
            for doc in coll.find(
                {"$or": clauses},
                {"program_name": 1, "subdomain": 1, "path": 1, "params": 1},
            ):
                key = (doc["program_name"], doc["subdomain"], doc["path"])
                out[key] = set(doc.get("params") or [])
    except Exception:
        print(f"[_snapshot_endpoint_params] snapshot failed -- skipping event recording")
        return None
    return out


def bulk_upsert_urls(entries):
    """URL-only bulk upsert (Urls collection, no Endpoints side effects).

    Used by sources whose history is too noisy to feed the x8 Endpoints pipeline
    (e.g. gau). entries: dicts {program_name, subdomain, url, path, params, source}.
    Returns the number of newly created Urls documents.
    """
    if not entries:
        return 0
    now = datetime.now()
    ops = [
        UpdateOne(
            {"program_name": e["program_name"], "url": e["url"]},
            {
                "$addToSet": {"sources": e["source"], "params": {"$each": e.get("params") or []}},
                "$set": {"subdomain": e["subdomain"], "path": e["path"], "last_update": now},
                "$setOnInsert": {"created_date": now},
            },
            upsert=True,
        )
        for e in entries
    ]
    created = 0
    coll = Urls._get_collection()
    for i in range(0, len(ops), 2000):
        try:
            created += coll.bulk_write(ops[i:i + 2000], ordered=False).upserted_count
        except BulkWriteError as bwe:
            created += bwe.details.get("nUpserted", 0)
    return created
