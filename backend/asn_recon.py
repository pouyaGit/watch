"""ASN / CIDR passive asset expansion (Phase 4).

Finds the IP RANGES a program's organisation actually owns — the non-DNS attack
surface (hosts with no subdomain pointing at them). 100% PASSIVE: it reads the
resolved IPs Watch already stored for live hosts (Http.ips), maps each to its
ASN + announced prefix via Team Cymru's DNS whois (and RIPEstat for the ASN name
and the full prefix list), and records the org-owned ranges. It never scans or
probes the target, so there is no ban risk; turning a range into live hosts
(httpx/port-scan) is left to the operator's judgement, not done here.

Cloud/CDN ASNs (Cloudflare, AWS, Google, Akamai, Fastly…) are flagged is_cloud so
shared-infra ranges don't get mistaken for the org's own space.
"""
from __future__ import annotations

import os
import re
import subprocess
from datetime import datetime

import requests
from mongoengine import Document
from mongoengine.fields import (BooleanField, DateTimeField, ListField, StringField)

from database.db import Http  # noqa: F401 (opens Mongo connection)

RIPE = "https://stat.ripe.net/data/announced-prefixes/data.json"
MAX_IPS = int(os.getenv("ASN_MAX_IPS", "400"))
MAX_RIPE_PREFIXES = 500

# ASNs / org-name keywords that mean shared cloud/CDN (not the org's own range).
_CLOUD_KEYWORDS = re.compile(
    r"(?i)\b(cloudflare|amazon|aws|google|azure|microsoft|akamai|fastly|"
    r"fastlylb|incapsula|imperva|sucuri|cloudfront|digitalocean|linode|"
    r"ovh|hetzner|leaseweb|gcore|vercel|netlify|heroku|oracle|alibaba|"
    r"tencent|stackpath|cdn77|bunnycdn|edgecast|limelight|cachefly)\b")


class AsnRange(Document):
    program_name = StringField(required=True)
    asn = StringField(required=True)
    org_name = StringField(default="")
    prefix = StringField(required=True)          # one announced CIDR
    country = StringField(default="")
    is_cloud = BooleanField(default=False)
    seed_ips = ListField(StringField(), default=list)   # our IPs that live in this ASN
    first_seen = DateTimeField(default=datetime.now)
    last_seen = DateTimeField(default=datetime.now)

    meta = {
        "collection": "asn_ranges",
        "indexes": [
            {"fields": ["program_name", "asn", "prefix"], "unique": True},
            {"fields": ["program_name", "is_cloud", "asn"]},
        ],
    }


def _dig_txt(name: str) -> str:
    try:
        out = subprocess.run(["dig", "+short", "TXT", name], capture_output=True,
                             text=True, timeout=12).stdout.strip()
        return out.strip().strip('"')
    except Exception:
        return ""


def _cymru_ip(ip: str):
    """(asn, prefix, country) for an IPv4 via Team Cymru origin DNS whois."""
    octs = ip.split(".")
    if len(octs) != 4 or not all(o.isdigit() for o in octs):
        return None
    rec = _dig_txt(".".join(reversed(octs)) + ".origin.asn.cymru.com")
    if not rec:
        return None
    # "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
    parts = [p.strip() for p in rec.split("|")]
    if len(parts) < 3:
        return None
    asn = parts[0].split()[0] if parts[0] else ""
    return (asn, parts[1], parts[2]) if asn else None


def _cymru_name(asn: str) -> str:
    rec = _dig_txt(f"AS{asn}.asn.cymru.com")
    if not rec:
        return ""
    parts = [p.strip() for p in rec.split("|")]
    return parts[-1] if parts else ""


def _ripe_prefixes(asn: str) -> list[str]:
    try:
        r = requests.get(RIPE, params={"resource": f"AS{asn}"}, timeout=25)
        if r.status_code != 200:
            return []
        pfx = r.json().get("data", {}).get("prefixes", []) or []
        return [p.get("prefix") for p in pfx[:MAX_RIPE_PREFIXES] if p.get("prefix")]
    except Exception:
        return []


def _program_ips(program: str) -> dict:
    """{ip: set(hostnames)} from Watch's live-host records for one program."""
    ips: dict[str, set] = {}
    for h in Http.objects(program_name=program).only("ips", "subdomain"):
        for ip in (h.ips or []):
            ip = str(ip or "").strip()
            if ip and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                ips.setdefault(ip, set()).add(h.subdomain or "")
    return ips


def _upsert(program, asn, org, prefix, country, is_cloud, seed_ip):
    now = datetime.now()
    doc = AsnRange.objects(program_name=program, asn=asn, prefix=prefix).first()
    if doc:
        doc.update(set__last_seen=now, set__org_name=org, set__country=country,
                   set__is_cloud=is_cloud, add_to_set__seed_ips=seed_ip)
        return False
    AsnRange(program_name=program, asn=asn, org_name=org, prefix=prefix, country=country,
             is_cloud=is_cloud, seed_ips=[seed_ip] if seed_ip else [],
             first_seen=now, last_seen=now).save()
    return True


def run(program: str, max_ips: int = MAX_IPS) -> dict:
    ips = _program_ips(program)
    totals = {"program": program, "ips": 0, "asns": 0, "ranges": 0, "org_ranges": 0, "new": 0}
    asn_cache: dict[str, dict] = {}
    seen_asn: set[str] = set()
    for ip in list(ips)[:max_ips]:
        totals["ips"] += 1
        info = _cymru_ip(ip)
        if not info:
            continue
        asn, seen_prefix, country = info
        if asn not in asn_cache:
            name = _cymru_name(asn)
            is_cloud = bool(_CLOUD_KEYWORDS.search(name))
            # enrich org-owned ASNs with their full announced prefix list
            prefixes = [] if is_cloud else _ripe_prefixes(asn)
            asn_cache[asn] = {"name": name, "is_cloud": is_cloud, "prefixes": prefixes}
            seen_asn.add(asn)
        meta = asn_cache[asn]
        # always record the prefix this IP sits in
        if _upsert(program, asn, meta["name"], seen_prefix, country, meta["is_cloud"], ip):
            totals["new"] += 1
        totals["ranges"] += 1
        # for org-owned ASNs, also record every announced prefix (new surface)
        if not meta["is_cloud"]:
            for pfx in meta["prefixes"]:
                if pfx == seen_prefix:
                    continue
                if _upsert(program, asn, meta["name"], pfx, country, False, ""):
                    totals["new"] += 1
                    totals["org_ranges"] += 1
    totals["asns"] = len(seen_asn)
    return totals
