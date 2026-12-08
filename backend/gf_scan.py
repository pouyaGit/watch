#!/usr/bin/env python3
"""gf pattern matching over collected Urls.

Logic for the /ui/gf page and the `gf` heavy lane. Reads gf pattern JSON files
from /opt/watch/gf/patterns (shared with the `gf` CLI via ~/.gf), greps them over
the Urls collection, and stores hits in GfMatch. Scanning is incremental
(Urls.gf_scanned_at) and bounded, because the corpus is ~11M URLs.
"""
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime

from mongoengine import Document
from mongoengine.fields import DateTimeField, StringField

from backend.tasks_registry import PROJECT_ROOT
from database.db import Urls

PATTERNS_DIR = os.path.join(PROJECT_ROOT, "gf", "patterns")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class GfMatch(Document):
    program_name = StringField(required=True)
    subdomain    = StringField()
    url          = StringField(required=True)
    pattern      = StringField(required=True)
    first_seen   = DateTimeField(default=datetime.now)
    last_seen    = DateTimeField(default=datetime.now)

    meta = {
        "indexes": [
            {"fields": ["program_name", "url", "pattern"], "unique": True},
            {"fields": ["pattern"]},
            {"fields": ["program_name", "pattern"]},
            {"fields": ["-first_seen"]},
        ]
    }


def _safe_path(name):
    if not name or not _NAME_RE.match(name):
        raise ValueError("invalid pattern name")
    return os.path.join(PATTERNS_DIR, name + ".json")


def list_pattern_names():
    try:
        return sorted(f[:-5] for f in os.listdir(PATTERNS_DIR) if f.endswith(".json"))
    except FileNotFoundError:
        return []


def read_pattern(name):
    with open(_safe_path(name), encoding="utf-8") as fh:
        return fh.read()


def _patterns_of(name):
    with open(_safe_path(name), encoding="utf-8") as fh:
        d = json.load(fh)
    pats = d.get("patterns")
    if not pats and d.get("pattern"):
        pats = [d["pattern"]]
    return [p for p in (pats or []) if p]


def write_pattern(name, text):
    """Validate the JSON + every regex, then persist. Raises on bad input."""
    d = json.loads(text)
    pats = d.get("patterns") or ([d["pattern"]] if d.get("pattern") else [])
    if not pats:
        raise ValueError("pattern file needs a non-empty 'patterns' list")
    for p in pats:
        re.compile(p)
    with open(_safe_path(name), "w", encoding="utf-8") as fh:
        fh.write(text)


def delete_pattern(name):
    os.remove(_safe_path(name))


def pattern_counts():
    pipeline = [{"$group": {"_id": "$pattern", "n": {"$sum": 1}}}]
    return {d["_id"]: d["n"] for d in GfMatch._get_collection().aggregate(pipeline)}


def _grep(url_file, pats):
    with tempfile.NamedTemporaryFile("w", suffix=".pat", delete=False, encoding="utf-8") as pf:
        pf.write("\n".join(pats) + "\n")
        patfile = pf.name
    try:
        proc = subprocess.run(["grep", "-iEf", patfile, url_file],
                              capture_output=True, text=True, timeout=180)
        return [ln for ln in proc.stdout.splitlines() if ln]
    except subprocess.TimeoutExpired:
        return []
    finally:
        os.unlink(patfile)


def scan(program=None, patterns=None, max_urls=50000, log=print):
    """Scan one bounded batch of not-yet-scanned Urls. Returns (urls, matches)."""
    names = patterns or list_pattern_names()
    q = Urls.objects(gf_scanned_at=None)
    if program:
        q = q.filter(program_name=program)
    docs = list(q.only("id", "program_name", "subdomain", "url").limit(max_urls))
    if not docs:
        return 0, 0
    meta = {}
    uf = tempfile.NamedTemporaryFile("w", suffix=".urls", delete=False, encoding="utf-8")
    for d in docs:
        if d.url:
            uf.write(d.url + "\n")
            meta[d.url] = (d.program_name, d.subdomain)
    uf.close()
    matches = 0
    try:
        for name in names:
            pats = _patterns_of(name)
            if not pats:
                continue
            for u in _grep(uf.name, pats):
                pm = meta.get(u)
                if not pm:
                    continue
                prog, sub = pm
                GfMatch._get_collection().update_one(
                    {"program_name": prog, "url": u, "pattern": name},
                    {"$set": {"last_seen": datetime.now()},
                     "$setOnInsert": {"subdomain": sub, "first_seen": datetime.now()}},
                    upsert=True,
                )
                matches += 1
    finally:
        os.unlink(uf.name)
    Urls.objects(id__in=[d.id for d in docs]).update(set__gf_scanned_at=datetime.now())
    log(f"[gf] batch: {len(docs)} urls, {matches} matches, {len(names)} patterns")
    return len(docs), matches
