"""Owned-object id extractor (target-agnostic, offline).

The root authed-capture lane records the app's own authenticated API responses
as evidence, and the response EXCERPT holds real owned objects (e.g. an array of
objects each with an `id`/uuid). This lane parses those excerpts offline, pulls
the owner's object ids, synthesises the per-object REST URL (`{listing}/{id}`)
and writes a `target_intel` row carrying `observed_object_ids` for it — which the
already-scheduled `owned_idor_chain` then turns into a two-account read-only
compare (account B requests account A's object url; a 200 with A's data is a
BOLA/IDOR finding, a 403/404 is correct scoping).

Pure file+DB work: it reads capture evidence JSON and writes Target Intel. It
makes no network request and performs no mutation. Target-agnostic: program and
host come from the evidence; nothing is hardcoded. Dry-run by default.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import time
from urllib.parse import urlsplit

import sys
sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import auth, db  # noqa: E402

EVIDENCE_DIR = "/opt/watch/reports/bug-hunters/evidence/browser"
MAX_AGE_H = 12
MAX_IDS_PER_ENDPOINT = 6
MAX_URLS = 60

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUM = re.compile(r"^\d{3,}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
# field names whose value is a per-object handle worth an IDOR test
_ID_FIELD = re.compile(r"^(?:id|uuid|guid|[a-z_]*_id|[a-z_]*Id|objectId|recordId|"
                       r"orderId|certId|documentId|itemId|key)$")
# listing path must not be a self/identity endpoint (reading it as B gives B's own)
_SELF = re.compile(r"/(?:me|self|profile|auth|session|locales?|environment|config|"
                   r"status|license|feature|setting)s?/?$", re.I)


def _is_handle(v) -> bool:
    s = str(v or "").strip()
    return bool(_UUID.match(s) or _NUM.match(s) or _HEX.match(s))


def _ids_from(obj) -> list[str]:
    """Collect per-object handle values from a parsed JSON array/object."""
    out: list[str] = []
    items = obj if isinstance(obj, list) else [obj]
    for it in items:
        if not isinstance(it, dict):
            continue
        for k, v in it.items():
            if _ID_FIELD.match(str(k)) and _is_handle(v):
                out.append(str(v))
    # de-dup, keep order
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x); uniq.append(x)
    return uniq


# Fields whose value is a per-object link the API itself hands back (the real,
# non-synthesised per-object URL — preferred over {listing}/{id} guessing).
_LINK_FIELD = re.compile(r"^(?:url|href|self|link|detail|detail_?url|location|"
                         r"resource_?url|api_?url|_?links?)$", re.I)
# A per-object link must embed a concrete id segment to be an IDOR candidate.
_URL_WITH_ID = re.compile(r"/(?:\d{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{8,}|[0-9a-fA-F]{16,})(?:/|$|\?)")


def _links_from(obj, host: str) -> list[str]:
    """Real per-object URLs the API returned inside the listing objects, on the
    SAME authenticated host and carrying a concrete id segment. No guessing."""
    out: list[str] = []

    def _walk(v):
        if isinstance(v, str):
            s = v.strip()
            if s.startswith("/") and not s.startswith("//"):
                s = f"https://{host}{s}"
            if s.startswith(f"https://{host}") and _URL_WITH_ID.search(urlsplit(s).path):
                out.append(s.split("?", 1)[0])
        elif isinstance(v, dict):
            for vv in v.values():
                _walk(vv)
        elif isinstance(v, list):
            for vv in v[:10]:
                _walk(vv)

    items = obj if isinstance(obj, list) else [obj]
    for it in items:
        if not isinstance(it, dict):
            continue
        for k, v in it.items():
            if _LINK_FIELD.match(str(k)):
                _walk(v)
    seen, uniq = set(), []
    for u in out:
        if u not in seen:
            seen.add(u); uniq.append(u)
    return uniq


def _parse_excerpt(excerpt: str):
    e = (excerpt or "").strip()
    if not e or e[0] not in "[{":
        return None
    # The excerpt is a truncated body; try as-is, then trim to the last complete
    # object so a cut-off array still parses its first element(s).
    try:
        return json.loads(e)
    except Exception:
        pass
    m = e.rfind("}")
    if e[0] == "[" and m > 0:
        for close in (e[:m + 1] + "]", e[:m + 1]):
            try:
                return json.loads(close)
            except Exception:
                continue
    return None


def run(*, apply: bool = False) -> dict:
    cutoff = time.time() - MAX_AGE_H * 3600
    ti = db.db()["target_intel"]
    written: list[dict] = []
    seen_urls: set[str] = set()
    files = sorted(glob.glob(os.path.join(EVIDENCE_DIR, "*.json")),
                   key=os.path.getmtime, reverse=True)
    for path in files:
        if len(written) >= MAX_URLS:
            break
        try:
            if os.path.getmtime(path) < cutoff:
                break  # sorted newest-first: older ones only past here
            doc = json.load(open(path))
        except Exception:
            continue
        host = str(doc.get("host") or "").lower()
        if not host:
            continue
        program = db.resolve_watch_program(host)
        if not program or not auth.host_in_program_scope(program, host):
            continue
        for cap in (doc.get("captures") or []):
            if len(written) >= MAX_URLS:
                break
            if str(cap.get("method") or "GET").upper() != "GET":
                continue
            if str(cap.get("status") or "") != "200":
                continue
            cap_url = str(cap.get("url") or "").split("?", 1)[0].rstrip("/")
            if not cap_url.startswith("https://"):
                continue
            parsed = _parse_excerpt(cap.get("excerpt") or "")

            # Candidate per-object URLs, best source first:
            # (1) REAL — the SPA fetched this exact per-object url (id in path).
            # (2) REAL — a per-object link the API returned inside the data.
            # (3) SYNTH — {listing}/{id} guess (fallback; may 404 on flat lists).
            cands: list[tuple[str, str, str]] = []  # (url, oid, source)
            m = _URL_WITH_ID.search(urlsplit(cap_url).path)
            if m and not _SELF.search(urlsplit(cap_url).path):
                cands.append((cap_url, m.group(0).strip("/?"), "fetched"))
            if parsed is not None:
                for link in _links_from(parsed, host)[:MAX_IDS_PER_ENDPOINT]:
                    lm = _URL_WITH_ID.search(urlsplit(link).path)
                    cands.append((link, lm.group(0).strip("/?") if lm else "", "api_link"))
                if not _SELF.search(urlsplit(cap_url).path):
                    for oid in _ids_from(parsed)[:MAX_IDS_PER_ENDPOINT]:
                        cands.append((f"{cap_url}/{oid}", oid, "synth"))

            for obj_url, oid, source in cands:
                if len(written) >= MAX_URLS:
                    break
                if not obj_url.startswith(f"https://{host}") or obj_url in seen_urls:
                    continue
                seen_urls.add(obj_url)
                norm = urlsplit(obj_url).path
                rec = {"program": program, "host": host, "endpoint": obj_url,
                       "normalized_endpoint": norm, "observed_object_ids": [oid] if oid else [],
                       "source": source}
                if not apply:
                    written.append({**rec, "action": "would_write"})
                    continue
                iid = "oix-" + hashlib.sha1(
                    f"{program}|{obj_url}".encode("utf-8")).hexdigest()[:24]
                ti.update_one(
                    {"program": program, "endpoint": obj_url},
                    {"$set": {"program": program, "host": host, "endpoint": obj_url,
                              "normalized_endpoint": norm,
                              "observed_object_ids": [oid] if oid else [],
                              "authentication_required": True, "methods": ["GET"],
                              "method": "GET", "observed_status": 200,
                              "discovery_source": "object_id_extract",
                              "extract_source": source,
                              "last_observed": db.utcnow()},
                     "$setOnInsert": {"first_seen": db.utcnow(), "intel_id": iid}},
                    upsert=True)
                written.append({**rec})
    from collections import Counter
    return {"apply": apply, "per_object_urls": len(written),
            "by_source": dict(Counter(w.get("source") for w in written)),
            "sample": written[:12]}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Extract owned-object ids -> per-object IDOR fuel")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply), ensure_ascii=False, default=str, indent=1))
