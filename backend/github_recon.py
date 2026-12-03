"""GitHub code-dorking recon (Phase 3): find leaked secrets, endpoints and mentions
of a program's domains in PUBLIC GitHub repositories.

OFF-TARGET: this only queries GitHub's API — it never touches the program's own
infrastructure, so there is zero scan/ban risk against the target (only GitHub's
own rate limits, which we respect with a sleep between searches).

Needs a (free) GitHub token. Provide it as env GITHUB_TOKEN, or a line
`GITHUB_TOKEN=...` in /etc/bughunt/github.env, or the file /root/.watch_github_token.
Without a token the GitHub code-search API is unusable, so run() no-ops and says so.

For every code hit it records a GithubFinding (repo + file + link). If the file is
small enough it is fetched and run through the SAME extractor as JS findings
(backend/js_findings.extract), so leaked keys/tokens/endpoints surface too.
"""
from __future__ import annotations

import base64
import os
import re
import time
from datetime import datetime

import requests
from mongoengine import Document
from mongoengine.fields import BooleanField, DateTimeField, IntField, StringField

from database.db import Programs, get_domain_name  # noqa: F401 (opens Mongo connection)
from database.change_events import record_change
from backend import js_findings

API = "https://api.github.com"
# polite: authenticated code search allows ~10 req/min; sleep keeps us under it
SEARCH_SLEEP = float(os.getenv("GH_SEARCH_SLEEP", "7"))
MAX_FILE_BYTES = 200_000
# dork suffixes appended to each apex domain
DORKS = ("", "password", "api_key", "apikey", "secret", "token",
         "authorization", "aws_access_key_id", "BEGIN RSA PRIVATE KEY")


class GithubFinding(Document):
    program_name = StringField(required=True)
    domain = StringField(required=True)
    query = StringField(default="")
    repo = StringField(required=True)          # owner/name
    file_path = StringField(required=True)
    html_url = StringField(default="")
    kind = StringField(default="mention", choices=("mention", "secret", "endpoint"))
    category = StringField(default="mention")
    value = StringField(default="")
    value_masked = StringField(default="")
    confidence = StringField(default="low")
    org_owned = BooleanField(default=False)    # repo belongs to the target's own GitHub org
    first_seen = DateTimeField(default=datetime.now)
    last_seen = DateTimeField(default=datetime.now)

    meta = {
        "collection": "github_findings",
        "indexes": [
            {"fields": ["program_name", "repo", "file_path", "kind", "category", "value"],
             "unique": True},
            {"fields": ["program_name", "kind", "-last_seen"]},
        ],
    }


def token():
    t = os.getenv("GITHUB_TOKEN", "").strip()
    if t:
        return t
    for path in ("/opt/watch/config/github.env", "/etc/bughunt/github.env",
                 os.path.expanduser("~/.watch_github_token")):
        try:
            txt = open(path).read()
        except Exception:
            continue
        for line in txt.splitlines():
            line = line.strip()
            if line.startswith("GITHUB_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
            if line and "=" not in line and not line.startswith("#"):
                return line  # bare token file
    return ""


def _apex_domains(program_doc) -> list[str]:
    out = set()
    for s in (program_doc.scopes or []):
        host = str(s or "").lstrip("*.").strip().lower()
        if not host or "/" in host:
            continue
        apex = get_domain_name("http://" + host) if "." in host else ""
        if apex and "." in apex:
            out.add(apex)
    return sorted(out)


# ---- precision filters: keep only real signal, drop library/test/doc noise ----
# A hit is "real" if it is in the target's OWN GitHub org, OR a leaked secret/
# endpoint sits in a file that also names an in-scope domain. Everything else
# (certificate libs that merely mention the domain, public test datasets, docs)
# is noise and is dropped before it ever reaches the DB.
_NOISE_PATH_RE = re.compile(
    r"(^|/)(tests?|specs?|__tests__|examples?|samples?|fixtures?|mocks?|demos?|"
    r"vendor|node_modules|third_?party|testdata|dist|build|docs?)(/|$)"
    r"|(random-urls|/example|/sample|\.min\.)",
    re.I,
)
_DOC_EXT_RE = re.compile(r"\.(md|markdown|rst|txt|adoc|html?)$", re.I)
# obvious placeholder/doc keys that are not real leaks (AWS docs key, etc.)
_PLACEHOLDER_RE = re.compile(r"EXAMPLE|XXXX|YOUR_|PLACEHOLDER|CHANGEME|TODO|DUMMY|FAKE|TEST", re.I)


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _brand_tokens(program_doc, apexes) -> set[str]:
    """Target-agnostic owner labels for this program: its name + each apex's SLD."""
    toks = set()
    pn = _norm(program_doc.program_name)
    if len(pn) >= 3:
        toks.add(pn)
    for apex in apexes:
        n = _norm(apex.split(".")[0])
        if len(n) >= 3:
            toks.add(n)
    return toks


def _is_org_owned(repo: str, tokens: set[str]) -> bool:
    owner = _norm(repo.split("/", 1)[0])
    if not owner:
        return False
    for t in tokens:
        if owner == t:
            return True
        if len(t) >= 4 and (owner.startswith(t) or t.startswith(owner)):
            return True
    return False


def _host_in_scope(url: str, apexes) -> bool:
    host = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url or "").split("/", 1)[0].split(":", 1)[0].lower()
    return bool(host) and any(host == a or host.endswith("." + a) for a in apexes)


def _headers(tok):
    return {"Authorization": f"token {tok}", "Accept": "application/vnd.github.v3+json",
            "User-Agent": "watch-recon"}


def _upsert(program, domain, query, repo, path, html_url, kind, category,
            value, masked, conf, org_owned=False) -> bool:
    now = datetime.now()
    existing = GithubFinding.objects(program_name=program, repo=repo, file_path=path,
                                     kind=kind, category=category, value=value).first()
    if existing:
        existing.update(set__last_seen=now, set__html_url=html_url,
                        set__org_owned=org_owned, set__confidence=conf)
        return False
    GithubFinding(program_name=program, domain=domain, query=query, repo=repo,
                  file_path=path, html_url=html_url, kind=kind, category=category,
                  value=value, value_masked=masked, confidence=conf, org_owned=org_owned,
                  first_seen=now, last_seen=now).save()
    if kind == "secret" and conf in ("high", "medium"):
        try:
            record_change(program, repo, "github_secret",
                          new_value=f"{category}: {masked} in {repo}/{path}")
        except Exception:
            pass
    return True


def _fetch_file(item, tok):
    """Fetch a code-search hit's file content (base64 → text), bounded."""
    try:
        r = requests.get(item["url"], headers=_headers(tok), timeout=25)
        if r.status_code != 200:
            return ""
        data = r.json()
        if data.get("encoding") != "base64" or int(data.get("size") or 0) > MAX_FILE_BYTES:
            return ""
        return base64.b64decode(data.get("content") or "").decode("utf-8", "replace")
    except Exception:
        return ""


def run(program: str | None = None, max_queries: int = 40, fetch_files: bool = True) -> dict:
    tok = token()
    if not tok:
        return {"error": "no GITHUB_TOKEN configured (env, /etc/bughunt/github.env, or ~/.watch_github_token)"}
    q = {}
    if program:
        q["program_name"] = program
    totals = {"queries": 0, "hits": 0, "mentions": 0, "secrets": 0,
              "endpoints": 0, "org_owned": 0, "new": 0}
    done = 0
    for p in Programs.objects(**q):
        apexes = _apex_domains(p)
        tokens = _brand_tokens(p, apexes)
        for domain in apexes:
            for dork in DORKS:
                if done >= max_queries:
                    return totals
                query = f'"{domain}" {dork}'.strip()
                try:
                    r = requests.get(f"{API}/search/code", headers=_headers(tok),
                                     params={"q": query, "per_page": 20}, timeout=25)
                except Exception:
                    continue
                done += 1
                totals["queries"] += 1
                if r.status_code == 403:  # rate limited — back off and stop this run
                    time.sleep(SEARCH_SLEEP * 2)
                    return {**totals, "note": "github rate limit hit; partial run"}
                if r.status_code != 200:
                    time.sleep(SEARCH_SLEEP)
                    continue
                for item in (r.json().get("items") or []):
                    repo = (item.get("repository") or {}).get("full_name") or ""
                    path = item.get("path") or ""
                    html = item.get("html_url") or ""
                    if not repo or not path:
                        continue
                    totals["hits"] += 1
                    org_owned = _is_org_owned(repo, tokens)
                    noisy = bool(_NOISE_PATH_RE.search(path) or _DOC_EXT_RE.search(path))
                    # Drop unrelated noise outright: not our org AND a test/doc/vendor file.
                    if not org_owned and noisy:
                        continue
                    # Mentions are signal only when the repo is the target's own org.
                    if org_owned and _upsert(p.program_name, domain, query, repo, path, html,
                                             "mention", "org_repo", f"{repo}/{path}",
                                             f"{repo}/{path}", "high", org_owned=True):
                        totals["mentions"] += 1
                        totals["org_owned"] += 1
                        totals["new"] += 1
                    if not fetch_files:
                        continue
                    body = _fetch_file(item, tok)
                    if not body:
                        continue
                    in_scope_file = any(a in body.lower() for a in apexes)
                    for f in js_findings.extract(body):
                        val, cat = f["value"], f["category"]
                        if f["kind"] == "secret":
                            # placeholder/doc keys and keys in unrelated repos are noise
                            if _PLACEHOLDER_RE.search(val):
                                continue
                            if not (org_owned or in_scope_file):
                                continue
                            conf = "high" if org_owned else "medium"
                            masked = js_findings._mask(val)
                        else:  # endpoint
                            if org_owned:
                                conf = "high"
                            elif cat == "absolute_url" and _host_in_scope(val, apexes):
                                conf = "medium"
                            else:
                                continue  # bare path from a stranger's repo / off-scope host
                            masked = val[:120]
                        if _upsert(p.program_name, domain, query, repo, path, html,
                                   f["kind"], cat, val, masked, conf, org_owned=org_owned):
                            totals[f["kind"] + "s"] += 1
                            totals["new"] += 1
                time.sleep(SEARCH_SLEEP)
    return totals
