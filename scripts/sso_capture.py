"""SSO app-tier capture (target-agnostic, root).

The reachable authenticated hosts are identity PORTALS (accounts.digicert.com,
mein.wien.gv.at) whose objects are thin; the owner-scoped objects live in the
app tier behind SSO (CertCentral at www.digicert.com / one.digicert.com). The
portal session can mint an app-tier session by following the app's own OIDC/SSO
entry URL. This lane does exactly that, read-only, as ROOT (Vault is root-only):
it seeds the portal account's cookies into a fresh browser, navigates the SSO
entry URL, lets the SSO complete and the app SPA load, and records the app's own
authenticated per-object API responses (full body via page.on("response")) as
owned-object IDOR fuel in target_intel — which owned_idor_chain then tests.

Behaviour-driven: the SSO entry URLs come from the portal's own captured
application listing (the `url`/`full_url` fields), not hardcoded. Per program it
uses the portal account + the app hosts already in program scope. Read-only; no
mutation. Dry-run by default.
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

from bughunt import auth, config, db, guard, vault  # noqa: E402

EVIDENCE_DIR = "/opt/watch/reports/bug-hunters/evidence/browser"
ROLE = "WATCH_IDOR_BAC"
NAV_WAIT_MS = 12000
MAX_RESP = 120
MAX_FUEL = 40

_URL_WITH_ID = re.compile(r"/(?:\d{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{8,}|[0-9a-fA-F]{16,})(?:/|$|\?)")
_SELF = re.compile(r"/(?:me|self|profile|auth|session|locales?|environment|config|"
                   r"status|license|feature|setting|logout|login|oidc|token)s?/?$", re.I)
_ID_FIELD = re.compile(r"^(?:id|uuid|guid|[a-z_]*_id|objectId|orderId|certId|serial|"
                       r"documentId|itemId|requestId|key)$", re.I)
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUM = re.compile(r"^\d{3,}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")


def _handle(v) -> bool:
    s = str(v or "").strip()
    return bool(_UUID.match(s) or _NUM.match(s) or _HEX.match(s))


def _sso_entries(program: str, portal_host: str) -> list[str]:
    """SSO/app entry URLs the portal itself advertised (application listing urls),
    plus any already-captured app-host page. Same-program app hosts only."""
    entries: list[str] = []
    for path in sorted(glob.glob(os.path.join(EVIDENCE_DIR, "*.json")),
                       key=os.path.getmtime, reverse=True)[:30]:
        try:
            doc = json.load(open(path))
        except Exception:
            continue
        if str(doc.get("host") or "").lower() != portal_host:
            continue
        for cap in (doc.get("captures") or []):
            for u in re.findall(r'"(?:url|full_url)":\s*"(https://[^"]+)"',
                                cap.get("excerpt") or ""):
                h = (urlsplit(u).hostname or "").lower()
                if h and h != portal_host and auth.host_in_program_scope(program, h):
                    entries.append(u)
    # de-dup, cap
    seen, out = set(), []
    for u in entries:
        k = u.split("?", 1)[0]
        if k not in seen:
            seen.add(k); out.append(u)
    return out[:4]


def _portal(program: str):
    """(portal_host, account, storage_state) for a program's first active portal
    session, read from the root-only Vault."""
    col = db.auth_sessions()
    for s in col.find({"status": "active"}, {"target": 1, "account": 1,
                                             "storage_state_handle": 1}):
        host = str(s.get("target") or "").lower()
        if db.resolve_watch_program(host) != program:
            continue
        acc = s.get("account")
        if not auth.session_active(host, acc):
            continue
        try:
            state = vault.get_state(s.get("storage_state_handle") or f"{host}-{acc}")
        except Exception:
            state = None
        if isinstance(state, dict) and (state.get("cookies") or state.get("origins")):
            return host, acc, state
    return None, None, None


def _mk_task(program: str, entry: str, portal_host: str, account: str, scope: list[str]) -> str:
    from bughunt import tasks
    doc, _ = tasks.create(
        program=program, asset=(urlsplit(entry).hostname or "").lower(), endpoint=entry,
        category="WATCH_IDOR_BAC", agent_role=ROLE,
        title=f"SSO app-tier capture: {urlsplit(entry).hostname}",
        brief="[sso app-tier capture] root-side read-only SSO navigation to map owned-object APIs.",
        auth_required=True, auth_target=portal_host, auth_account=account,
        authenticated_account=account, quality_gate_passed=True,
        created_by="sso_capture",
        metadata={"source": "sso_capture", "populate_intent": True, "idor_intent": True,
                  "session_host": portal_host, "owner_account": account})
    tid = doc.get("task_id")
    from datetime import timedelta
    db.tasks().update_one({"task_id": tid}, {"$set": {
        "status": "running", "scope_hosts": scope,
        "budget": {"max_requests": 200, "requests_used": 0},
        "deadline": db.utcnow() + timedelta(hours=1)}})
    return tid


def _write_fuel(program: str, host: str, obj_url: str, oid: str) -> None:
    ti = db.db()["target_intel"]
    norm = urlsplit(obj_url).path
    iid = "sso-" + hashlib.sha1(f"{program}|{obj_url}".encode()).hexdigest()[:24]
    ti.update_one({"program": program, "endpoint": obj_url},
        {"$set": {"program": program, "host": host, "endpoint": obj_url,
                  "normalized_endpoint": norm, "observed_object_ids": [oid] if oid else [],
                  "authentication_required": True, "methods": ["GET"], "method": "GET",
                  "observed_status": 200, "discovery_source": "sso_capture",
                  "last_observed": db.utcnow()},
         "$setOnInsert": {"first_seen": db.utcnow(), "intel_id": iid}}, upsert=True)


def run(*, apply: bool = False) -> dict:
    if not guard.enabled():
        return {"error": "guard_not_enabled"}
    out = {"apply": apply, "programs": []}
    for program in db.program_names():
        portal_host, account, state = _portal(program)
        if not portal_host:
            continue
        entries = _sso_entries(program, portal_host)
        if not entries:
            out["programs"].append({"program": program, "portal": portal_host, "sso_entries": 0})
            continue
        scope = sorted({portal_host} | {(urlsplit(e).hostname or "").lower() for e in entries})
        pres = {"program": program, "portal": portal_host, "account": account,
                "entries": entries, "landed": [], "fuel": 0}
        if not apply:
            out["programs"].append({**pres, "action": "would_sso_capture"})
            continue
        try:
            from playwright.sync_api import sync_playwright
        except Exception as exc:
            return {"error": f"playwright_unavailable: {exc}"}
        entry = entries[0]
        tid = _mk_task(program, entry, portal_host, account, scope)
        proxy = {"server": f"http://{guard.PROXY_HOST}:{guard.PROXY_PORT}",
                 "username": tid, "password": ROLE, "bypass": "127.0.0.1,localhost"}
        captured: list[dict] = []
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(
                    headless=True,
                    executable_path=config.get("BUGHUNT_CHROMIUM") or pw.chromium.executable_path,
                    proxy=proxy,
                    args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                          "--disable-extensions", "--js-flags=--max-old-space-size=256"])
                ctx = browser.new_context(
                    viewport={"width": 1280, "height": 720}, service_workers="block",
                    storage_state={k: v for k, v in state.items() if k in ("cookies", "origins")})

                def on_response(resp):
                    if len(captured) >= MAX_RESP:
                        return
                    try:
                        u = resp.url.split("?", 1)[0]
                        h = (urlsplit(u).hostname or "").lower()
                        if resp.status != 200 or not auth.host_in_program_scope(program, h):
                            return
                        ct = (resp.header_value("content-type") or "")
                        if "json" not in ct.lower():
                            return
                        body = resp.text()
                        captured.append({"url": u, "host": h, "body": body[:20000]})
                    except Exception:
                        return

                ctx.on("response", on_response)
                page = ctx.new_page()
                final = ""
                try:
                    page.goto(entry, wait_until="domcontentloaded", timeout=NAV_WAIT_MS)
                    page.wait_for_timeout(NAV_WAIT_MS)
                    final = page.url
                except Exception as exc:
                    pres["nav_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                pres["final_url"] = final[:120]
                browser.close()
        except Exception as exc:
            pres["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            db.tasks().update_one({"task_id": tid}, {"$set": {"status": "completed"}})
            out["programs"].append(pres)
            continue
        db.tasks().update_one({"task_id": tid}, {"$set": {"status": "completed"}})
        pres["landed"] = sorted({c["host"] for c in captured})
        pres["api_responses"] = len(captured)
        # extract per-object fuel from captured JSON bodies
        fuel = 0
        for c in captured:
            if fuel >= MAX_FUEL:
                break
            u, h = c["url"], c["host"]
            # (1) the fetched url itself is per-object
            mp = _URL_WITH_ID.search(urlsplit(u).path)
            if mp and not _SELF.search(urlsplit(u).path):
                _write_fuel(program, h, u, mp.group(0).strip("/?")); fuel += 1
            # (2) ids inside the JSON body -> synth per-object under a listing url
            try:
                data = json.loads(c["body"])
            except Exception:
                continue
            if _SELF.search(urlsplit(u).path):
                continue
            items = data if isinstance(data, list) else [data]
            for it in items[:MAX_FUEL]:
                if fuel >= MAX_FUEL or not isinstance(it, dict):
                    break
                for k, v in it.items():
                    if _ID_FIELD.match(str(k)) and _handle(v):
                        _write_fuel(program, h, f"{u.rstrip('/')}/{v}", str(v)); fuel += 1
                        break
        pres["fuel"] = fuel
        out["programs"].append(pres)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SSO app-tier authenticated capture")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply), ensure_ascii=False, default=str, indent=1))
