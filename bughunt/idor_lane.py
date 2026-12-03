"""Generate IDOR/BOLA candidate tasks at scale — a WAF-irrelevant hunt lane.

IDOR/BOLA are authorization flaws: a legitimate authenticated request for
another principal's object. A WAF never blocks them. The system has two
verified sessions per target program but had only ~20 IDOR tasks ever, so this
surface is almost untouched.

This lane scans Watch recon for endpoints carrying an *object-reference*
parameter (accountId, userId, certId, documentId, orderId, ...) in a program
that has >=2 active sessions, and queues a WATCH_IDOR_BAC task. The specialist
agent then runs the real cross-account test with the two sessions.

Dry-run by default: nothing is created unless apply=True.
"""
from __future__ import annotations

import re
from typing import Any

from . import db, tasks

# Object-reference parameter names worth an IDOR test (user/tenant-owned objects).
_OBJECT_ID = re.compile(
    r"^(?:account|user|cert|certificate|document|doc|order|report|member|profile|"
    r"customer|invoice|file|folder|project|team|company|client_account|contact|case|"
    r"ticket|device|asset|domain|record|entity|resource|object|item|subscription|"
    r"payment|transaction|address|card|group|org|organisation|organization|division|"
    r"division_account|seat|license|licence|key|credential|session_owner|owner)"
    r"_?(?:id|uuid|guid|number|no|ref|key)$", re.I)

# Also catch bare `id`/`uid`/`uuid`/`guid` path-style params.
_BARE_ID = re.compile(r"^(?:id|uid|uuid|guid|objectid|oid)$", re.I)

# Non-object identifiers that are NOT IDOR targets (OAuth/config/i18n/session).
_EXCLUDE = re.compile(
    r"^(?:client|language|lang|locale|provider|oauth_provider|tenant_app|app|"
    r"product|category|country|region|state|currency|timezone|version|api|"
    r"page|per_page|limit|offset|sort|filter|csrf|xsrf|nonce|request)_?id$", re.I)

# Prefer endpoints that look like data APIs (where object-level authz lives).
_API_PATH = re.compile(
    r"/(?:api|ui-api|rest|graphql|v[0-9]+|apicontroller|services?|account|users?|"
    r"orders?|documents?|reports?|certificate|profile|download|export|detail)s?(?:/|$)",
    re.I)


def _is_object_ref(param: str) -> bool:
    p = str(param or "").strip()
    if not p or _EXCLUDE.match(p):
        return False
    return bool(_OBJECT_ID.match(p) or _BARE_ID.match(p))


def _programs_with_two_sessions() -> dict[str, dict[str, Any]]:
    """{program: {"accounts": [...], "host": session_host}} for programs with
    >=2 active sessions. The session host (e.g. accounts.digicert.com) is where
    the accounts are authenticated; it becomes the task's auth_target even when
    the object-ref endpoint lives on a sibling API subdomain."""
    out: dict[str, dict[str, Any]] = {}
    for s in db.db()["auth_sessions"].find({"status": "active"},
                                           {"session_id": 1, "account": 1}):
        sid = str(s.get("session_id") or "")
        host = sid.rsplit("-", 1)[0] if "-" in sid else ""
        prog = db.resolve_watch_program(host) if host else None
        acc = s.get("account") or (sid.rsplit("-", 1)[1] if "-" in sid else "")
        if prog and acc:
            entry = out.setdefault(prog, {"accounts": [], "host": host})
            if acc not in entry["accounts"]:
                entry["accounts"].append(acc)
    return {p: e for p, e in out.items() if len(e["accounts"]) >= 2}


def generate(*, apply: bool = False, limit: int = 40,
             per_program: int = 20) -> dict[str, Any]:
    watch = db.watch()
    progs = _programs_with_two_sessions()
    created, skipped = 0, 0
    results = []
    for prog, entry in progs.items():
        accounts = entry["accounts"]
        session_host = entry.get("host") or ""
        owner, peer = accounts[0], accounts[1]
        state = db.db()["idor_state"].find_one({"_id": f"cursor:{prog}"}) or {}
        offset = int(state.get("offset", 0) or 0)
        # Query endpoints that actually carry an id-suffixed parameter, so we
        # don't waste the scan on the mostly-marketing top-hit pages. Python
        # below refines with the object-ref allowlist / exclude list.
        q = {"program_name": prog,
             "params_from_crawl": {"$elemMatch": {
                 "$regex": r"(?:id|uid|uuid|guid|ref|key|number|no)$",
                 "$options": "i"}}}
        picked = 0
        cur = watch["endpoints"].find(q, {"subdomain": 1, "path": 1,
                                          "params_from_crawl": 1}).sort(
            "hit_count", -1).skip(offset).limit(per_program * 20)
        scanned = 0
        for ep in cur:
            scanned += 1
            host = str(ep.get("subdomain") or "").lower()
            path = str(ep.get("path") or "/")
            if not host:
                continue
            api = bool(_API_PATH.search(path))
            specific, bare = [], []
            for p in (ep.get("params_from_crawl") or []):
                p = str(p)
                if _EXCLUDE.match(p):
                    continue
                if _OBJECT_ID.match(p):
                    specific.append(p)
                elif _BARE_ID.match(p):
                    bare.append(p)
            # A specific object-ref (accountId, certId, docid, ...) is always
            # worth testing. A bare id/uid is only a candidate on a data-API
            # path -- otherwise it is usually a public page/article/wiki id.
            obj_params = specific or (bare if api else [])
            if not obj_params:
                continue
            param = obj_params[0]
            endpoint = f"https://{host}{path}"
            if created - len(results) >= 0 and picked >= per_program:
                break
            if len(results) + created >= limit and apply:
                break
            hypothesis = (
                f"Endpoint exposes object-reference parameter '{param}'"
                + ("".join(f" (also: {', '.join(obj_params[1:4])})") if len(obj_params) > 1 else "")
                + f". Test object-level authorization (IDOR/BOLA): can one "
                  f"authenticated principal read another principal's object by "
                  f"changing '{param}'?")
            safe_test = (
                f"Use the two active {prog} sessions ({owner} as owner, {peer} as "
                f"peer). 1) As {owner}, GET {endpoint} with an owned value of "
                f"'{param}' and retain the response as baseline+ownership evidence. "
                f"2) As {peer}, request the SAME '{param}' value. Confirm with a "
                f"retained request/response differential whether {peer} receives "
                f"{owner}'s object (unauthorized) or is correctly denied. Read-only; "
                f"no mutation.")
            if not apply:
                results.append({"program": prog, "endpoint": endpoint,
                                "param": param, "api": api, "all_obj": obj_params})
                created += 1
                picked += 1
                continue
            try:
                # Observe-before-test: the system refuses an IDOR security test
                # on an unobserved endpoint (owned_resource / object_identifier
                # must be seen first). So the lane queues a prioritised read-only
                # OBSERVATION of the object-ref endpoint; once the identifier and
                # authenticated behaviour are captured, the normal pipeline
                # chains to the IDOR/BOLA cross-account test. auth_required=False
                # lets the observation dispatch immediately.
                doc, was_created = tasks.create(
                    program=prog, asset=host, endpoint=endpoint,
                    category="WATCH_DISCOVERY", agent_role="WATCH_DISCOVERY",
                    title=f"Observe IDOR candidate: {param} on {path[:44]}",
                    brief=(f"[IDOR candidate — observe first] object-ref '{param}'"
                           + (f" (also {', '.join(obj_params[1:4])})" if len(obj_params) > 1 else "")
                           + f" on {endpoint}. Read-only observation: capture the "
                           f"authenticated response and the '{param}' object "
                           f"identifier so a two-account ({owner} vs {peer}) "
                           f"IDOR/BOLA test can follow. Do not mutate."),
                    priority=80, parameter=param,
                    auth_required=False,
                    vulnerability_hypothesis=hypothesis,
                    proposed_safe_test=safe_test,
                    expected_secure_behavior=(
                        "A principal must only access its own objects; requesting "
                        "another principal's object id must be denied or scoped."),
                    intel_confidence=0.6,
                    created_by="idor_lane",
                    metadata={"source": "idor_lane", "idor_intent": True,
                              "object_params": obj_params, "api_path": api,
                              "session_host": session_host,
                              "owner_account": owner, "peer_account": peer},
                )
                db.db()["idor_state"].update_one(
                    {"_id": f"cursor:{prog}"},
                    {"$set": {"offset": offset + scanned, "at": db.utcnow()}},
                    upsert=True)
                created += 1
                picked += 1
                results.append({"task_id": doc.get("task_id"),
                                "created": was_created, "endpoint": endpoint,
                                "param": param})
            except Exception as exc:
                skipped += 1
                results.append({"error": str(exc)[:160], "endpoint": endpoint})
        if apply and not db.db()["idor_state"].find_one({"_id": f"cursor:{prog}"}):
            db.db()["idor_state"].update_one(
                {"_id": f"cursor:{prog}"},
                {"$set": {"offset": offset + scanned, "at": db.utcnow()}}, upsert=True)
    return {"apply": apply, "programs": list(progs.keys()),
            "created": created, "skipped": skipped, "results": results[:25]}


if __name__ == "__main__":
    import argparse
    import json
    ap = argparse.ArgumentParser(description="Generate IDOR/BOLA candidate tasks")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--per-program", type=int, default=20)
    args = ap.parse_args()
    print(json.dumps(generate(apply=args.apply, limit=args.limit,
                              per_program=args.per_program),
                     ensure_ascii=False, default=str, indent=1))
