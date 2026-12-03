"""Owned-object IDOR/BOLA chain lane (target-agnostic).

The finding lever for authenticated programs. It is behaviour-driven and names
no program/host: it works for ANY program that has >=2 active authenticated
sessions (the owner's own accounts).

Two phases, both task-driven (the authenticated request path only runs inside a
dispatched native-agent task, so a chat directive to a hunter does nothing):

  SEED  -> for each program with two live sessions, ensure a fresh read-only
           authenticated-landing DISCOVERY task exists (GET the authenticated
           root the account itself captured at login). The browser agent fetches
           it; the Broker records the authenticated response into `target_intel`
           (endpoint, observed_object_ids, observed_parameters).

  CHAIN -> scan `target_intel` for AUTHENTICATED observations that expose an
           owned object reference (a stable object id in the URL, or a captured
           observed_object_id), and for each create a WATCH_IDOR_BAC two-account
           read-only COMPARE task wired exactly to the Guard's comparison
           contract: owner A owns the resource, peer B requests the SAME URL
           read-only; if B receives A's object it is a BOLA/IDOR finding. The
           specialist runs `authorization.compare(owner=A, other=B, url=...)`.

Nothing is mutated. Every cross-account request is GET and read-only toward the
victim account. Dry-run by default; --apply writes tasks. Deduped by state so an
unchanged surface is not re-queued.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import auth, coverage, db, tasks  # noqa: E402
from bughunt.idor_lane import (  # noqa: E402
    _BARE_ID, _EXCLUDE, _OBJECT_ID, _programs_with_two_sessions)

# A path segment that looks like a concrete object handle (not an identity page).
_OBJ_SEGMENT = re.compile(r"/(?:\d{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{8,}|[0-9a-fA-F]{16,})(?:/|$)")
# Identity / self endpoints: reading these as B just returns B's own data, not A's.
_SELF_PATH = re.compile(r"/(?:me|self|profile|account|dashboard|home|settings)/?$", re.I)

STATE = "owned_idor_state"
SEED_TTL_H = 6          # re-seed a program's landing discovery at most every 6h
MAX_SEED = 4
MAX_COMPARE = 40
PER_PROGRAM_COMPARE = 8  # fairness: no single (e.g. unreachable) program floods the queue


def _host_unreachable(program: str, host: str) -> bool:
    """Behaviour-driven skip: a host under an active WAF/access or transport
    cooldown cannot be tested now, so do not mint compares that only TOOL_ERROR.
    Names no program — purely the observed cooldown state."""
    try:
        if coverage.host_blocked(program, host) or coverage.host_transport_blocked(program, host):
            return True
    except Exception:
        pass
    return False


def _authed_hosts_for(program: str, session_host: str) -> set[str]:
    """Hosts the program's accounts actually authenticate against (captured at
    login), so the chain only trusts object references seen under real auth."""
    hosts = {str(session_host or "").lower()} if session_host else set()
    try:
        col = db.auth_sessions()
        for s in col.find({"status": "active"}, {"captured_auth_hosts": 1, "target": 1}):
            for h in (s.get("captured_auth_hosts") or []):
                h = str(h or "").lower()
                if h and db.resolve_watch_program(h) == program:
                    hosts.add(h)
    except Exception:
        pass
    return {h for h in hosts if h}


def _has_object_ref(endpoint: str, observed_object_ids: list) -> tuple[bool, str]:
    """True + the parameter/segment if the URL carries a concrete owned-object
    reference worth a cross-account test. Excludes self/identity landings."""
    parts = urlsplit(endpoint)
    path = parts.path or "/"
    if _SELF_PATH.search(path):
        return False, ""
    # Query parameter that names an object reference (certId, orderId, docid...).
    for kv in (parts.query or "").split("&"):
        name = kv.split("=", 1)[0].strip()
        if not name or _EXCLUDE.match(name):
            continue
        if _OBJECT_ID.match(name) or _BARE_ID.match(name):
            return True, name
    # A concrete id segment in the path (numeric >=2 or uuid/hex handle).
    if _OBJ_SEGMENT.search(path):
        return True, "path_object_id"
    # A captured observed object id anchors the reference even on a clean URL,
    # but only when it is a REAL handle (uuid / long hex / numeric), not a path
    # word the extractor grabbed (e.g. "management-files") which is not an
    # owner-scoped object reference and would mint junk compares.
    for oid in (observed_object_ids or []):
        s = str(oid or "").strip()
        if re.fullmatch(r"\d{3,}", s) or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{8,}", s) \
                or re.fullmatch(r"[0-9a-fA-F]{16,}", s) or re.search(r"\.[0-9a-fA-F]{16,}", s):
            return True, "observed_object_id"
    return False, ""


def _seed_landing(programs: dict, *, apply: bool) -> list[dict]:
    """Ensure a fresh authenticated-landing discovery task per two-account
    program so the Broker captures owned-object references under real auth."""
    out: list[dict] = []
    st = db.db()[STATE]
    now = db.utcnow()
    for program, entry in list(programs.items())[:MAX_SEED]:
        accounts = entry["accounts"]
        session_host = str(entry.get("host") or "").lower()
        if not session_host:
            continue
        owner = accounts[0]
        if not auth.session_active(session_host, owner):
            continue
        key = f"seed:{program}"
        prev = st.find_one({"_id": key}) or {}
        last = prev.get("at")
        if last is not None:
            try:
                age_h = (now.replace(tzinfo=None) - last.replace(tzinfo=None)).total_seconds() / 3600.0
                if age_h < SEED_TTL_H:
                    continue
            except Exception:
                pass
        endpoint = f"https://{session_host}/"
        rec = {"program": program, "endpoint": endpoint, "owner": owner}
        if not apply:
            out.append({**rec, "action": "would_seed"})
            continue
        try:
            doc, created = tasks.create(
                program=program, asset=session_host, endpoint=endpoint,
                category="WATCH_IDOR_BAC", agent_role="WATCH_IDOR_BAC",
                title=f"Observe authenticated landing: {session_host}",
                brief=(f"[owned-object IDOR seed] As {owner}, GET the authenticated "
                       f"landing {endpoint} read-only and capture every owned-object "
                       f"reference (ids/URLs for certificates, orders, documents, "
                       f"resources). No mutation; this feeds a two-account IDOR test."),
                priority=92,
                auth_required=True, auth_target=session_host,
                authenticated_account=owner, auth_account=owner,
                vulnerability_hypothesis=(
                    "Authenticated landing exposes direct references to objects "
                    "owned by this principal that may lack per-object authorization."),
                attack_preconditions=(
                    f"Authenticated session for {owner} in program {program}; the "
                    "landing lists this principal's own objects with stable references."),
                proposed_safe_test=(
                    f"As {owner}, GET {endpoint} read-only; record owned-object ids "
                    "and their canonical URLs for a later cross-account comparison."),
                expected_secure_behavior=(
                    "Owned-object references are only readable by their owner; another "
                    "principal requesting the same reference is denied or scoped."),
                quality_gate_passed=True,
                created_by="owned_idor_chain",
                metadata={"source": "owned_idor_chain", "idor_intent": True,
                          "phase": "seed", "discovery_observation": True,
                          "session_host": session_host, "owner_account": owner},
            )
            st.update_one({"_id": key},
                          {"$set": {"at": now, "task_id": doc.get("task_id")}},
                          upsert=True)
            out.append({**rec, "task_id": doc.get("task_id"), "created": created})
        except Exception as exc:
            out.append({**rec, "error": str(exc)[:150]})
    return out


def _chain_compares(programs: dict, *, apply: bool) -> list[dict]:
    """Turn authenticated owned-object observations into two-account compare
    tasks wired to the Guard's read_only_two_account contract."""
    out: list[dict] = []
    st = db.db()[STATE]
    ti = db.db()["target_intel"]
    made = 0
    for program, entry in programs.items():
        accounts = entry["accounts"]
        owner, peer = accounts[0], accounts[1]
        session_host = str(entry.get("host") or "").lower()
        if not (auth.session_active(session_host, owner)
                and auth.session_active(session_host, peer)):
            continue
        authed_hosts = _authed_hosts_for(program, session_host)
        if not authed_hosts:
            continue
        per_prog = 0
        # Scope by the captured authenticated hosts (the real auth signal) rather
        # than the often-unset `authentication_required` flag, so genuine owned-
        # object references seen under auth are not lost. The `_has_object_ref`
        # quality bar (real id handle, non-self path) keeps this from minting junk.
        q = {"program": program, "host": {"$in": sorted(authed_hosts)},
             "observed_object_ids": {"$exists": True, "$ne": []}}
        for row in ti.find(q, {"endpoint": 1, "host": 1, "observed_object_ids": 1,
                               "normalized_endpoint": 1}).limit(400):
            if made >= MAX_COMPARE or per_prog >= PER_PROGRAM_COMPARE:
                break
            host = str(row.get("host") or "").lower()
            if host not in authed_hosts:
                continue
            if _host_unreachable(program, host):
                continue
            endpoint = str(row.get("endpoint") or "")
            if not endpoint.startswith("https://"):
                continue
            ok, param = _has_object_ref(endpoint, row.get("observed_object_ids") or [])
            if not ok:
                continue
            dedup = f"cmp:{program}:{owner}->{peer}:{row.get('normalized_endpoint') or endpoint}"
            if st.find_one({"_id": dedup}):
                continue
            rec = {"program": program, "endpoint": endpoint[:90], "param": param,
                   "owner": owner, "peer": peer}
            if not apply:
                out.append({**rec, "action": "would_compare"})
                made += 1
                per_prog += 1
                continue
            try:
                doc, created = tasks.create(
                    program=program, asset=host, endpoint=endpoint,
                    category="WATCH_IDOR_BAC", agent_role="WATCH_IDOR_BAC",
                    priority=86,
                    auth_required=True, auth_target=session_host,
                    title=f"IDOR cross-account read: {urlsplit(endpoint).path[:40]}",
                    brief=(f"[owned-object IDOR/BOLA — single authenticated GET] This object "
                           f"is owned by principal {owner}. As the DIFFERENT principal {peer}, "
                           f"issue exactly one read-only GET of {endpoint} with {peer}'s own "
                           f"session. You MUST complete the Guard request-binding handshake as "
                           f"three separate native tool calls (skipping a step gives "
                           f"native_request_plan_receipt_missing):\n"
                           f"  STEP 1 (describe): bb auth request --task-id <this-task> "
                           f"--target {session_host} --account {peer} --method GET "
                           f"--url \"{endpoint}\" --describe-binding\n"
                           f"    -> it prints request_digest and an exact prepare_command.\n"
                           f"  STEP 2 (prepare): run the EXACT prepare_command it printed, "
                           f"verbatim, as one tool call.\n"
                           f"  STEP 3 (execute): run the STEP 1 command again but replace "
                           f"--describe-binding with --approval-sha256 <request_digest from step 1> "
                           f"-> this actually sends the GET and returns the response.\n"
                           f"Then judge the response: if {peer} RECEIVES {owner}'s object "
                           f"(200 with {owner}'s data) it is a BOLA/IDOR finding — record it. "
                           f"If {peer} is denied (401/403), gets 404, an empty/scoped result, "
                           f"or {peer}'s OWN distinct object, authorization is correct. "
                           f"Read-only; exactly one GET; no mutation."),
                    auth_account=peer,             # the requesting principal (B) uses its own session
                    authenticated_account=peer,
                    parameter=param,
                    vulnerability_hypothesis=(
                        f"Object referenced by {endpoint} is owned by principal {owner}; "
                        f"principal {peer} may be able to read it with its own session "
                        f"(broken object-level authorization / IDOR)."),
                    attack_preconditions=(
                        f"Program {program}: the object is owned by {owner}; {peer} is a "
                        f"separate authenticated principal (the owner's own second account)."),
                    proposed_safe_test=(
                        f"As {peer}, GET {endpoint} read-only (one request) and check whether "
                        f"the response contains {owner}'s object or is correctly denied/scoped."),
                    expected_secure_behavior=(
                        f"{peer} must NOT receive {owner}'s object: expect 401/403/404, an "
                        f"empty/scoped result, or {peer}'s own distinct object — never {owner}'s data."),
                    quality_gate_passed=True,
                    created_by="owned_idor_chain",
                    metadata={"source": "owned_idor_chain", "idor_intent": True,
                              "phase": "cross_account_read",
                              "resource_owner_account": owner, "peer_account": peer,
                              "session_host": session_host},
                )
                st.update_one({"_id": dedup},
                              {"$set": {"at": db.utcnow(), "task_id": doc.get("task_id")}},
                              upsert=True)
                out.append({**rec, "task_id": doc.get("task_id"), "created": created})
                made += 1
                per_prog += 1
            except Exception as exc:
                out.append({**rec, "error": str(exc)[:150]})
    return out


def run(*, apply: bool = False) -> dict:
    programs = _programs_with_two_sessions()
    seeded = _seed_landing(programs, apply=apply)
    chained = _chain_compares(programs, apply=apply)
    return {"apply": apply, "programs": list(programs.keys()),
            "seed": seeded, "compare": chained,
            "seed_count": sum(1 for s in seeded if s.get("task_id")),
            "compare_count": sum(1 for c in chained if c.get("task_id"))}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Owned-object IDOR/BOLA chain lane")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply), ensure_ascii=False, default=str, indent=1))
