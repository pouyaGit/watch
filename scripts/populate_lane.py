"""Owned-object POPULATE lane (target-agnostic, owner-authorized mutation).

The fuel source for the owned-object IDOR chain. The authenticated apps are
SPAs with thin accounts, so there are few owner-owned objects to run a
cross-account authorization test against. The owner explicitly authorized
creating disposable test objects in their OWN accounts to build that test
surface.

Mechanism (no broker restart; uses the authenticated browser via the Guard
proxy, which the guard admits for an explicit `populate_intent` task bound to
its own auth_account — route-level host/scope/budget admission still applies):
each run, for a program with >=2 active sessions and no open populate task, it
queues ONE authenticated browser task telling the specialist to, as account A,
open the authenticated app and create exactly one SAFE single-action test
object via the app's own UI (a generate/new/add control), then record the new
object's id and canonical URL. `owned_idor_chain` then turns that owned object
into a two-account read-only compare. Nothing is deleted; only the owner's own
account is touched; all cross-account testing stays read-only toward the peer.

Target-agnostic: programs/accounts come from active sessions and the captured
authenticated host; no program or host is hardcoded. Dry-run by default.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import auth, coverage, db, tasks  # noqa: E402
from bughunt.idor_lane import _programs_with_two_sessions  # noqa: E402

INTERVAL_H = 6          # at most one populate task per program per 6h
MAX_PER_RUN = 3


def _open_or_recent(program: str) -> bool:
    tk = db.tasks()
    if tk.find_one({"created_by": "populate_lane", "program_name": program,
                    "status": {"$in": ["queued", "assigned", "running"]}},
                   {"_id": 1}):
        return True
    last = tk.find_one({"created_by": "populate_lane", "program_name": program},
                       {"created_at": 1}, sort=[("created_at", -1)])
    if last and last.get("created_at"):
        try:
            if (db.utcnow().replace(tzinfo=None)
                    - last["created_at"].replace(tzinfo=None)) < timedelta(hours=INTERVAL_H):
                return True
        except Exception:
            pass
    return False


def run(*, apply: bool = False) -> dict:
    programs = _programs_with_two_sessions()
    out: list[dict] = []
    made = 0
    for program, entry in programs.items():
        if made >= MAX_PER_RUN:
            break
        accounts = entry["accounts"]
        session_host = str(entry.get("host") or "").lower()
        if not session_host:
            continue
        owner = accounts[0]
        if not auth.session_active(session_host, owner):
            continue
        # Behaviour-driven: skip a host that is under a WAF/transport cooldown.
        try:
            if coverage.host_blocked(program, session_host) or \
                    coverage.host_transport_blocked(program, session_host):
                out.append({"program": program, "skipped": "host_cooldown"})
                continue
        except Exception:
            pass
        if _open_or_recent(program):
            out.append({"program": program, "skipped": "open_or_recent"})
            continue
        landing = f"https://{session_host}/"
        rec = {"program": program, "owner": owner, "host": session_host}
        if not apply:
            out.append({**rec, "action": "would_populate"})
            made += 1
            continue
        brief = (
            "OWNED-OBJECT POPULATE — owner-authorized object creation to build an "
            "IDOR/BOLA test surface. These are the OWNER's OWN accounts; the owner "
            "explicitly authorizes you to CREATE a disposable test object in this "
            f"account. Program: {program}  Account(owner): {owner}  Host: {session_host}\n\n"
            "Do this with the authenticated browser (not raw HTTP):\n"
            f"1) Inspect first — run one capture to read the authenticated app and "
            f"find a SAFE single-action create control (a 'New', 'Create', 'Generate', "
            f"'Add', 'Request' button/link that creates an object you own without "
            f"destructive side effects):\n"
            f"   bb intel capture --program {program} --host {session_host} "
            f"--url \"{landing}\" --account {owner} --task-id <this-task> --max-requests 50\n"
            "   (read the returned body/DOM; pick the create control's CSS selector; "
            "if the create flow lives on another in-scope authenticated path, capture "
            "that path next.)\n"
            "2) Create exactly ONE object — capture that page and click the control once:\n"
            f"   bb intel capture --program {program} --host {session_host} "
            f"--url \"<create-page-url>\" --account {owner} "
            f"--interaction \"<create-control-css-selector>\" --task-id <this-task>\n"
            "   The single click lets the app issue its own create request (admitted "
            "route-level through the Guard). Capture the response: record the NEW "
            "object's stable id and its canonical URL.\n\n"
            "HARD LIMITS: only create (never delete anything that already existed); "
            "touch ONLY this owner account; stay in program scope; create at most one "
            "or two small test objects; no bulk actions; no payment/irreversible steps. "
            "Finish with `bb task result` recording the created object id + URL (or the "
            "exact stop reason if no safe create control exists). owned_idor_chain will "
            "then run the two-account read test against the object you created.")
        try:
            doc, created = tasks.create(
                program=program, asset=session_host, endpoint=landing,
                category="WATCH_ENRICHMENT", agent_role="WATCH_IDOR_BAC",
                title=f"Populate owned object: {session_host}",
                brief=brief, priority=74, parameter="owned_object_populate",
                behavior="owned_object_populate",
                auth_required=True, auth_target=session_host,
                authenticated_account=owner, auth_account=owner,
                max_requests=60, timeout_minutes=25, force=True,
                quality_gate_passed=True,
                quality_gate={"ok": True, "action": "populate", "missing": [],
                              "category": "WATCH_ENRICHMENT", "auth_level": "authenticated"},
                vulnerability_hypothesis=(
                    "Owned-object IDOR test needs owner-created objects; this task "
                    "creates disposable test state in the owner's own account."),
                proposed_safe_test=(
                    f"As {owner}, create one disposable test object via the app UI "
                    "(single-action create), record its id/URL. Owner-authorized."),
                expected_secure_behavior=(
                    "Created object is owned by this account only; a second account "
                    "must not be able to read or modify it (tested later by the chain)."),
                created_by="populate_lane",
                metadata={"source": "populate_lane", "populate_intent": True,
                          "idor_intent": True, "browser_capture": True,
                          "session_host": session_host, "owner_account": owner},
            )
            out.append({**rec, "task_id": doc.get("task_id"), "created": created})
            made += 1
        except Exception as exc:
            out.append({**rec, "error": str(exc)[:160]})
    return {"apply": apply, "programs": list(programs.keys()),
            "populate_tasks": sum(1 for o in out if o.get("task_id")), "detail": out}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Owner-authorized owned-object populate lane")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    print(json.dumps(run(apply=args.apply), ensure_ascii=False, default=str, indent=1))
