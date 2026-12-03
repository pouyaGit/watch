"""Authenticated ownership-bootstrap seeder (program-agnostic).

Breaks the IDOR/BOLA deadlock: a two-principal IDOR test needs an
ownership-verified resource (``owned_count > 0``), but ownership is only
established when an AUTHENTICATED observation of a program's identity / object
JSON endpoint flows through ``intel.record_http_observation`` ->
``ownership_correlation.correlate_and_record``.  The anonymous discovery lane
can never establish ownership (no principal), and the two-principal IDOR tasks
that would are cancelled by the very ``owned_count=0`` gate they would satisfy.

This lane seeds SINGLE-PRINCIPAL AUTHENTICATED ``WATCH_DISCOVERY`` observations
(which ``readiness`` permits whenever a session exists — it does not need owned
resources) of two kinds of endpoint, per program with a live session:

  * identity-context endpoints (``/profile``, ``/account``, ``/me``, ...), so
    the principal's own subject id is learned;
  * JSON object endpoints that already carry an observed object id, so the
    principal's own objects are recorded as owned resources.

The agent runs the real authenticated GET through the Broker's task-metered
``/v1/request`` route; the response flows through the generic ownership hook.
This is program-agnostic: nothing here is Dell-specific, so the capability
survives any single target being removed.

JSON object endpoints are preferred because the ownership correlator extracts
owner/subject fields from JSON bodies; a program whose surface is purely
server-rendered HTML will yield little here (that is a data-model limit, not a
target-coupling one).  Dry-run by default: nothing is created unless apply=True.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import db, intel, readiness, tasks  # noqa: E402
from bughunt import ownership_correlation as oc  # noqa: E402


def _active_accounts(program: str) -> list[dict[str, Any]]:
    """Active accounts, excluding Dell's bespoke Playwright backend.

    Dell authenticates through ``dell_playwright`` and runs its OWN ownership
    flow via a dedicated Broker route; its requests never reach the generic
    ``record_http_observation`` hook, and driving them here would duplicate
    Dell's path and risk its Akamai device binding. This lane is the
    program-agnostic path for every OTHER program.
    """
    from bughunt import auth
    active, _origin = intel.live_accounts(program)
    out = []
    for acc in active or []:
        doc = (auth.resolve_identity(acc.get("origin") or "",
                                     acc.get("account")) or {}).get("doc") or {}
        if str(doc.get("login_backend") or "") == "playwright_dell":
            continue
        out.append(acc)
    return out


def _is_json(row: dict[str, Any]) -> bool:
    return "json" in str(row.get("content_type") or "").lower()


def _candidates(program: str, per_program: int) -> list[dict[str, Any]]:
    """Identity endpoints + JSON object endpoints from verified intel."""
    ti = db.target_intel()
    query = {"program": program, "observation_level": "http_verified",
             "endpoint_valid": {"$ne": False}, "waf_blocked": {"$ne": True}}
    rows = list(ti.find(query, {
        "_id": 0, "host": 1, "normalized_endpoint": 1, "endpoint": 1,
        "method": 1, "content_type": 1, "observed_object_ids": 1,
        "observed_parameters": 1, "final_status": 1,
    }).sort("updated_at", -1).limit(4000))
    identity: list[dict[str, Any]] = []
    objects: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        host = str(row.get("host") or "").lower()
        path = str(row.get("normalized_endpoint") or "/")
        if not host or (host, path) in seen:
            continue
        status = row.get("final_status")
        if isinstance(status, int) and status >= 400 and status not in (401, 403):
            continue
        method = str(row.get("method") or "GET").upper()
        if method not in {"GET", "HEAD"}:
            continue
        if oc._is_identity_endpoint(path, program):
            seen.add((host, path))
            identity.append({"host": host, "path": path, "kind": "identity",
                             "json": _is_json(row)})
        elif row.get("observed_object_ids") and _is_json(row):
            seen.add((host, path))
            objects.append({"host": host, "path": path, "kind": "object",
                            "json": True})
    # Identity endpoints first (they teach the principal), then JSON objects.
    # Prefer JSON identity endpoints over HTML ones.
    identity.sort(key=lambda c: (0 if c["json"] else 1, c["path"]))
    return (identity + objects)[:per_program]


def generate(*, apply: bool = False, programs: list[str] | None = None,
             limit: int = 20, per_program: int = 8) -> dict[str, Any]:
    names = programs or db.program_names()
    created = 0
    results: list[dict[str, Any]] = []
    summary: dict[str, Any] = {}
    for program in names:
        accounts = _active_accounts(program)
        if not accounts:
            summary[program] = "no_active_session"
            continue
        owner = accounts[0]["account"]
        origin = accounts[0].get("origin") or ""
        cands = _candidates(program, per_program)
        if not cands:
            summary[program] = "no_identity_or_json_object_endpoints"
            continue
        summary[program] = {"candidates": len(cands), "owner": owner,
                            "json": sum(1 for c in cands if c["json"]),
                            "identity": sum(1 for c in cands if c["kind"] == "identity")}
        for cand in cands:
            if apply and created >= limit:
                break
            endpoint = f"https://{cand['host']}{cand['path']}"
            auth_target = origin or cand["host"]
            if not apply:
                results.append({"program": program, "endpoint": endpoint,
                                "kind": cand["kind"], "json": cand["json"],
                                "auth_account": owner, "auth_target": auth_target})
                created += 1
                continue
            try:
                doc, made = tasks.create(
                    program=program, asset=cand["host"], endpoint=endpoint,
                    category="WATCH_DISCOVERY", agent_role="WATCH_DISCOVERY",
                    title=f"Authenticated ownership bootstrap: {cand['kind']} {cand['path'][:40]}",
                    brief=(f"[ownership bootstrap — single principal] Perform ONE "
                           f"read-only AUTHENTICATED GET of {endpoint} as {owner}. "
                           f"Goal: capture the authenticated JSON response so the "
                           f"principal's own identity and/or owned object ids are "
                           f"recorded (establishes owned resources for a later "
                           f"two-account IDOR/BOLA test). Do NOT mutate; no other "
                           f"account or origin."),
                    priority=92,
                    auth_required=True, auth_target=auth_target, auth_account=owner,
                    owner_account=owner,
                    quality_gate_passed=True,
                    quality_gate={"ok": True, "action": "observe",
                                  "basis": "single_principal_ownership_bootstrap"},
                    intel_confidence=0.6,
                    created_by="ownership_bootstrap_lane",
                    metadata={"source": "ownership_bootstrap_lane",
                              "ownership_bootstrap": True, "kind": cand["kind"]},
                )
                created += 1
                results.append({"task_id": doc.get("task_id"), "created": made,
                                "endpoint": endpoint, "kind": cand["kind"]})
            except Exception as exc:
                results.append({"error": str(exc)[:160], "endpoint": endpoint})
    return {"apply": apply, "created": created, "summary": summary,
            "results": results[:40]}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Authenticated ownership-bootstrap seeder")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--program", action="append", dest="programs")
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--per-program", type=int, default=8)
    args = ap.parse_args()
    print(json.dumps(generate(apply=args.apply, programs=args.programs,
                              limit=args.limit, per_program=args.per_program),
                     ensure_ascii=False, default=str, indent=1))
