"""Phase 1 deep-dive IDOR/BAC generator (target-agnostic).

Mature targets are not cracked by thin single-endpoint observe tasks. This
clusters a program's authenticated, session-origin surface into FEATURES (by
shared path prefix) and, for the richest feature (most object-reference
parameters + state + data/privilege nouns), emits ONE generous-budget
differential IDOR/BAC task: the specialist is told to test object-level
authorization across the whole feature with both accounts, not one endpoint.

Nothing names a host/program; feature value is purely structural/behavioral.
Dry-run by default; --apply creates the task. Bounded: one feature/program/run.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from urllib.parse import urlparse

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import auth, coverage, db, intel, tasks  # noqa: E402
from bughunt.idor_lane import _is_object_ref  # noqa: E402

_VALUE_NOUNS = ("order", "payment", "invoice", "document", "doc", "file",
                "account", "user", "profile", "cert", "certificate", "member",
                "address", "subscription", "report", "quote", "cart", "ticket",
                "message", "entitlement", "license", "licence", "admin",
                "group", "org", "tenant", "credential", "key")
_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _prefix(path: str, depth: int = 2) -> str:
    segs = [s for s in (path or "/").split("/") if s][:depth]
    return "/" + "/".join(segs) if segs else "/"


def _feature_clusters(program: str, host: str) -> list[dict]:
    """Cluster the host's verified endpoints by path prefix; score each."""
    rows = list(db.target_intel().find(
        {"program": program, "host": host, "observation_level": "http_verified",
         "endpoint_valid": {"$ne": False}, "waf_blocked": {"$ne": True}},
        {"_id": 0, "normalized_endpoint": 1, "endpoint": 1, "method": 1,
         "observed_parameters": 1, "observed_body_parameters": 1,
         "observed_object_ids": 1, "content_type": 1,
         "final_status": 1, "observed_status": 1}).limit(3000))
    clusters: dict[str, dict] = defaultdict(
        lambda: {"endpoints": [], "objref": 0, "state": 0, "objids": 0, "noun": 0})
    for r in rows:
        # Only a LIVE (2xx/3xx) response is a real surface to dive into: a
        # 4xx/5xx is a dead/blocked endpoint, not an owned-object collection.
        _st = r.get("final_status") or r.get("observed_status")
        try:
            if _st is not None and not (200 <= int(_st) < 400):
                continue
        except (TypeError, ValueError):
            pass
        path = str(r.get("normalized_endpoint") or
                   urlparse(str(r.get("endpoint") or "")).path or "/")
        pref = _prefix(path)
        c = clusters[pref]
        params = [str(p).lower() for p in
                  (list(r.get("observed_parameters") or []) +
                   list(r.get("observed_body_parameters") or []))]
        objref = [p for p in params if _is_object_ref(p)]
        method = str(r.get("method") or "GET").upper()
        c["endpoints"].append({"path": path, "method": method,
                               "objref_params": objref,
                               "has_objid": bool(r.get("observed_object_ids"))})
        c["objref"] += len(objref)
        c["state"] += 1 if method in _STATE_METHODS else 0
        c["objids"] += 1 if r.get("observed_object_ids") else 0
        c["noun"] += 1 if any(n in pref.lower() for n in _VALUE_NOUNS) else 0
    out = []
    for pref, c in clusters.items():
        # A feature worth a deep dive must expose object references.
        if c["objref"] == 0 and c["objids"] == 0:
            continue
        score = c["objref"] * 5 + c["objids"] * 3 + c["state"] * 2 + c["noun"] * 2
        out.append({"prefix": pref, "score": score, **c})
    out.sort(key=lambda x: -x["score"])
    return out


def _brief(program: str, host: str, feature: dict, owner: str, peer: str) -> str:
    eps = feature["endpoints"][:20]
    lines = []
    for e in eps:
        tag = ("  [obj-ref: %s]" % ", ".join(e["objref_params"][:3])) if e["objref_params"] else ("  [path object-id]" if e["has_objid"] else "")
        lines.append("  %s %s%s" % (e["method"], e["path"], tag))
    listing = "\n".join(lines)
    return (
        "DEEP-DIVE OBJECT-LEVEL AUTHORIZATION (IDOR/BAC) across one FEATURE.\n"
        "Feature prefix: %s on %s (program %s). Two authenticated accounts: "
        "owner=%s, peer=%s.\n"
        "This is NOT a single-endpoint check. Investigate the WHOLE feature "
        "below. For each object-reference parameter / object-id-bearing path:\n"
        "  1) As OWNER (%s), issue the legitimate read and capture the object id + "
        "baseline response as ownership evidence.\n"
        "  2) As PEER (%s), request the SAME object id. Compare responses with a "
        "retained request/response differential.\n"
        "  3) A violation = PEER receives OWNER's object (same controlled id/"
        "content), not merely a status-code difference. Also note missing object-"
        "level checks on state-changing methods (read-only probing only; do NOT "
        "mutate).\n"
        "Exhaust EVERY listed object endpoint before concluding. Report "
        "CONFIRMED_VULNERABILITY with the owner baseline + peer test request/"
        "response differential, or TESTED_NEGATIVE with the pairs you compared. "
        "Only report INCONCLUSIVE if transport/auth blocked you — never because "
        "you tested just one.\n"
        "Endpoints:\n%s" % (feature["prefix"], host, program, owner, peer,
                            owner, peer, listing))


def generate(*, apply: bool = False, programs: list[str] | None = None) -> dict:
    names = programs or db.program_names()
    results = []
    for program in names:
        active, origin = intel.live_accounts(program)
        if not active or len(active) < 2:
            results.append({"program": program, "skip": "need_2_active_sessions"})
            continue
        owner, peer = active[0]["account"], active[1]["account"]
        host = (origin or active[0].get("origin") or "").lower()
        _hb = coverage.host_blocked(program, host)
        if _hb:
            results.append({"program": program, "host": host,
                            "skip": "host_blocked:%s" % _hb.get("outcome")})
            continue
        clusters = _feature_clusters(program, host)
        if not clusters:
            results.append({"program": program, "host": host,
                            "skip": "no_object_feature_on_origin_host"})
            continue
        feature = clusters[0]
        endpoint = "https://%s%s" % (host, feature["prefix"])
        primary = ""
        for e in feature["endpoints"]:
            if e["objref_params"]:
                primary = e["objref_params"][0]
                break
        entry = {"program": program, "host": host, "feature": feature["prefix"],
                 "score": feature["score"], "endpoints": len(feature["endpoints"]),
                 "objref_params": feature["objref"], "owner": owner, "peer": peer,
                 "primary_param": primary}
        if not apply:
            entry["brief_preview"] = _brief(program, host, feature, owner, peer)[:600]
            results.append(entry)
            continue
        doc, made = tasks.create(
            program=program, asset=host, endpoint=endpoint,
            category="WATCH_IDOR_BAC", agent_role="WATCH_IDOR_BAC",
            title="Deep-dive IDOR/BAC: feature %s" % feature["prefix"][:40],
            brief=_brief(program, host, feature, owner, peer),
            priority=95, parameter=primary,
            auth_required=True, auth_target=host, auth_account=owner,
            owner_account=owner, authenticated_account=owner,
            quality_gate_passed=True,
            quality_gate={"ok": True, "action": "deep_dive",
                          "basis": "feature_level_differential_idor"},
            max_requests=60, timeout_minutes=40, intel_confidence=0.6,
            created_by="deep_dive_lane",
            metadata={"source": "deep_dive_lane", "deep_dive": True,
                      "feature_prefix": feature["prefix"],
                      "owner_account": owner, "peer_account": peer})
        entry["task_id"] = doc.get("task_id")
        entry["created"] = made
        results.append(entry)
    return {"apply": apply, "results": results}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Phase-1 deep-dive IDOR/BAC generator")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--program", action="append", dest="programs")
    args = ap.parse_args()
    print(json.dumps(generate(apply=args.apply, programs=args.programs),
                     ensure_ascii=False, default=str, indent=1))
