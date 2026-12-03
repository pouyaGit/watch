"""Turn param-DAST candidates into high-priority validation Tasks.

`scripts/param_dast_lane.py` runs `nuclei -dast` across Watch's parameterised
endpoints and records every hit in the bughunt ``dast_candidates`` collection.
This module converts each new candidate into a specialist Task so a hunter agent
reproduces and confirms (or rejects) it with real evidence -- the DAST signal is
strong existence evidence (nuclei reached the endpoint and saw a class signal),
so these tasks carry a high priority and let the normal dispatch pipeline build
intel / run the quality gate at dispatch.

Dry-run by default: nothing is created unless apply=True.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse, parse_qs

from . import db, tasks, config

# Per secure-behaviour hint shown to the specialist, keyed by agent role.
_EXPECTED = {
    "WATCH_INJECTION": "User input must be parameterised / escaped; no interpreter "
                       "error, no out-of-band execution, no injected-payload effect.",
    "WATCH_XSS": "Untrusted input must be contextually encoded; the payload must not "
                 "execute or render as active markup.",
    "WATCH_SSRF": "The server must not fetch attacker-controlled or internal/metadata "
                  "URLs; redirects must be allowlisted.",
    "WATCH_SECURITY_RESEARCH": "The observed behaviour must not expose a security "
                               "weakness; confirm or reject with evidence.",
}


def _param_from(matched_at: str) -> str:
    try:
        qs = parse_qs(urlparse(matched_at).query)
        return next(iter(qs.keys()), "")
    except Exception:
        return ""


def _endpoint(matched_at: str) -> str:
    """Normalise to scheme://host/path (drop the fuzzed query for the task key)."""
    try:
        u = urlparse(matched_at)
        return f"{u.scheme}://{u.netloc}{u.path}" if u.scheme else matched_at
    except Exception:
        return matched_at


def feed(*, apply: bool = False, limit: int = 50) -> dict[str, Any]:
    coll = db.db()["dast_candidates"]
    created, skipped, errors = 0, 0, 0
    results = []
    for cand in coll.find({"status": "new"}).sort("created_at", 1).limit(limit):
        role = cand.get("role") or "WATCH_SECURITY_RESEARCH"
        matched = str(cand.get("matched_at") or "")
        endpoint = _endpoint(matched)
        host = (urlparse(matched).hostname or cand.get("subdomain") or "").lower()
        program = cand.get("program")
        param = _param_from(matched)
        tid = cand.get("template_id") or "?"
        sev = cand.get("severity") or "unknown"
        name = cand.get("name") or tid
        if not (program and host and endpoint):
            skipped += 1
            coll.update_one({"_id": cand["_id"]},
                            {"$set": {"status": "skipped", "reason": "incomplete"}})
            continue
        hypothesis = (f"nuclei -dast flagged '{name}' ({tid}, severity {sev}) on "
                      f"parameter '{param or 'a query parameter'}' of this endpoint. "
                      f"The automated fuzzer saw a {role.replace('WATCH_', '').lower()} "
                      f"class signal that needs manual reproduction and confirmation.")
        safe_test = (f"Reproduce the nuclei DAST signal on {param or 'the flagged parameter'}: "
                     f"establish a clean baseline, resend the fuzz payload once, and compare "
                     f"baseline vs payload responses. Confirm the vulnerability only with a "
                     f"retained request/response differential; a reflected payload string "
                     f"alone is not proof.")
        evidence = []
        if cand.get("curl"):
            evidence.append(str(cand["curl"])[:2000])
        brief = (f"[param-DAST candidate] {name}\n"
                 f"Template: {tid} | Severity: {sev} | Role: {role}\n"
                 f"Matched: {matched[:300]}\n"
                 f"Reproduce and confirm with evidence, or reject as a false positive.")
        if not apply:
            results.append({"program": program, "endpoint": endpoint, "role": role,
                            "param": param, "template": tid})
            created += 1
            continue
        try:
            doc, was_created = tasks.create(
                program=program, asset=host, endpoint=endpoint,
                category=role, agent_role=role,
                title=f"Validate DAST {role.replace('WATCH_', '')}: {name}"[:120],
                brief=brief,
                priority=85,
                parameter=param,
                vulnerability_hypothesis=hypothesis,
                proposed_safe_test=safe_test,
                expected_secure_behavior=_EXPECTED.get(role, _EXPECTED["WATCH_SECURITY_RESEARCH"]),
                evidence_references=evidence,
                intel_confidence=0.7,
                created_by="param_dast_lane",
                metadata={"source": "param_dast_lane", "template_id": tid,
                          "dast_severity": sev, "matched_at": matched[:500]},
            )
            coll.update_one({"_id": cand["_id"]},
                            {"$set": {"status": "fed", "task_id": doc.get("task_id"),
                                      "task_created": bool(was_created)}})
            created += 1
            results.append({"task_id": doc.get("task_id"), "created": was_created,
                            "endpoint": endpoint, "role": role})
        except Exception as exc:  # one bad candidate must not abort the batch
            errors += 1
            coll.update_one({"_id": cand["_id"]},
                            {"$set": {"status": "error", "reason": str(exc)[:200]}})
    return {"apply": apply, "created": created, "skipped": skipped,
            "errors": errors, "results": results[:20]}


if __name__ == "__main__":
    import argparse
    import json
    ap = argparse.ArgumentParser(description="Feed param-DAST candidates into the hunt queue")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--limit", type=int, default=50)
    args = ap.parse_args()
    print(json.dumps(feed(apply=args.apply, limit=args.limit), ensure_ascii=False, default=str))
