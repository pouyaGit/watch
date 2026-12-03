"""Turn DOM-XSS/postMessage candidates (from scripts/dom_xss_lane.py) into
WATCH_XSS validation tasks. DOM XSS is client-side, so these are anonymous
(auth_required=False) and dispatch without the authenticated quality gate; the
XSS specialist reproduces the source->sink flow in a real browser.

Dry-run by default.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from . import db, tasks


def feed(*, apply: bool = False, limit: int = 40) -> dict[str, Any]:
    coll = db.db()["dom_candidates"]
    created, skipped, errors = 0, 0, 0
    results = []
    for cand in coll.find({"status": "new"}).sort("created_at", 1).limit(limit):
        program = cand.get("program")
        asset_url = str(cand.get("asset_url") or "")
        host = cand.get("host") or (urlparse(asset_url).hostname or "")
        src = cand.get("top_source") or "a DOM source"
        sink = cand.get("top_sink") or "a dangerous sink"
        pm = bool(cand.get("postmessage"))
        if not (program and host and asset_url):
            skipped += 1
            coll.update_one({"_id": cand["_id"]},
                            {"$set": {"status": "skipped", "reason": "incomplete"}})
            continue
        kind = "postMessage handler" if pm else "DOM source->sink"
        hypothesis = (
            f"Static JS analysis (jsflow) traced a {kind} flow in {asset_url}: "
            f"'{src}' reaches '{sink}' through a real assignment chain "
            f"({cand.get('candidates')} candidate flow(s)). This is a potential "
            f"DOM-based XSS that a WAF cannot see (client-side).")
        safe_test = (
            f"Load a page that includes {asset_url} in a real browser. "
            + ("Send a crafted postMessage from a different origin and confirm "
               "whether the handler passes attacker data to the sink without "
               "origin/structure validation. "
               if pm else
               f"Drive the '{src}' source (e.g. location.hash/search/name) with a "
               f"unique harmless marker and confirm whether it reaches '{sink}' and "
               "executes. ")
            + "Use the smallest context-safe proof; do not use a disruptive payload.")
        brief = (f"[DOM-XSS candidate] {src} -> {sink} ({kind}) in {asset_url}\n"
                 f"jsflow candidates={cand.get('candidates')} flows={cand.get('flows')}. "
                 f"Reproduce in a browser, or reject with evidence.")
        if not apply:
            results.append({"program": program, "asset": asset_url,
                            "flow": f"{src}->{sink}", "postmessage": pm})
            created += 1
            continue
        try:
            doc, was_created = tasks.create(
                program=program, asset=host, endpoint=asset_url,
                category="WATCH_XSS", agent_role="WATCH_XSS",
                title=f"DOM-XSS: {src}->{sink}"[:120],
                brief=brief, priority=80,
                behavior="dom_xss",
                auth_required=False,
                vulnerability_hypothesis=hypothesis,
                attack_preconditions=(
                    "Attacker supplies a victim a crafted URL; the page that loads this "
                    "asset reads an attacker-controlled client-side source "
                    "(location.hash/search/name, referrer, or cross-origin postMessage) "
                    "that the traced flow passes to the sink. No auth/server parameter "
                    "needed (DOM-based, client-side, WAF-blind)."),
                proposed_safe_test=safe_test,
                expected_secure_behavior=(
                    "Untrusted DOM input must be sanitized/encoded before a sink; "
                    "postMessage handlers must validate origin and message shape."),
                evidence_references=[f"jsflow:{cand.get('asset_sha256')}"],
                quality_gate_passed=True,
                quality_gate={"ok": True, "action": "hunt", "category": "WATCH_XSS",
                              "basis": "dom_client_side_flow_browser_reproduction", "missing": []},
                intel_confidence=0.65,
                created_by="dom_xss_lane",
                metadata={"source": "dom_xss_lane", "asset_sha256": cand.get("asset_sha256"),
                          "top_source": src, "top_sink": sink, "postmessage": pm,
                          "jsflow_candidates": cand.get("candidates")},
            )
            coll.update_one({"_id": cand["_id"]},
                            {"$set": {"status": "fed", "task_id": doc.get("task_id"),
                                      "task_created": bool(was_created)}})
            created += 1
            results.append({"task_id": doc.get("task_id"), "created": was_created,
                            "asset": asset_url})
        except Exception as exc:
            errors += 1
            coll.update_one({"_id": cand["_id"]},
                            {"$set": {"status": "error", "reason": str(exc)[:200]}})
    return {"apply": apply, "created": created, "skipped": skipped,
            "errors": errors, "results": results[:20]}


if __name__ == "__main__":
    import argparse
    import json
    ap = argparse.ArgumentParser(description="Feed DOM-XSS candidates into the hunt queue")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args()
    print(json.dumps(feed(apply=args.apply, limit=args.limit), ensure_ascii=False, default=str))
