"""Report NEW CONFIRMED findings exactly once.

First run: baseline. Every CONFIRMED finding present is recorded as seen and
no notification is sent.

Later runs: each CONFIRMED finding not yet in the seen set gets an owner
notification and a dated section in ALERTS.md, then is added to the seen set.
Silent when there is nothing new.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from bughunt import db, notify
from bughunt import openbot

WATCH_UI_BASE = os.environ.get("BUGHUNT_WATCH_UI_BASE", "http://169.58.88.249:5000").rstrip("/")

WATERMARK_KEY = "finding_reporter_seen_ids"
INITIALIZED_KEY = "finding_reporter_initialized"
ALERTS_PATH = Path("/opt/watch/reports/bug-hunters/ALERTS.md")


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _build_body(finding: dict) -> str:
    try:
        confidence = float(finding.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0
    program = finding.get("program_name", "unknown")
    asset = finding.get("asset") or ""
    prog_link = f"{WATCH_UI_BASE}/ui/program/{program}"
    search_link = f"{WATCH_UI_BASE}/ui/search?q={quote(asset)}&kind=http" if asset else f"{WATCH_UI_BASE}/ui/search"

    def section(label, value, limit):
        v = str(value or "").strip()
        return f"{label}\n{v[:limit]}" if v else ""

    parts = [
        finding.get("title") or "(untitled)",
        "",
        f"🎯 Program: {program}  |  Severity: {finding.get('severity','unknown')}  |  Confidence: {confidence:.2f}",
        f"🏷️ Category: {finding.get('category','?')}",
        f"🔗 Endpoint: {finding.get('endpoint') or 'n/a'}",
        f"🔐 Auth: {finding.get('auth_context') or 'unauthenticated'}",
        f"🆔 Finding: {finding.get('finding_id')}  |  Published: {finding.get('published', False)}",
        "",
        section("📄 Impact:", finding.get("impact"), 800),
        section("🔁 Reproduction steps:", finding.get("reproduction"), 1500),
        section("✅ Expected:", finding.get("expected"), 500),
        section("❌ Observed:", finding.get("observed"), 500),
        "",
        "🖥️ Watch UI:",
        f"- Program dashboard: {prog_link}",
        f"- Search this asset: {search_link}",
        f"📁 Full report: {finding.get('report_path') or 'n/a'}",
    ]
    return "\n".join(p for p in parts if p != "")


def _append_alert(finding: dict, body: str, now_iso: str) -> None:
    title = str(finding.get("title") or "(untitled)")
    section = (
        f"## {finding.get('finding_id')} — {title} "
        f"({finding.get('severity', 'unknown')}) — {now_iso}\n\n"
        f"{body}\n\n"
    )
    ALERTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with ALERTS_PATH.open("a", encoding="utf-8") as fh:
        fh.write(section)


def _push_to_reporter_agent(title: str, body: str, finding_id: str) -> bool:
    """Deliver a finding into the dedicated Finding Reporter agent thread.
    Returns True on success. The agent must have local-scripts/automation
    enabled by the owner; until then this returns False and the caller falls
    back to the Coordinator notify path."""
    try:
        import secrets
        mapping = openbot.mapping() or {}
        info = mapping.get("WATCH_REPORTER") or {}
        agent_id = info.get("agent_id")
        if not agent_id:
            return False
        text = f"{title}\n\n{body}"
        res = openbot.send_message(agent_id, text, secrets.token_hex(8))
        if isinstance(res, dict) and (res.get("error") or res.get("http_status")):
            return False
        return True
    except Exception:
        return False


def run() -> None:
    confirmed =list(db.findings().find({"state": "CONFIRMED"}, {"_id": 0}))
    confirmed_ids = [f.get("finding_id") for f in confirmed if f.get("finding_id")]

    seen = set(db.get_state(WATERMARK_KEY, []) or [])
    initialized = db.get_state(INITIALIZED_KEY, False)

    if not initialized:
        seen.update(confirmed_ids)
        db.set_state(WATERMARK_KEY, sorted(seen))
        db.set_state(INITIALIZED_KEY, True)
        print(json.dumps({"baseline": len(confirmed_ids)}))
        return

    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    reported = 0
    try:
        for finding in confirmed:
            finding_id = finding.get("finding_id")
            if not finding_id or finding_id in seen:
                continue
            try:
                title = f"Confirmed: {str(finding.get('title') or '')[:120]}"
                body = _build_body(finding)
                if not _push_to_reporter_agent(title, body, finding_id):
                    notify.queue(
                        kind="confirmed_finding", title=title, body=body,
                        ref={"finding_id": finding_id}, dedupe_minutes=1440)
            except Exception as exc:  # one bad finding must not abort the batch
                _log(f"finding_reporter: notify failed for {finding_id}: {exc!r}")
                continue  # not marked seen, retried on the next run

            try:
                _append_alert(finding, body, now_iso)
            except Exception as exc:
                # Notification already queued; the alert log is best-effort.
                _log(f"finding_reporter: ALERTS.md write failed for {finding_id}: {exc!r}")

            seen.add(finding_id)
            reported += 1
    finally:
        db.set_state(WATERMARK_KEY, sorted(seen))

    print(json.dumps({"reported": reported, "total_confirmed": len(confirmed_ids)}))


if __name__ == "__main__":
    run()
