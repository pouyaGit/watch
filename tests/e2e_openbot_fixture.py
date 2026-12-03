#!/usr/bin/env python3
"""Live OpenBot test: WATCH_AUTH_SESSION drives the Broker Playwright fixture.

This uses the real OpenBot agent and delivery path.  It never touches Dell or a
real credential.  It proves task creation, delivery, agent commands, CAPTCHA
handoff, same-attempt continuation and session completion.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bughunt import auth, db, openbot, tasks, vault  # noqa: E402

BASE = "https://fixture.local:8803"
TARGET = "fixture.local"
ACCOUNT = "pw-alpha"
OTP_FILE = "/var/lib/bughunt/state/fixture-otp.json"


def token(name: str) -> str:
    return Path(f"/etc/bughunt/{name}.token").read_text().strip()


def api(path: str, payload=None, admin: bool = False, method: str | None = None):
    request = urllib.request.Request(
        "http://127.0.0.1:8787" + path,
        data=None if payload is None else json.dumps(payload).encode(),
        method=method or ("POST" if payload is not None else "GET"))
    request.add_header("Authorization", f"Bearer {token('admin' if admin else 'broker')}")
    if payload is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


def healthy() -> bool:
    try:
        with urllib.request.urlopen(
                BASE + "/health", timeout=2,
                context=__import__("ssl")._create_unverified_context()) as response:
            return response.read().decode().strip() == "ok"
    except Exception:
        return False


def add_account() -> str:
    handle = f"account-{TARGET}-{ACCOUNT}"
    vault.put(handle, {"password": "  Alpha Fake P@ss-\u0394-01  "})
    profile = tempfile.mkdtemp(prefix="pw-e2e-")
    db.auth_accounts().update_one(
        {"target": TARGET, "account": ACCOUNT},
        {"$set": {
            "target": TARGET, "account": ACCOUNT,
            "account_id": f"{TARGET}-{ACCOUNT}",
            "username": "alpha@example.test", "secret_handle": handle,
            "identity_marker": "alpha@example.test",
            "login_url": BASE + "/myaccount/en-us",
            "check_url": BASE + "/private",
            "logged_out_url_contains": "/myaccount/en-us",
            "allowed_hosts": [TARGET], "allow_private_hosts": True,
            "login_flow": "", "login_backend": "playwright_dell",
            "playwright_profile_mode": "fresh",
            "playwright_profile_dir": profile,
            "otp_source": "fixture", "otp_mode": "fixture",
            "gmail_mailbox_id": "primary", "ttl_hours": 1,
            "dispatch_enabled": True,
        }}, upsert=True)
    return profile


def cleanup(profile: str | None) -> None:
    key = auth.session_key(TARGET, ACCOUNT)
    vault.delete(f"account-{TARGET}-{ACCOUNT}")
    vault.delete(f"state-{key}")
    db.auth_accounts().delete_one({"target": TARGET, "account": ACCOUNT})
    db.auth_sessions().delete_one({"target": TARGET, "account": ACCOUNT})
    db.auth_login_locks().delete_one({"target": TARGET, "account": ACCOUNT})
    db.db()["login_attempts"].delete_many({"target": TARGET, "account": ACCOUNT})
    db.auth_requests().delete_many({"target": TARGET, "account": ACCOUNT})
    tids = [row["task_id"] for row in db.tasks().find(
        {"asset": TARGET, "auth_account": ACCOUNT}, {"task_id": 1})]
    db.tasks().delete_many({"task_id": {"$in": tids}})
    db.task_events().delete_many({"task_id": {"$in": tids}})
    if profile:
        shutil.rmtree(profile, ignore_errors=True)
    try:
        Path(OTP_FILE).write_text(json.dumps({
            "target": "fixture.local", "account": "primary",
            "code": "482913", "created_at": time.time()}))
        os.chmod(OTP_FILE, 0o600)
    except OSError:
        pass


def agent_messages(agent_id: str) -> list[dict]:
    p = "/var/lib/openbot/.config/OpenBot/openbot.db"
    thread = f"openbot-thread-{agent_id}"
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        rows = con.execute(
            "select created_at,item_type,substr(message_json,1,500) "
            "from projection_thread_messages where thread_id=? "
            "order by ordinal desc limit 8", (thread,)).fetchall()
        con.close()
        return [{"at": r[0], "type": r[1], "text": r[2]} for r in rows]
    except Exception as exc:
        return [{"error": type(exc).__name__}]


def deliveries(agent_id: str) -> list[dict]:
    p = "/var/lib/openbot/.config/OpenBot/openbot.db"
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        rows = con.execute(
            "select delivery_id,status,created_at from projection_deliveries "
            "where recipient_agent_id=? order by rowid desc limit 8",
            (agent_id,)).fetchall()
        con.close()
        return [{"delivery_id": r[0], "status": r[1], "at": r[2]} for r in rows]
    except Exception as exc:
        return [{"error": type(exc).__name__}]


def main() -> int:
    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "fixture_dell_playwright.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    profile = None
    attempt_id = ""
    result: dict = {}
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not healthy():
            time.sleep(0.2)
        assert healthy(), "fixture did not start"
        cleanup(None)
        profile = add_account()
        status, started = api("/v1/login/start", {
            "target": TARGET, "account": ACCOUNT}, admin=True)
        assert status == 200, started
        attempt_id = started["attempt_id"]
        task_id = started.get("task_id")
        agent_id = started.get("agent_id")
        result.update({"attempt_id": attempt_id, "task_id": task_id,
                       "agent_id": agent_id,
                       "delivery_id": started.get("delivery_id")})
        print("START", json.dumps({k: result[k] for k in
                                   ("attempt_id", "task_id", "agent_id",
                                    "delivery_id")}), flush=True)

        # Wait for the real agent to call playwright-open and park for CAPTCHA.
        captcha_ready = False
        for _ in range(36):  # up to 3 minutes
            time.sleep(5)
            doc = db.db()["login_attempts"].find_one(
                {"attempt_id": attempt_id}) or {}
            task = tasks.get(task_id or "") or {}
            print("POLL", doc.get("state"), task.get("status"), flush=True)
            if doc.get("state") == "HUMAN_INTERACTION_REQUIRED":
                captcha_ready = True
                break
            if doc.get("state") in ("LOGIN_FAILED", "AUTHENTICATED"):
                break
        result["captcha_ready"] = captcha_ready
        result["deliveries"] = deliveries(agent_id or "")
        result["agent_messages"] = agent_messages(agent_id or "")
        if captcha_ready:
            status, answered = api(
                f"/v1/login/playwright/{attempt_id}/answer",
                {"answer": "ABCDE"}, admin=True)
            result["owner_answer"] = {"status": status, "body": answered}
            print("ANSWER", json.dumps(result["owner_answer"], default=str),
                  flush=True)
            for _ in range(36):
                time.sleep(5)
                doc = db.db()["login_attempts"].find_one(
                    {"attempt_id": attempt_id}) or {}
                task = tasks.get(task_id or "") or {}
                print("POLL2", doc.get("state"), task.get("status"), flush=True)
                if doc.get("state") == "AUTHENTICATED":
                    # Give the agent time to verify the session and close the
                    # task; the login context remains available meanwhile.
                    for _ in range(18):
                        time.sleep(5)
                        task = tasks.get(task_id or "") or {}
                        print("POLL3", doc.get("state"), task.get("status"),
                              flush=True)
                        if task.get("status") in ("completed", "failed"):
                            break
                    break
                if doc.get("state") == "LOGIN_FAILED" or \
                        task.get("status") in ("completed", "failed"):
                    break
        doc = db.db()["login_attempts"].find_one({"attempt_id": attempt_id}) or {}
        task = tasks.get(task_id or "") or {}
        session = db.auth_sessions().find_one(
            {"target": TARGET, "account": ACCOUNT}) or {}
        result.update({
            "final_attempt_state": doc.get("state"),
            "final_task_status": task.get("status"),
            "session_status": session.get("status"),
            "session_source": session.get("source"),
            "agent_deliveries": deliveries(agent_id or ""),
            "agent_messages_final": agent_messages(agent_id or ""),
        })
        result["ok"] = bool(
            result.get("delivery_id") and captcha_ready and
            task.get("status") == "completed" and
            session.get("status") == "active")
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0 if result["ok"] else 1
    finally:
        if attempt_id:
            try:
                api(f"/v1/login/playwright/{attempt_id}/abort",
                    {"reason": "e2e fixture cleanup"}, admin=False)
            except Exception:
                pass
        cleanup(profile)
        fixture.terminate()
        try:
            fixture.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fixture.kill()


if __name__ == "__main__":
    raise SystemExit(main())
