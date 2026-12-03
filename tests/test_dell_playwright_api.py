#!/usr/bin/env python3
"""HTTP integration test for the Dell Playwright backend endpoints.

Runs the real Broker service against the local fixture.  No real Dell account is
used and no real password/OTP is submitted.
"""
from __future__ import annotations

import json
import os
import shutil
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
EMAIL = "alpha@example.test"
PASSWORD = "  Alpha Fake P@ss-\u0394-01  "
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
        with urllib.request.urlopen(request, timeout=240) as response:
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


def add_account(account: str = ACCOUNT, dispatch: bool = False) -> str:
    handle = f"account-{TARGET}-{account}"
    vault.put(handle, {"password": PASSWORD})
    profile = tempfile.mkdtemp(prefix="dell-pw-api-")
    db.auth_accounts().update_one(
        {"target": TARGET, "account": account},
        {"$set": {
            "target": TARGET, "account": account,
            "account_id": f"{TARGET}-{account}", "username": EMAIL,
            "secret_handle": handle, "identity_marker": EMAIL,
            "login_url": BASE + "/myaccount/en-us",
            "check_url": BASE + "/private",
            "logged_out_url_contains": "/myaccount/en-us",
            "allowed_hosts": [TARGET], "allow_private_hosts": True,
            "login_flow": "", "login_backend": "playwright_dell",
            "playwright_profile_dir": profile,
            "otp_source": "fixture", "otp_mode": "fixture",
            "gmail_mailbox_id": "primary", "ttl_hours": 1,
            "dispatch_enabled": dispatch,
        }},
        upsert=True,
    )
    return profile


def cleanup(profile: str | None, account: str = ACCOUNT) -> None:
    handle = f"account-{TARGET}-{account}"
    key = auth.session_key(TARGET, account)
    vault.delete(handle)
    vault.delete(f"state-{key}")
    db.auth_accounts().delete_one({"target": TARGET, "account": account})
    db.auth_sessions().delete_one({"target": TARGET, "account": account})
    db.auth_login_locks().delete_one({"target": TARGET, "account": account})
    db.db()["login_attempts"].delete_many({"target": TARGET, "account": account})
    db.auth_requests().delete_many({"target": TARGET, "account": account})
    tids = [row["task_id"] for row in db.tasks().find(
        {"asset": TARGET, "auth_account": account}, {"task_id": 1})]
    db.tasks().delete_many({"task_id": {"$in": tids}})
    db.task_events().delete_many({"task_id": {"$in": tids}})
    if profile:
        shutil.rmtree(profile, ignore_errors=True)
    # The older fixture test expects this shared file to exist.  Restore its
    # canonical value instead of deleting it.
    try:
        Path(OTP_FILE).write_text(json.dumps({
            "target": "fixture.local", "account": "primary",
            "code": "482913", "created_at": time.time(),
        }))
        os.chmod(OTP_FILE, 0o600)
    except OSError:
        pass


def main() -> int:
    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "fixture_dell_playwright.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    profile = None
    attempt_id = ""
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not healthy():
            time.sleep(0.2)
        assert healthy(), "fixture did not start"
        cleanup(None)
        # Separate delivery proof: a real OpenBot task is created and sent to
        # WATCH_AUTH_SESSION.  Abort immediately so the deterministic flow below
        # is not raced by the live agent.
        deliver_profile = add_account("pw-deliver", dispatch=True)
        status, delivered = api("/v1/login/start", {
            "target": TARGET, "account": "pw-deliver"}, admin=True)
        assert status == 200 and delivered.get("status") == "playwright_ready", delivered
        assert delivered.get("task_id"), delivered
        assert delivered.get("agent_id"), delivered
        assert delivered.get("delivery_id"), delivered
        delivery = openbot.delivery(delivered["agent_id"], delivered["delivery_id"])
        assert delivery and not delivery.get("error"), delivery
        api(f"/v1/login/playwright/{delivered['attempt_id']}/abort",
            {"reason": "delivery proof cleanup"}, admin=False)
        cleanup(deliver_profile, "pw-deliver")
        profile = add_account(ACCOUNT, dispatch=False)
        status, started = api("/v1/login/start", {
            "target": TARGET, "account": ACCOUNT}, admin=True)
        assert status == 200 and started.get("status") == "playwright_ready", started
        attempt_id = started["attempt_id"]
        assert started.get("task_id"), started
        assert started.get("agent_id"), started
        assert started.get("delivery_id") is None, started
        status, opened = api(
            f"/v1/login/playwright/{attempt_id}/open", {}, admin=False)
        assert status == 200 and opened.get("stage") == "waiting_for_human", opened
        assert opened.get("captcha_required") is True, opened
        assert opened.get("task_status") == "waiting_for_human", opened
        assert opened.get("captcha_url"), opened
        status, answered = api(
            f"/v1/login/playwright/{attempt_id}/answer",
            {"answer": "ABCDE"}, admin=True)
        assert status == 200 and answered.get("ok") is True, answered
        status, continued = api(
            f"/v1/login/playwright/{attempt_id}/continue", {}, admin=False)
        assert status == 200 and continued.get("stage") == "authenticated", continued
        status, private = api("/v1/request", {
            "target": TARGET, "account": ACCOUNT, "method": "GET",
            "url": BASE + "/private"}, admin=False)
        assert status == 200 and private.get("status") == 200, private
        assert "alpha@example.test" in (private.get("body") or ""), private
        assert private.get("browser") == "Playwright-Dell", private
        assert "sid=" not in json.dumps(private), private
        status, backend_status = api(
            f"/v1/login/playwright/{attempt_id}", admin=True)
        assert status == 200 and backend_status.get("context_alive") is True, backend_status
        assert backend_status.get("stage") == "authenticated", backend_status
        session = db.auth_sessions().find_one(
            {"target": TARGET, "account": ACCOUNT}) or {}
        tasks.complete(started["task_id"], status="completed",
                       summary="fixture Playwright login authenticated",
                       confidence=1.0, agent_id=started.get("agent_id"),
                       details={"validation_outcome": "TESTED_NEGATIVE"})
        task_doc = tasks.get(started["task_id"]) or {}
        serialized = json.dumps(
            {"started": started, "opened": opened, "answered": answered,
             "continued": continued, "private": private}, ensure_ascii=False)
        result = {
            "start_status": started.get("status"),
            "task_id_present": bool(started.get("task_id")),
            "agent_id_present": bool(started.get("agent_id")),
            "delivery_disabled_for_deterministic_flow": started.get("delivery_id") is None,
            "task_agent_role": task_doc.get("agent_role"),
            "task_status": task_doc.get("status"),
            "open_stage": opened.get("stage"),
            "open_cause": opened.get("cause"),
            "captcha_required": opened.get("captcha_required"),
            "captcha_url": opened.get("captcha_url"),
            "waiting_task_status": opened.get("task_status"),
            "answer_ok": answered.get("ok"),
            "continue_stage": continued.get("stage"),
            "trusted_device": continued.get("trusted_device"),
            "request_status": private.get("status"),
            "request_browser": private.get("browser"),
            "context_alive": backend_status.get("context_alive"),
            "session_active": session.get("status") == "active",
            "session_source": session.get("source"),
            "no_password_in_output": PASSWORD not in serialized,
            "no_captcha_answer_in_output": "ABCDE" not in serialized,
            "no_cookie_in_output": ("sid=" not in serialized and
                                    "Set-Cookie" not in serialized),
        }
        result["ok"] = all([
            result["start_status"] == "playwright_ready",
            result["task_id_present"],
            result["agent_id_present"],
            result["delivery_disabled_for_deterministic_flow"],
            result["task_agent_role"] == "WATCH_AUTH_SESSION",
            result["task_status"] == "completed",
            result["open_stage"] == "waiting_for_human",
            result["open_cause"] == "captcha_required",
            result["captcha_required"] is True,
            result["captcha_url"],
            result["waiting_task_status"] == "waiting_for_human",
            result["answer_ok"],
            result["continue_stage"] == "authenticated",
            result["trusted_device"] == "checked",
            result["request_status"] == 200,
            result["request_browser"] == "Playwright-Dell",
            result["context_alive"] is True,
            result["session_active"],
            result["session_source"] == "playwright_dell",
            result["no_password_in_output"],
            result["no_captcha_answer_in_output"],
            result["no_cookie_in_output"],
        ])
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    finally:
        if attempt_id:
            try:
                api(f"/v1/login/playwright/{attempt_id}/abort",
                    {"reason": "api fixture cleanup"}, admin=True)
            except Exception:
                pass
        cleanup(profile)
        cleanup(None, "pw-deliver")
        fixture.terminate()
        try:
            fixture.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fixture.kill()


if __name__ == "__main__":
    raise SystemExit(main())
