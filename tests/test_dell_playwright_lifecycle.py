#!/usr/bin/env python3
"""Lifecycle tests: 403 classification, lock release, expiry, cancellation."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bughunt import auth, db, login, vault  # noqa: E402

BASE = "https://fixture.local:8803"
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
                context=ssl._create_unverified_context()) as response:
            return response.read().decode().strip() == "ok"
    except Exception:
        return False


def add_account(account: str, path: str) -> str:
    handle = f"account-{account}"
    vault.put(handle, {"password": "fixture-password"})
    profile = tempfile.mkdtemp(prefix=f"{account}-")
    db.auth_accounts().update_one(
        {"target": "fixture.local", "account": account},
        {"$set": {
            "target": "fixture.local", "account": account,
            "account_id": f"fixture.local-{account}",
            "username": "alpha@example.test", "secret_handle": handle,
            "identity_marker": "alpha@example.test",
            "login_url": BASE + path, "check_url": BASE + "/private",
            "logged_out_url_contains": "/myaccount/en-us",
            "allowed_hosts": ["fixture.local"], "allow_private_hosts": True,
            "login_flow": "", "login_backend": "playwright_dell",
            "playwright_profile_mode": "fresh",
            "playwright_profile_dir": profile,
            "otp_source": "fixture", "otp_mode": "fixture",
            "gmail_mailbox_id": "primary", "ttl_hours": 1,
            "dispatch_enabled": False,
        }}, upsert=True)
    return profile


def cleanup(accounts: list[str], profiles: list[str]) -> None:
    for account in accounts:
        key = auth.session_key("fixture.local", account)
        vault.delete(f"account-{account}")
        vault.delete(f"state-{key}")
        db.auth_accounts().delete_one({"target": "fixture.local", "account": account})
        db.auth_sessions().delete_one({"target": "fixture.local", "account": account})
        db.auth_login_locks().delete_one({"target": "fixture.local", "account": account})
        db.db()["login_attempts"].delete_many({"target": "fixture.local", "account": account})
        db.auth_requests().delete_many({"target": "fixture.local", "account": account})
        tids = [row["task_id"] for row in db.tasks().find(
            {"asset": "fixture.local", "auth_account": account}, {"task_id": 1})]
        db.tasks().delete_many({"task_id": {"$in": tids}})
        db.task_events().delete_many({"task_id": {"$in": tids}})
    for profile in profiles:
        shutil.rmtree(profile, ignore_errors=True)
    try:
        Path(OTP_FILE).write_text(json.dumps({
            "target": "fixture.local", "account": "primary",
            "code": "482913", "created_at": time.time()}))
        os.chmod(OTP_FILE, 0o600)
    except OSError:
        pass


def start(account: str) -> dict:
    status, body = api("/v1/login/start", {
        "target": "fixture.local", "account": account}, admin=True)
    assert status == 200, body
    return body


def main() -> int:
    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "fixture_dell_playwright.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    accounts = ["pw-denied", "pw-empty", "pw-cancel", "pw-expire"]
    profiles: list[str] = []
    attempt_ids: list[str] = []
    result: dict = {}
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not healthy():
            time.sleep(0.2)
        assert healthy(), "fixture did not start"
        cleanup(accounts, profiles)
        profiles = [add_account(a, "/denied" if a == "pw-denied" else
                                "/empty" if a == "pw-empty" else
                                "/myaccount/en-us") for a in accounts]

        denied = start("pw-denied")
        attempt_ids.append(denied["attempt_id"])
        status, opened = api(
            f"/v1/login/playwright/{denied['attempt_id']}/open", {}, admin=False)
        assert status == 200 and opened.get("stage") == "blocked_access", opened
        assert opened.get("access_denied") is True, opened
        assert opened.get("email_field") is False, opened
        assert opened.get("http_status") == 403, opened
        status, denied_status = api(
            f"/v1/login/playwright/{denied['attempt_id']}", admin=True)
        denied_attempt = (denied_status.get("attempt") or {})
        denied_lock = db.auth_login_locks().find_one(
            {"target": "fixture.local", "account": "pw-denied"}) or {}
        reset_status, reset = api(
            "/v1/login/playwright/fixture.local/pw-denied/reset-lock",
            {"reason": "403 fixture reviewed"}, admin=True)

        empty = start("pw-empty")
        attempt_ids.append(empty["attempt_id"])
        status, empty_opened = api(
            f"/v1/login/playwright/{empty['attempt_id']}/open", {}, admin=False)
        assert status == 200 and empty_opened.get("stage") == "waiting_for_human", empty_opened
        assert empty_opened.get("cause") == "unknown_page_state", empty_opened
        assert empty_opened.get("email_field") is False, empty_opened
        api(f"/v1/login/playwright/{empty['attempt_id']}/abort",
            {"reason": "unknown page fixture"}, admin=False)

        cancel = start("pw-cancel")
        attempt_ids.append(cancel["attempt_id"])
        status, cancel_opened = api(
            f"/v1/login/playwright/{cancel['attempt_id']}/open", {}, admin=False)
        assert status == 200 and cancel_opened.get("stage") == "waiting_for_human", cancel_opened
        api(f"/v1/login/playwright/{cancel['attempt_id']}/abort",
            {"reason": "cancellation fixture"}, admin=False)
        cancel_lock = db.auth_login_locks().find_one(
            {"target": "fixture.local", "account": "pw-cancel"}) or {}
        status, cancel_status = api(
            f"/v1/login/playwright/{cancel['attempt_id']}", admin=True)
        assert cancel_status.get("context_alive") is False, cancel_status

        expire = start("pw-expire")
        attempt_ids.append(expire["attempt_id"])
        status, expire_opened = api(
            f"/v1/login/playwright/{expire['attempt_id']}/open", {}, admin=False)
        assert status == 200 and expire_opened.get("stage") == "waiting_for_human", expire_opened
        db.db()["login_attempts"].update_one(
            {"attempt_id": expire["attempt_id"]},
            {"$set": {"expires_at": db.utcnow().replace(tzinfo=None)}})
        # Run expiry inside the Broker process so its Playwright context closes.
        api("/v1/login/expire", {}, admin=True)
        expire_doc = login.get(expire["attempt_id"]) or {}
        expire_lock = db.auth_login_locks().find_one(
            {"target": "fixture.local", "account": "pw-expire"}) or {}
        status, expire_status = api(
            f"/v1/login/playwright/{expire['attempt_id']}", admin=True)
        result = {
            "denied_stage": opened.get("stage"),
            "denied_http_status": opened.get("http_status"),
            "denied_email_field": opened.get("email_field"),
            "denied_attempt_state": denied_attempt.get("state"),
            "denied_task_status": _task_status(denied.get("task_id")),
            "denied_lock_not_active": denied_lock.get("active_attempt_id") is None,
            "denied_reset_ready": (reset.get("state") == "READY"),
            "empty_stage": empty_opened.get("stage"),
            "empty_cause": empty_opened.get("cause"),
            "empty_not_username": empty_opened.get("email_field") is False,
            "cancel_lock_not_active": cancel_lock.get("active_attempt_id") is None,
            "cancel_context_closed": cancel_status.get("context_alive") is False,
            "expire_state": expire_doc.get("state"),
            "expire_lock_not_active": expire_lock.get("active_attempt_id") is None,
            "expire_context_closed": expire_status.get("context_alive") is False,
        }
        result["ok"] = all([
            result["denied_stage"] == "blocked_access",
            result["denied_http_status"] == 403,
            result["denied_email_field"] is False,
            result["denied_attempt_state"] == "LOGIN_FAILED",
            result["denied_task_status"] == "failed",
            result["denied_lock_not_active"],
            result["denied_reset_ready"],
            result["empty_stage"] == "waiting_for_human",
            result["empty_cause"] == "unknown_page_state",
            result["empty_not_username"],
            result["cancel_lock_not_active"],
            result["cancel_context_closed"],
            result["expire_state"] == "LOGIN_FAILED",
            result["expire_lock_not_active"],
            result["expire_context_closed"],
        ])
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    finally:
        for attempt_id in attempt_ids:
            try:
                api(f"/v1/login/playwright/{attempt_id}/abort",
                    {"reason": "lifecycle fixture cleanup"}, admin=False)
            except Exception:
                pass
        cleanup(accounts, profiles)
        fixture.terminate()
        try:
            fixture.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fixture.kill()


def _task_status(task_id: str | None) -> str:
    from bughunt import tasks
    return str((tasks.get(task_id or "") or {}).get("status") or "")


if __name__ == "__main__":
    raise SystemExit(main())
