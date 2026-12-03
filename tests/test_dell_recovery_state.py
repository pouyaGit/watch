#!/usr/bin/env python3
"""Regression tests for the Dell state machine and identity recovery.

All accounts, credentials and pages are local fixtures.  No real Dell account
is used.  The tests prove:

* Overview 200 without an identity marker -> no commit;
* Overview with the full account email -> commit;
* Overview with another account's email -> mismatch, no commit;
* first name / "My Account" only -> no commit;
* a stale OTP_REQUIRED state plus an Overview page -> no email/password resubmit;
* the live context/profile is preserved during read-only inspection;
* a 403 before the password field does not consume the daily quota.
"""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OTP_FILE = "/var/lib/bughunt/state/fixture-otp.json"
os.environ["BUGHUNT_ALLOW_FIXTURE_OTP"] = "1"
os.environ["BUGHUNT_FIXTURE_OTP_FILE"] = OTP_FILE

from bughunt import auth, db, dell_playwright, login, vault  # noqa: E402

BASE = "https://fixture.local:8803"
TARGET = "fixture.local"
ALPHA = "alpha@example.test"
BETA = "beta@example.test"
PASSWORD = "  Alpha Fake P@ss-\u0394-01  "


def healthy() -> bool:
    try:
        with urllib.request.urlopen(
                BASE + "/health", timeout=2,
                context=ssl._create_unverified_context()) as response:
            return response.read().decode().strip() == "ok"
    except Exception:
        return False


def cleanup(accounts: list[str]) -> None:
    for account in accounts:
        key = auth.session_key(TARGET, account)
        vault.delete(f"account-{TARGET}-{account}")
        vault.delete(f"state-{key}")
        doc = db.auth_accounts().find_one({"target": TARGET, "account": account}) or {}
        profile = doc.get("playwright_profile_dir")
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


def add_account(account: str, *, marker: str = ALPHA,
                check_url: str = BASE + "/account/api/me",
                login_path: str = "/myaccount/en-us") -> str:
    handle = f"account-{TARGET}-{account}"
    vault.put(handle, {"password": PASSWORD})
    profile = tempfile.mkdtemp(prefix=f"dell-recover-{account}-")
    db.auth_accounts().update_one(
        {"target": TARGET, "account": account},
        {"$set": {
            "target": TARGET, "account": account,
            "account_id": f"{TARGET}-{account}", "username": marker,
            "secret_handle": handle, "identity_marker": marker,
            "identity_check_url": check_url,
            "login_url": BASE + login_path,
            "check_url": check_url,
            "logged_out_url_contains": "/myaccount/en-us",
            "allowed_hosts": [TARGET], "allow_private_hosts": True,
            "login_flow": "", "login_backend": "playwright_dell",
            "playwright_profile_mode": "fresh",
            "playwright_profile_dir": profile,
            "otp_source": "fixture", "otp_mode": "fixture",
            "gmail_mailbox_id": "primary", "ttl_hours": 1,
            "max_attempts_per_day": 15, "max_attempts_per_15m": 2,
            "dispatch_enabled": False,
        }},
        upsert=True,
    )
    return profile


def force_login(backend, account: str, email: str) -> None:
    key = backend._key(TARGET, account)
    page = backend._pages[key]

    def navigate():
        page.goto(f"{BASE}/test-login?email={email}",
                  wait_until="domcontentloaded", timeout=30_000)
        page.wait_for_timeout(1_000)
        return page.url

    backend._worker.call(navigate, timeout=60)


def force_path(backend, account: str, path: str) -> None:
    key = backend._key(TARGET, account)
    page = backend._pages[key]

    def navigate():
        page.goto(BASE + path, wait_until="domcontentloaded", timeout=30_000)
        page.wait_for_timeout(1_000)
        return page.url

    backend._worker.call(navigate, timeout=60)


def set_state(attempt_id: str, state: str) -> None:
    db.db()["login_attempts"].update_one(
        {"attempt_id": attempt_id}, {"$set": {"state": state}})


def start(account: str) -> dict:
    return login.start(target=TARGET, account=account,
                       requested_by="recovery-test", approved=True,
                       backend="playwright_dell")


def main() -> int:
    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "fixture_dell_playwright.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={**os.environ, "FIXTURE_OTP_FILE": OTP_FILE})
    accounts = ["pw-stale-otp", "pw-no-identity", "pw-mismatch",
                "pw-first-name", "pw-403"]
    result: dict = {}
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not healthy():
            time.sleep(0.2)
        assert healthy(), "fixture did not start"
        cleanup(accounts)
        backend = dell_playwright.backend()

        # 1) Stale OTP_REQUIRED state + Overview: no email/password resubmit.
        add_account("pw-stale-otp")
        attempt = start("pw-stale-otp")
        backend.open_login(TARGET, "pw-stale-otp", attempt["attempt_id"])
        force_login(backend, "pw-stale-otp", ALPHA)
        set_state(attempt["attempt_id"], "OTP_REQUIRED")
        stale = backend.continue_login(
            TARGET, "pw-stale-otp", attempt["attempt_id"], "")
        stale_session = db.auth_sessions().find_one(
            {"target": TARGET, "account": "pw-stale-otp"}) or {}
        stale_attempt = login.get(attempt["attempt_id"]) or {}
        stale_status = backend.status(TARGET, "pw-stale-otp")

        # 2) Overview 200 without an identity marker -> no commit.
        add_account("pw-no-identity", check_url=BASE + "/account/api/anonymous")
        noid = start("pw-no-identity")
        backend.open_login(TARGET, "pw-no-identity", noid["attempt_id"])
        force_login(backend, "pw-no-identity", ALPHA)
        force_path(backend, "pw-no-identity", "/myaccount/en-us/overview-anon")
        set_state(noid["attempt_id"], "OTP_REQUIRED")
        noid_result = backend.continue_login(
            TARGET, "pw-no-identity", noid["attempt_id"], "")
        noid_session = db.auth_sessions().find_one(
            {"target": TARGET, "account": "pw-no-identity"}) or {}
        noid_attempt = login.get(noid["attempt_id"]) or {}
        noid_inspect = backend.inspect_current(
            TARGET, "pw-no-identity", noid["attempt_id"], probe=True)

        # 3) Overview with another account's email -> mismatch, no commit.
        add_account("pw-mismatch", check_url=BASE + "/account/api/me")
        mismatch = start("pw-mismatch")
        backend.open_login(TARGET, "pw-mismatch", mismatch["attempt_id"])
        force_login(backend, "pw-mismatch", BETA)
        set_state(mismatch["attempt_id"], "OTP_REQUIRED")
        mismatch_result = backend.continue_login(
            TARGET, "pw-mismatch", mismatch["attempt_id"], "")
        mismatch_session = db.auth_sessions().find_one(
            {"target": TARGET, "account": "pw-mismatch"}) or {}
        mismatch_attempt = login.get(mismatch["attempt_id"]) or {}

        # 4) First name / "My Account" only -> no commit.
        add_account("pw-first-name", check_url=BASE + "/account/api/anonymous")
        first = start("pw-first-name")
        backend.open_login(TARGET, "pw-first-name", first["attempt_id"])
        force_login(backend, "pw-first-name", ALPHA)
        force_path(backend, "pw-first-name", "/myaccount/en-us/overview-anon")
        set_state(first["attempt_id"], "OTP_REQUIRED")
        first_result = backend.continue_login(
            TARGET, "pw-first-name", first["attempt_id"], "")
        first_session = db.auth_sessions().find_one(
            {"target": TARGET, "account": "pw-first-name"}) or {}

        # 5) A 403 before the password field does not consume quota.
        add_account("pw-403", login_path="/denied")
        denied = start("pw-403")
        opened = backend.open_login(TARGET, "pw-403", denied["attempt_id"])
        denied_attempt = login.get(denied["attempt_id"]) or {}
        denied_quota = login._quota_snapshot(TARGET, "pw-403")

        # 6) A lost/expired context reports AUTH_REQUIRED instead of guessing.
        backend.close(TARGET, "pw-stale-otp")
        lost = backend.inspect_current(TARGET, "pw-stale-otp",
                                       attempt["attempt_id"], probe=False)

        result = {
            "stale_otp_stage": stale.get("stage"),
            "stale_otp_attempt_state": stale_attempt.get("state"),
            "stale_otp_session_active": stale_session.get("status") == "active",
            "stale_otp_context_alive": stale_status.get("context_alive"),
            "stale_otp_observed_stage": stale_status.get("stage"),
            "no_identity_stage": noid_result.get("stage"),
            "no_identity_status": noid_result.get("identity_status"),
            "no_identity_session_active": noid_session.get("status") == "active",
            "no_identity_attempt_state": noid_attempt.get("state"),
            "no_identity_context_alive": noid_inspect.get("context_alive"),
            "no_identity_marker_in_body": (noid_inspect.get("identity") or {}).get(
                "marker_in_body"),
            "mismatch_stage": mismatch_result.get("stage"),
            "mismatch_status": mismatch_result.get("identity_status"),
            "mismatch_session_active": mismatch_session.get("status") == "active",
            "mismatch_attempt_state": mismatch_attempt.get("state"),
            "first_name_stage": first_result.get("stage"),
            "first_name_session_active": first_session.get("status") == "active",
            "denied_stage": opened.get("stage"),
            "denied_quota_consumed": denied_attempt.get("quota_consumed"),
            "denied_quota_used": denied_quota.get("daily_used"),
            "denied_context_alive": backend.status(
                TARGET, "pw-403").get("context_alive"),
            "lost_stage": lost.get("stage"),
            "lost_auth_required": lost.get("auth_required"),
        }
        result["ok"] = all([
            result["stale_otp_stage"] == "authenticated",
            result["stale_otp_attempt_state"] == "AUTHENTICATED",
            result["stale_otp_session_active"],
            result["stale_otp_context_alive"],
            result["stale_otp_observed_stage"] == "authenticated",
            result["no_identity_stage"] == "identity_unconfirmed",
            result["no_identity_status"] == "unconfirmed",
            result["no_identity_session_active"] is False,
            result["no_identity_attempt_state"] == "IDENTITY_UNCONFIRMED",
            result["no_identity_context_alive"],
            result["no_identity_marker_in_body"] is False,
            result["mismatch_stage"] == "identity_mismatch",
            result["mismatch_status"] == "mismatch",
            result["mismatch_session_active"] is False,
            result["mismatch_attempt_state"] == "IDENTITY_UNCONFIRMED",
            result["first_name_stage"] == "identity_unconfirmed",
            result["first_name_session_active"] is False,
            result["denied_stage"] == "blocked_access",
            result["denied_quota_consumed"] is False,
            result["denied_quota_used"] == 0,
            result["denied_context_alive"] is True,
            result["lost_stage"] == "context_lost",
            result["lost_auth_required"] is True,
        ])
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    finally:
        try:
            backend = dell_playwright.backend()
            for account in accounts:
                try:
                    backend.close(TARGET, account)
                except Exception:
                    pass
            backend.shutdown()
        except Exception:
            pass
        cleanup(accounts)
        fixture.terminate()
        try:
            fixture.wait(timeout=5)
        except Exception:
            fixture.kill()


if __name__ == "__main__":
    raise SystemExit(main())
