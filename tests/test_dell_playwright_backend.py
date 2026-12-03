#!/usr/bin/env python3
"""End-to-end fixture test for the optional Dell Playwright backend.

No real Dell account, password, OTP or cookie is used.  The fixture implements
the proven Hermes selectors and the backend is driven exactly as the Broker
endpoints would drive it.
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

OTP_FILE = "/tmp/dell-playwright-fixture-otp.json"
os.environ["BUGHUNT_ALLOW_FIXTURE_OTP"] = "1"
os.environ["BUGHUNT_FIXTURE_OTP_FILE"] = OTP_FILE

from bughunt import auth, db, dell_playwright, login, vault  # noqa: E402

BASE = "https://fixture.local:8803"
ACCOUNTS = [
    {
        "account": "pw-alpha",
        "email": "alpha@example.test",
        "password": "  Alpha Fake P@ss-\u0394-01  ",
        "otp": "731944",
        "probe": "alpha",
    },
    {
        "account": "pw-beta",
        "email": "beta@example.test",
        "password": "Beta Fake P@ss-02",
        "otp": "482913",
        "probe": "beta",
    },
]


def _healthy() -> bool:
    try:
        context = ssl._create_unverified_context()
        with urllib.request.urlopen(BASE + "/health", timeout=2,
                                    context=context) as response:
            return response.read().decode().strip() == "ok"
    except Exception:
        return False


def _add_account(spec: dict) -> None:
    handle = f"account-fixture.local-{spec['account']}"
    vault.put(handle, {"password": spec["password"]})
    profile = tempfile.mkdtemp(prefix=f"dell-pw-{spec['account']}-")
    db.auth_accounts().update_one(
        {"target": "fixture.local", "account": spec["account"]},
        {"$set": {
            "target": "fixture.local", "account": spec["account"],
            "account_id": f"fixture.local-{spec['account']}",
            "username": spec["email"], "secret_handle": handle,
            "identity_marker": spec["email"],
            "login_url": BASE + "/myaccount/en-us",
            "check_url": BASE + "/private",
            "logged_out_url_contains": "/myaccount/en-us",
            "allowed_hosts": ["fixture.local"], "allow_private_hosts": True,
            "login_flow": "", "login_backend": "playwright_dell",
            "playwright_profile_dir": profile,
            "otp_source": "fixture", "otp_mode": "fixture",
            "gmail_mailbox_id": "primary",
            "ttl_hours": 1, "dispatch_enabled": False,
        }},
        upsert=True,
    )


def _cleanup() -> None:
    for spec in ACCOUNTS:
        handle = f"account-fixture.local-{spec['account']}"
        doc = db.auth_accounts().find_one(
            {"target": "fixture.local", "account": spec["account"]}) or {}
        key = auth.session_key("fixture.local", spec["account"])
        vault.delete(handle)
        vault.delete(f"state-{key}")
        profile = doc.get("playwright_profile_dir")
        if profile:
            shutil.rmtree(profile, ignore_errors=True)
        db.auth_accounts().delete_one(
            {"target": "fixture.local", "account": spec["account"]})
        db.auth_sessions().delete_one(
            {"target": "fixture.local", "account": spec["account"]})
        db.auth_login_locks().delete_one(
            {"target": "fixture.local", "account": spec["account"]})
        db.db()["login_attempts"].delete_many(
            {"target": "fixture.local", "account": spec["account"]})
        db.auth_requests().delete_many(
            {"target": "fixture.local", "account": spec["account"]})
        tids = [row["task_id"] for row in db.tasks().find(
            {"asset": "fixture.local", "auth_account": spec["account"]},
            {"task_id": 1})]
        db.tasks().delete_many({"task_id": {"$in": tids}})
        db.task_events().delete_many({"task_id": {"$in": tids}})
    try:
        os.unlink(OTP_FILE)
    except OSError:
        pass


def _login(spec: dict) -> dict:
    attempt = login.start(target="fixture.local", account=spec["account"],
                          requested_by="fixture-test", approved=True,
                          backend="playwright_dell")
    assert attempt["backend"] == "playwright_dell", attempt
    backend = dell_playwright.backend()
    opened = backend.open_login("fixture.local", spec["account"],
                                attempt["attempt_id"])
    assert opened["stage"] == "captcha_required", opened
    assert opened["captcha_image_path"] and os.path.isfile(
        opened["captcha_image_path"]), opened
    continued = backend.continue_login(
        "fixture.local", spec["account"], attempt["attempt_id"], "ABCDE")
    assert continued["stage"] == "authenticated", continued
    return {"attempt": attempt, "opened": opened, "continued": continued}


def main() -> int:
    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "fixture_dell_playwright.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={**os.environ, "FIXTURE_OTP_FILE": OTP_FILE},
    )
    backend = dell_playwright.backend()
    result: dict = {}
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not _healthy():
            time.sleep(0.2)
        assert _healthy(), "fixture did not start"
        _cleanup()
        for spec in ACCOUNTS:
            _add_account(spec)
        alpha = _login(ACCOUNTS[0])
        beta = _login(ACCOUNTS[1])

        alpha_private = backend.request(
            "fixture.local", "pw-alpha", "GET", BASE + "/private")
        beta_private = backend.request(
            "fixture.local", "pw-beta", "GET", BASE + "/private")
        alpha_probe = backend.request(
            "fixture.local", "pw-alpha", "GET", BASE + "/probe")
        beta_probe = backend.request(
            "fixture.local", "pw-beta", "GET", BASE + "/probe")
        alpha_status = backend.status("fixture.local", "pw-alpha")
        beta_status = backend.status("fixture.local", "pw-beta")

        session_alpha = db.auth_sessions().find_one(
            {"target": "fixture.local", "account": "pw-alpha"}) or {}
        session_beta = db.auth_sessions().find_one(
            {"target": "fixture.local", "account": "pw-beta"}) or {}

        serialized = json.dumps(
            {"alpha": alpha, "beta": beta, "alpha_private": alpha_private,
             "beta_private": beta_private, "alpha_probe": alpha_probe,
             "beta_probe": beta_probe}, ensure_ascii=False)
        result = {
            "alpha_stage": alpha["continued"]["stage"],
            "beta_stage": beta["continued"]["stage"],
            "captcha_images": [os.path.basename(alpha["opened"]["captcha_image_path"]),
                               os.path.basename(beta["opened"]["captcha_image_path"])],
            "trusted_device_alpha": alpha["continued"]["trusted_device"],
            "trusted_device_beta": beta["continued"]["trusted_device"],
            "alpha_private_status": alpha_private["status"],
            "beta_private_status": beta_private["status"],
            "alpha_private_identity": "alpha@example.test" in alpha_private["body"],
            "beta_private_identity": "beta@example.test" in beta_private["body"],
            "alpha_probe": alpha_probe["body"].strip(),
            "beta_probe": beta_probe["body"].strip(),
            "alpha_context_alive": alpha_status["context_alive"],
            "beta_context_alive": beta_status["context_alive"],
            "profiles_distinct": (alpha_status["profile_dir"] !=
                                  beta_status["profile_dir"]),
            "alpha_session_active": session_alpha.get("status") == "active",
            "beta_session_active": session_beta.get("status") == "active",
            "alpha_source": session_alpha.get("source"),
            "beta_source": session_beta.get("source"),
            "no_password_in_output": (
                ACCOUNTS[0]["password"] not in serialized and
                ACCOUNTS[1]["password"] not in serialized),
            "no_otp_in_output": (
                ACCOUNTS[0]["otp"] not in serialized and
                ACCOUNTS[1]["otp"] not in serialized),
            "no_cookie_in_output": ("sid=" not in serialized and
                                    "Set-Cookie" not in serialized),
        }
        result["ok"] = all([
            result["alpha_stage"] == "authenticated",
            result["beta_stage"] == "authenticated",
            result["trusted_device_alpha"] == "checked",
            result["trusted_device_beta"] == "checked",
            result["alpha_private_status"] == 200,
            result["beta_private_status"] == 200,
            result["alpha_private_identity"],
            result["beta_private_identity"],
            result["alpha_probe"] == "alpha",
            result["beta_probe"] == "beta",
            result["alpha_context_alive"],
            result["beta_context_alive"],
            result["profiles_distinct"],
            result["alpha_session_active"],
            result["beta_session_active"],
            result["alpha_source"] == "playwright_dell",
            result["beta_source"] == "playwright_dell",
            result["no_password_in_output"],
            result["no_otp_in_output"],
            result["no_cookie_in_output"],
        ])
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    finally:
        try:
            for spec in ACCOUNTS:
                backend.close("fixture.local", spec["account"])
        except Exception:
            pass
        _cleanup()
        fixture.terminate()
        try:
            fixture.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fixture.kill()


if __name__ == "__main__":
    raise SystemExit(main())
