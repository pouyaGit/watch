#!/usr/bin/env python3
"""Regression test for the secure-injection primitive used by OpenBot.

The fixture is local and the credential is fake.  The test drives Chromium with
the same primitive OpenBot uses for a secure card:

    DOM.focus -> node.select() -> Input.insertText -> trusted mouse click

It checks exact byte preservation (including leading/trailing spaces and a
non-ASCII character), the framework ``input`` event, the disabled submit button,
the multi-step transition, and the difference between an inline credential error
and Dell's Premier store-selector error page.

Run:
    /opt/watch/bug-hunters/.venv/bin/python tests/test_dell_like_injection.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request

BASE = "https://fixture.local:8801"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSWORD = "  Fixture P@ss-\u0394-09  "
OTP = "731944"


def http_json(path: str) -> dict:
    with urllib.request.urlopen(BASE + path, timeout=10,
                                context=__import__("ssl")._create_unverified_context()) as response:
        return json.loads(response.read().decode("utf-8"))


def wait_for(predicate, timeout: float = 10.0, interval: float = 0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("timed out waiting for fixture state")


def _broker_secret_mapping_check() -> dict:
    """Prove account -> secret handle -> password mapping without real accounts."""
    sys.path.insert(0, ROOT)
    from bughunt import login

    fake = {
        "alpha": {"handle": "account-fixture.dell-like-alpha",
                  "password": "  alpha-fake-\u0394  "},
        "beta": {"handle": "account-fixture.dell-like-beta",
                 "password": "beta-fake-09"},
    }
    original_account, original_get = login._account, login.vault.get
    login._account = lambda target, account: {
        "secret_handle": fake[account]["handle"], "otp_source": "none",
    }
    login.vault.get = lambda handle: next(
        ({"password": row["password"]} for row in fake.values()
         if row["handle"] == handle), None
    )
    try:
        values = {}
        for account in fake:
            secret, source = login._secret_for(
                {"target": "fixture.dell-like", "account": account}, "password")
            values[account] = {"secret": secret, "source": source}
    finally:
        login._account, login.vault.get = original_account, original_get
    return {
        "alpha_exact": values["alpha"]["secret"] == fake["alpha"]["password"],
        "beta_exact": values["beta"]["secret"] == fake["beta"]["password"],
        "no_cross_account": values["alpha"]["secret"] != values["beta"]["secret"],
        "source_password": all(row["source"] == "password" for row in values.values()),
    }


def main() -> int:
    fixture = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "tests", "fixture_dell_like.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        wait_for(lambda: _healthy(), timeout=10)
        result = _run_browser()
        mapping = _broker_secret_mapping_check()
        result["broker_secret_mapping"] = mapping
        result["ok"] = bool(result["ok"]) and all(mapping.values())
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    finally:
        fixture.terminate()
        try:
            fixture.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fixture.kill()


def _healthy() -> bool:
    try:
        with urllib.request.urlopen(BASE + "/health", timeout=2,
                                    context=__import__("ssl")._create_unverified_context()) as response:
            return response.read().decode().strip() == "ok"
    except Exception:
        return False


def _run_browser() -> dict:
    from playwright.sync_api import sync_playwright

    checks: dict[str, object] = {}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, args=["--ignore-certificate-errors"])
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        cdp = context.new_cdp_session(page)

        page.goto(BASE + "/login", wait_until="domcontentloaded")
        page.fill("#email", "tester@example.test")
        page.click("#next")
        page.wait_for_url("**/password")

        checks["button_disabled_before_fill"] = page.is_disabled("#signin")
        checks["submissions_before_fill"] = http_json("/state")["submissions"]

        page.evaluate(
            "() => { const i = document.getElementById('userPwd_UserInputSecret');"
            " i.focus(); i.select(); }"
        )
        cdp.send("Input.insertText", {"text": PASSWORD})
        page.wait_for_function(
            "() => !document.getElementById('signin').disabled", timeout=5000
        )
        checks["button_enabled_after_fill"] = page.is_enabled("#signin")
        checks["submissions_after_fill_before_click"] = http_json("/state")["submissions"]

        page.click("#signin")
        page.wait_for_url("**/stepup", timeout=10000)
        state = http_json("/state")
        checks["received_password_exact"] = state["password"] == PASSWORD
        checks["received_password_length"] = len(state["password"])
        checks["expected_password_length"] = len(PASSWORD)
        # Compare bytes without printing the test credential or its hex.
        checks["received_bytes_exact"] = (
            state["password"].encode("utf-8") == PASSWORD.encode("utf-8")
        )

        events = state["events"]
        names = [row.get("name") for row in events]
        checks["events"] = names
        checks["input_event_present"] = "input" in names
        checks["beforeinput_present"] = "beforeinput" in names
        checks["submit_present"] = "submit" in names
        checks["submit_after_input"] = (
            names.index("input") < names.index("submit")
            if "input" in names and "submit" in names else False
        )
        submit = next((row for row in events if row.get("name") == "submit"), {})
        checks["submit_value_exact"] = submit.get("value") == PASSWORD
        checks["framework_state_exact"] = submit.get("state") == PASSWORD
        checks["otp_step_visible"] = page.is_visible("#otp")

        page.evaluate("() => { const i = document.getElementById('otp'); i.focus(); i.select(); }")
        cdp.send("Input.insertText", {"text": OTP})
        page.click("#f button[type=submit]")
        page.wait_for_url("**/private", timeout=10000)
        checks["multi_step_authenticated"] = "Authenticated" in page.inner_text("body")

        page.goto(BASE + "/error", wait_until="domcontentloaded")
        error_text = page.inner_text("body")
        checks["premier_error_title"] = page.title()
        checks["premier_error_has_credential_phrase"] = "Please check your login credentials" in error_text
        checks["premier_error_has_entitlement_reasons"] = "Premier account" in error_text
        checks["classification"] = (
            "premier_store_selector_error"
            if "Premier account" in error_text and "Please check your login credentials" in error_text
            else "unknown"
        )

        browser.close()

    checks["ok"] = all([
        checks["button_disabled_before_fill"],
        checks["submissions_before_fill"] == 0,
        checks["button_enabled_after_fill"],
        checks["submissions_after_fill_before_click"] == 0,
        checks["received_password_exact"],
        checks["received_bytes_exact"],
        checks["beforeinput_present"],
        checks["input_event_present"],
        checks["submit_after_input"],
        checks["submit_value_exact"],
        checks["framework_state_exact"],
        checks["otp_step_visible"],
        checks["multi_step_authenticated"],
        checks["classification"] == "premier_store_selector_error",
    ])
    return checks


if __name__ == "__main__":
    raise SystemExit(main())
