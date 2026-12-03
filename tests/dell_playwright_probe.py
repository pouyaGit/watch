#!/usr/bin/env python3
"""Read-only Dell consumer-page probe using the Broker's exact backend path.

No email, password, OTP, CAPTCHA answer or form submit is sent.  It calls the
same ``DellPlaywrightBackend.probe_login_page`` used by the production login
path, with the same Chromium binary, User-Agent, locale, context mode and
initial URL (the account's login_url).
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bughunt import dell_playwright  # noqa: E402


def main() -> int:
    try:
        result = dell_playwright.backend().probe_login_page(
            "www.dell.com", "behnia")
    except Exception as exc:
        print(json.dumps({"ok": False,
                          "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                          "marker": "DELL_PLAYWRIGHT_NOT_READY"},
                         ensure_ascii=False, indent=2))
        return 1
    result["marker"] = ("DELL_PLAYWRIGHT_READY"
                        if result.get("stage") in {"email_required",
                                                   "password_required",
                                                   "captcha_required"}
                        and not result.get("access_denied")
                        and not result.get("premier")
                        else "DELL_PLAYWRIGHT_NOT_READY")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["marker"] == "DELL_PLAYWRIGHT_READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
