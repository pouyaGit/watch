#!/usr/bin/env python3
"""Correct the Dell account login entry point without touching credentials.

Evidence from the 2026-11-02 attempts:

* https://www.dell.com/account 301-redirects to /premier/home.
* The browser then lands on the shared Dell IdP with redirect_uri=/premier/home
  and the page heading "Dell Premier Sign In".
* After the password is accepted, /premier/home returns
  /dci/fp/session/authorize?...ReasonCode=StepUp.  The Premier store selector
  converts that step-up/unauthorized state into the generic
  "Please check your login credentials ... Premier account ..." page.

The normal Dell account entry point is https://www.dell.com/myaccount/en-us.
It uses the same IdP but redirects back to the consumer My Account portal, not
the Premier business portal.

This script changes only the metadata fields login_url, check_url and
login_flow.  It never reads, rewrites or prints the password, the secret handle,
the Vault state, cookies or sessions.  It does not start a login.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import db  # noqa: E402

TARGET = "www.dell.com"
LOGIN_URL = "https://www.dell.com/myaccount/en-us"


def main() -> int:
    changed = []
    for account in ("behnia", "totti"):
        doc = db.auth_accounts().find_one({"target": TARGET, "account": account})
        if not doc:
            print(json.dumps({"account": account, "error": "not found"}))
            continue
        before = {
            "login_url": doc.get("login_url"),
            "check_url": doc.get("check_url"),
            "login_flow": doc.get("login_flow") or "",
        }
        db.auth_accounts().update_one(
            {"_id": doc["_id"]},
            {"$set": {
                "login_url": LOGIN_URL,
                "check_url": LOGIN_URL,
                "login_flow": "consumer",
                "updated_at": datetime.now(timezone.utc).replace(tzinfo=None),
            }},
        )
        after = db.auth_accounts().find_one(
            {"_id": doc["_id"]},
            {"_id": 0, "target": 1, "account": 1, "login_url": 1,
             "check_url": 1, "login_flow": 1},
        )
        changed.append({"account": account, "before": before, "after": after,
                        "credential_untouched": True})
    print(json.dumps({"target": TARGET, "changed": changed}, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
