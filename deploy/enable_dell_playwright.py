#!/usr/bin/env python3
"""Enable the optional Playwright backend for the two Dell accounts.

Metadata only: login_backend and (optionally) the persistent profile directory.
The password, secret handle, Vault state, sessions and profiles are untouched.
No login is started.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")

from bughunt import db  # noqa: E402

TARGET = "www.dell.com"
PROFILE_ROOT = Path("/var/lib/bughunt/dell-playwright")


def main() -> int:
    changed = []
    for account in ("behnia", "totti"):
        doc = db.auth_accounts().find_one({"target": TARGET, "account": account})
        if not doc:
            changed.append({"account": account, "error": "not found"})
            continue
        profile = PROFILE_ROOT / f"{TARGET}-{account}".replace(".", "-")
        before = {
            "login_backend": doc.get("login_backend") or "openbot",
            "login_flow": doc.get("login_flow") or "",
            "login_url": doc.get("login_url"),
        }
        db.auth_accounts().update_one(
            {"_id": doc["_id"]},
            {"$set": {
                "login_backend": "playwright_dell",
                "login_flow": "consumer",
                "playwright_profile_mode": "fresh",
                "playwright_profile_dir": str(profile),
                "updated_at": datetime.now(timezone.utc).replace(tzinfo=None),
            }},
        )
        after = db.auth_accounts().find_one(
            {"_id": doc["_id"]},
            {"_id": 0, "target": 1, "account": 1, "login_backend": 1,
             "login_flow": 1, "login_url": 1, "playwright_profile_dir": 1},
        )
        changed.append({"account": account, "before": before, "after": after,
                        "credential_untouched": True})
    print(json.dumps({"target": TARGET, "changed": changed}, ensure_ascii=False,
                     indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
