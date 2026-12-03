#!/usr/bin/env python3
"""Add the two Dell accounts to the existing Authentication Broker.

Passwords are read from the existing Hermes Vault in memory and written only to
the Broker Vault through the Broker API.  Nothing is printed or written to a
temporary file.  Run as root:

    PYTHONPATH=/usr/local/lib/hermes-agent HERMES_HOME=/root/.hermes \
      /usr/local/lib/hermes-agent/venv/bin/python \
      /opt/watch/bug-hunters/deploy/add_dell_accounts.py
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, "/opt/watch/bug-hunters")
from agent.vault_store import VaultStore  # Hermes read-only vault

BROKER = "http://127.0.0.1:8787"
ADMIN = Path("/etc/bughunt/admin.token").read_text().strip()

ACCOUNTS = [
    {
        "target": "www.dell.com",
        "account": "totti",
        "username": "pouya.totti@gmail.com",
        "login_url": "https://www.dell.com/myaccount/en-us",
        "check_url": "https://www.dell.com/myaccount/en-us",
        "gmail_mailbox_id": "digicert2",
        "gmail_allowlist": ["Dell.MyAccount.Automated@Dell.com"],
        "gmail_subject_hints": ["Dell One-time Password"],
        "browser_profile_id": "1c20e26030754017e957a43c8a8b5bc0",
        "identity_marker": "pouya.totti@gmail.com",
        "hermes_label": "dell totti",
    },
    {
        "target": "www.dell.com",
        "account": "behnia",
        "username": "pouya.behnia@gmail.com",
        "login_url": "https://www.dell.com/myaccount/en-us",
        "check_url": "https://www.dell.com/myaccount/en-us",
        "gmail_mailbox_id": "primary",
        "gmail_allowlist": ["Dell.MyAccount.Automated@Dell.com"],
        "gmail_subject_hints": ["Dell One-time Password"],
        "browser_profile_id": "747d7de9bf5cadf840422321dc120bd0",
        "identity_marker": "pouya.behnia@gmail.com",
        "hermes_label": "dell behnia",
    },
]


def vault_password(label: str) -> str:
    store = VaultStore()
    item = next((row for row in store.list_items()
                 if getattr(row, "label", "") == label), None)
    if item is None:
        raise SystemExit(f"missing Hermes Vault item: {label}")
    secret = store.resolve_secret(item.id)
    password = str(secret.get("password") or "")
    if not password:
        raise SystemExit(f"empty password in Hermes Vault item: {label}")
    return password


def post(payload: dict) -> dict:
    request = urllib.request.Request(
        BROKER + "/v1/accounts",
        data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + ADMIN,
                 "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode() or "{}")


def main() -> int:
    for account in ACCOUNTS:
        password = vault_password(account.pop("hermes_label"))
        payload = {
            **account,
            "password": password,
            "otp_mode": "gmail",
            "otp_source": "gmail",
            "allowed_hosts": ["=www.dell.com"],
            "allow_private_hosts": False,
            "ttl_hours": 720,
            "max_attempts_per_15m": 0,
            "max_attempts_per_15m_explicit": False,
            "max_attempts_per_day": 0,
            "max_attempts_per_day_explicit": False,
            "dispatch_enabled": True,
        }
        result = post(payload)
        print(json.dumps({
            "account": account["account"],
            "ok": result.get("ok"),
            "account_id": result.get("account_id"),
            "password_present": bool(password),
        }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
