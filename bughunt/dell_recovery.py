"""Quarantined encrypted checkpoints, separate from committed sessions.

An exported state is a recovery candidate, never proof of authentication.
No cookie, storage value, or encrypted recovery item is returned to agents.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

from . import vault

STORAGE_KEY = "_broker_session_storage"


class RecoveryRefused(ValueError):
    pass


def handle(attempt_id: str) -> str:
    return "dell-recovery-" + hashlib.sha256(attempt_id.encode()).hexdigest()[:32]


def binding(attempt: dict, account: dict) -> dict:
    if (attempt.get("target"), attempt.get("account")) != (account.get("target"), account.get("account")):
        raise RecoveryRefused("recovery_account_mismatch")
    if attempt.get("backend") != "playwright_dell" or account.get("login_backend") != "playwright_dell":
        raise RecoveryRefused("recovery_backend_mismatch")
    return {"attempt_id": attempt["attempt_id"], "target": account["target"],
            "account": account["account"], "backend": "playwright_dell",
            "identity_hash": hashlib.sha256(str(account.get("username") or "").encode()).hexdigest()}


def capture(ctx) -> dict:
    # IndexedDB is opt-in in the installed Playwright API. Session storage is
    # not part of storage_state, so retain it separately by exact origin.
    state = ctx.storage_state(indexed_db=True)
    session = {}
    for page in ctx.pages:
        if page.is_closed() or not page.url.startswith("https://www.dell.com/"):
            continue
        row = page.evaluate("""() => ({origin: location.origin,
            values: Object.fromEntries(Object.entries(sessionStorage))})""")
        if row.get("origin") == "https://www.dell.com":
            session[row["origin"]] = row.get("values") or {}
    state[STORAGE_KEY] = session
    if len(json.dumps(state).encode()) > 10 * 1024 * 1024:
        raise RecoveryRefused("recovery_state_too_large")
    return state


def restore_session_storage(ctx, values: dict) -> None:
    # Values are data from the encrypted broker checkpoint, never JavaScript
    # supplied by an agent. JSON.parse also avoids object-literal __proto__.
    allowed = {k: v for k, v in values.items() if k == "https://www.dell.com"}
    if not allowed:
        return
    encoded = json.dumps(json.dumps(allowed))
    ctx.add_init_script("const saved = JSON.parse(" + encoded + ");"
        "if (saved[location.origin]) for (const [key,value] of Object.entries(saved[location.origin]))"
        " sessionStorage.setItem(key,String(value));")


def save(attempt: dict, account: dict, state: dict, url: str) -> dict:
    from .dell_identity import navigation_allowed, safe_url
    from .login import dell_hard_deadline
    if not navigation_allowed(url):
        raise RecoveryRefused("recovery_page_not_account_page")
    if attempt.get("state") in {"LOGIN_FAILED", "AUTHENTICATED"}:
        raise RecoveryRefused("recovery_requires_unfinished_attempt")
    expires = attempt.get("expires_at")
    if not expires:
        raise RecoveryRefused("recovery_attempt_has_no_expiry")
    if expires.replace(tzinfo=None) <= datetime.now(timezone.utc).replace(tzinfo=None):
        raise RecoveryRefused("recovery_attempt_expired")
    if not state.get("cookies"):
        raise RecoveryRefused("recovery_has_no_cookie_state")
    # State remains quarantined until the attempt's absolute bound. A short
    # active-step expiry may move inside that bound; load still checks it.
    hard = dell_hard_deadline(attempt)
    if hard.replace(tzinfo=None) <= datetime.now(timezone.utc).replace(tzinfo=None):
        raise RecoveryRefused("recovery_attempt_expired")
    data = {"version": 1, "binding": binding(attempt, account), "storage_state": state,
            "url": safe_url(url), "captured_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": hard.isoformat(), "attempt_expires_at": expires.isoformat(), "identity_verified": False}
    name = handle(attempt["attempt_id"])
    vault.put(name, data)
    path = vault._path(name)
    with path.open("rb") as stream:
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    if vault.get(name) != data:
        raise RecoveryRefused("encrypted_checkpoint_roundtrip_failed")
    return {"attempt_id": attempt["attempt_id"], "captured_at": data["captured_at"],
            "expires_at": data["expires_at"], "cookie_count": len(state["cookies"]),
            "roundtrip_verified": True, "authenticated_recovery_verified": False,
            "identity_verified": False, "session_committed": False}


def load(attempt: dict, account: dict) -> dict:
    from .login import dell_hard_deadline
    if attempt.get("state") in {"LOGIN_FAILED", "AUTHENTICATED"}:
        raise RecoveryRefused("recovery_requires_unfinished_attempt")
    data = vault.get(handle(attempt["attempt_id"]))
    if not data or data.get("version") != 1:
        raise RecoveryRefused("encrypted_recovery_checkpoint_missing")
    if data.get("binding") != binding(attempt, account):
        raise RecoveryRefused("recovery_binding_mismatch")
    saved_expiry = datetime.fromisoformat(data["expires_at"]).replace(tzinfo=None)
    current_expiry = attempt.get("expires_at")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if not current_expiry or min(saved_expiry, current_expiry.replace(tzinfo=None),
                                  dell_hard_deadline(attempt).replace(tzinfo=None)) <= now:
        raise RecoveryRefused("recovery_checkpoint_expired")
    from .dell_identity import navigation_allowed
    if not navigation_allowed(data.get("url", "")):
        raise RecoveryRefused("recovery_page_not_account_page")
    return data
