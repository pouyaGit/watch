"""Encryption at rest for broker secrets and browser session state.

Only the broker (root) and the ``bb-auth`` admin CLI load the master key.  The
key file is 0600 root; agents never receive it.  MongoDB holds metadata only:
account identifiers, selectors, hashed handles and session status.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from . import config

VAULT = Path(os.environ.get("BUGHUNT_VAULT", "/var/lib/bughunt/vault"))
_RESOURCE_REF_RE = re.compile(r"^rid_[0-9a-f]{32}$")
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~:+-]{0,255}$")


def _key() -> bytes:
    path = Path(config.get("BUGHUNT_VAULT_KEY_FILE"))
    try:
        data = path.read_bytes().strip()
    except OSError as exc:
        raise SystemExit(f"vault key is not available: {exc}")
    if len(data) not in (44, 43):
        raise SystemExit("vault key has an unexpected format")
    return data


def _fernet() -> Fernet:
    return Fernet(_key())


def encrypt_bytes(data: bytes) -> bytes:
    return _fernet().encrypt(data)


def decrypt_bytes(token: bytes) -> bytes:
    try:
        return _fernet().decrypt(token)
    except InvalidToken:
        raise SystemExit("vault decryption failed (wrong key or corrupted item)")


def _path(name: str) -> Path:
    safe = "".join(ch for ch in name if ch.isalnum() or ch in "-_.")
    if not safe:
        raise SystemExit("invalid secret name")
    VAULT.mkdir(parents=True, exist_ok=True, mode=0o700)
    return VAULT / f"{safe}.enc"


def put(name: str, value: dict[str, Any]) -> None:
    path = _path(name)
    token = encrypt_bytes(json.dumps(value, ensure_ascii=False).encode())
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(token)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def get(name: str) -> dict[str, Any] | None:
    path = _path(name)
    if not path.exists():
        return None
    return json.loads(decrypt_bytes(path.read_bytes()).decode())


def delete(name: str) -> bool:
    path = _path(name)
    if path.exists():
        path.unlink()
        return True
    return False


def put_state(session_key: str, state: dict[str, Any]) -> None:
    put(f"state-{session_key}", state)


def get_state(session_key: str) -> dict[str, Any] | None:
    return get(f"state-{session_key}")


def _pseudonym_key() -> bytes:
    """Derive a purpose-specific HMAC key from the protected Vault key."""
    master = base64.urlsafe_b64decode(_key())
    return hmac.new(master, b"watch-resource-pseudonym-v1", hashlib.sha256).digest()


def fingerprint(target: str, account: str, namespace: str, value: str) -> str:
    """Create a keyed fingerprint for cache keys without storing input values."""
    purpose = str(namespace or "").strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", purpose):
        raise ValueError("invalid fingerprint namespace")
    payload = "\0".join((target.strip().lower(), account.strip().lower(),
                         purpose, str(value))).encode("utf-8")
    return hmac.new(_pseudonym_key(), payload, hashlib.sha256).hexdigest()


def _ref(scope: str, target: str, account: str, namespace: str,
         value: str) -> str:
    payload = "\0".join((scope, target.strip().lower(),
                         account.strip().lower(), namespace.strip().lower(),
                         value)).encode("utf-8")
    digest = hmac.new(_pseudonym_key(), payload, hashlib.sha256).hexdigest()
    return ("rid_" if scope == "resource" else "pr_") + digest[:32]


def resource_ref(target: str, account: str, kind: str,
                 identifier: Any) -> str | None:
    """Return a stable, account-scoped HMAC alias for a non-PII resource ID."""
    if isinstance(identifier, bool) or not isinstance(identifier, (str, int)):
        return None
    value = str(identifier).strip()
    if (not value or not _SAFE_IDENTIFIER_RE.fullmatch(value) or
            "@" in value or "://" in value):
        return None
    safe_kind = kind.strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", safe_kind):
        return None
    return _ref("resource", target, account, safe_kind, value)


def principal_ref(target: str, account: str, principal: str) -> str | None:
    """Pseudonymize an identity marker without storing or returning its value."""
    value = str(principal or "").strip().lower()
    if not value or len(value) > 320:
        return None
    return _ref("principal", target, account, "identity", value)


def subject_ref(target: str, account: str, subject_id: Any) -> str | None:
    """Pseudonymize an owner/principal ID so same-account responses can link it."""
    if isinstance(subject_id, bool) or not isinstance(subject_id, (str, int)):
        return None
    value = str(subject_id).strip()
    if (not value or not _SAFE_IDENTIFIER_RE.fullmatch(value) or
            "@" in value or "://" in value):
        return None
    return _ref("subject", target, account, "principal_subject", value)


def _resource_map_name(session_key: str) -> str:
    safe = re.sub(r"[^a-z0-9_.-]+", "-", str(session_key).lower())[:80]
    if not safe:
        raise ValueError("invalid resource map scope")
    return f"resource-ids-{safe}"


def store_resource_identifiers(target: str, account: str, session_key: str,
                               records: list[dict[str, Any]]) -> int:
    """Encrypt raw resource IDs at rest; only pseudonyms/metadata go to agents."""
    if not records:
        return 0
    name = _resource_map_name(session_key)
    saved = get(name) or {"version": 1, "items": {}}
    items = saved.get("items") if isinstance(saved.get("items"), dict) else {}
    changed = 0
    allowed_meta = {"field_path", "endpoint", "method", "status", "observed_at",
                    "principal_ref", "principal_subject_ref", "ownership_status",
                    "ownership_basis", "owner_field_path", "principal_field_path"}
    for record in records[:500]:
        kind = str(record.get("kind") or "").strip().lower()
        identifier = record.get("identifier")
        ref = resource_ref(target, account, kind, identifier)
        if not ref or not hmac.compare_digest(ref, str(record.get("resource_ref") or "")):
            continue
        metadata = {key: record.get(key) for key in allowed_meta
                    if record.get(key) is not None}
        if (metadata.get("method") not in {"GET", "POST", "PUT", "PATCH"} or
                not str(metadata.get("endpoint") or "").startswith("/") or
                "?" in str(metadata.get("endpoint") or "")):
            continue
        items[ref] = {"kind": kind, "identifier": str(identifier),
                      "metadata": metadata}
        changed += 1
    if changed:
        if len(items) > 2000:
            ordered = sorted(items.items(),
                             key=lambda row: str((row[1].get("metadata") or {}).get(
                                 "observed_at") or ""), reverse=True)
            items = dict(ordered[:2000])
        put(name, {"version": 1, "items": items})
    return changed


def resolve_resource_identifier(session_key: str,
                                ref: str) -> dict[str, Any] | None:
    """Resolve a pseudonym only inside Broker code; callers must enforce scope."""
    if not _RESOURCE_REF_RE.fullmatch(str(ref or "")):
        return None
    saved = get(_resource_map_name(session_key)) or {}
    item = (saved.get("items") or {}).get(ref)
    return dict(item) if isinstance(item, dict) else None


def list_names() -> list[str]:
    if not VAULT.exists():
        return []
    return sorted(p.stem for p in VAULT.glob("*.enc"))
