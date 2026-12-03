"""Gmail OAuth 2.0 OTP reader with multiple independent mailboxes.

Design rules:
* Read-only scope ``gmail.readonly``.
* Each mailbox has its own OAuth token; the existing token.json is registered
  as the ``primary`` mailbox and is never copied, moved or re-authorized.
* A target account names ``gmail_mailbox_id``; the broker reads only that
  mailbox for its OTP. There is no silent fallback to another mailbox.
* Only messages newer than the login attempt, from an allow-listed sender or
  domain, are considered.
* Emails are never modified, deleted, forwarded or marked as read.
* The extracted code is returned to the broker's in-memory login routine only;
  it is never logged, stored in Mongo, or returned by the HTTP API.
* Ambiguous messages are refused rather than guessed.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import config

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
DEFAULT_MAILBOX_ID = "primary"
MAILBOX_ROOT = Path(os.environ.get("BUGHUNT_GMAIL_MAILBOX_ROOT",
                                   "/etc/bughunt/gmail/mailboxes"))
MAILBOX_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
CODE_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
OTP_PHRASE_RE = re.compile(
    r"(?is)(?:one[-\s]?time\s+(?:password|passcode|code)|verification\s+code|"
    r"security\s+code|your\s+(?:code|passcode))[^0-9]{0,300}(\d{6})(?!\d)")
CONTEXT_RE = re.compile(
    r"(?i)(code|otp|verification|verify|passcode|pin|رمز|کد)\D{0,40}(\d{4,8})|(\d{4,8})\D{0,20}(code|otp|verification)")


def credentials_path() -> Path:
    return Path(config.get("BUGHUNT_GMAIL_CREDENTIALS"))


def token_path() -> Path:
    """The legacy/primary token path. Kept for backward compatibility."""
    return Path(config.get("BUGHUNT_GMAIL_TOKEN"))


def mailbox_token_path(mailbox_id: str = DEFAULT_MAILBOX_ID) -> Path:
    if mailbox_id == DEFAULT_MAILBOX_ID:
        return token_path()
    if not MAILBOX_ID_RE.match(mailbox_id or ""):
        raise ValueError("invalid mailbox id")
    return MAILBOX_ROOT / mailbox_id / "token.json"


def configured() -> bool:
    """Whether the legacy primary mailbox is authorized."""
    return credentials_path().exists() and token_path().exists()


def allowlist() -> list[str]:
    raw = config.get("BUGHUNT_GMAIL_ALLOWLIST", "")
    return [part.strip().lower() for part in raw.split(",") if part.strip()]


def mask_email(value: str | None) -> str:
    value = (value or "").strip()
    if "@" not in value:
        return value[:3] + "***" if value else ""
    local, domain = value.split("@", 1)
    keep = local[:1] if local else ""
    return f"{keep}***@{domain}"


def _collection():
    from . import db

    return db.db()["gmail_mailboxes"]


def _read_token_metadata(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("token file is not a JSON object")
    scopes = data.get("scopes") or []
    if isinstance(scopes, str):
        scopes = scopes.split()
    return {
        "account": data.get("account") or "",
        "scopes": list(scopes),
        "has_refresh": bool(data.get("refresh_token")),
        "has_access": bool(data.get("token")),
        "expiry": data.get("expiry"),
    }


def ensure_default_mailbox() -> dict[str, Any] | None:
    """Register the existing token.json as ``primary`` without touching it.

    Also backfills ``gmail_mailbox_id=primary`` on accounts created before
    multi-mailbox support. Idempotent and non-destructive.
    """
    from . import db

    existing = _collection().find_one({"mailbox_id": DEFAULT_MAILBOX_ID})
    if existing is None and token_path().exists():
        try:
            meta = _read_token_metadata(token_path())
        except Exception:
            meta = {"account": "", "scopes": SCOPES, "has_refresh": True,
                    "has_access": True, "expiry": None}
        now = db.utcnow()
        doc = {
            "mailbox_id": DEFAULT_MAILBOX_ID,
            "label": "Primary Gmail (existing OAuth)",
            "email_masked": mask_email(meta.get("account")),
            "token_path": str(token_path()),
            "credentials_path": str(credentials_path()),
            "scopes": meta.get("scopes") or SCOPES,
            "allowlist": allowlist(),
            "subject_hints": ["code", "verification", "OTP"],
            "status": "active" if meta.get("has_refresh") or meta.get("has_access")
                      else "expired",
            "legacy": True,
            "created_at": now,
            "updated_at": now,
            "last_verified": None,
            "last_error": None,
        }
        try:
            _collection().insert_one(doc)
        except Exception:
            pass
    db.auth_accounts().update_many(
        {"gmail_mailbox_id": {"$exists": False}},
        {"$set": {"gmail_mailbox_id": DEFAULT_MAILBOX_ID,
                  "updated_at": db.utcnow()}},
    )
    return get_mailbox(DEFAULT_MAILBOX_ID)


def register_mailbox(*, mailbox_id: str, token_file: str | Path,
                     label: str = "", email_hint: str = "",
                     credentials: str | Path | None = None,
                     allowlist_values: list[str] | None = None,
                     subject_hints: list[str] | None = None,
                     replace_token: bool = False) -> dict[str, Any]:
    """Register a token file as a mailbox. Never stores token contents in Mongo."""
    from . import db

    mailbox_id = (mailbox_id or "").strip().lower()
    if not MAILBOX_ID_RE.match(mailbox_id):
        raise ValueError("mailbox id must be 2-40 chars: a-z, 0-9, _ or -")
    source = Path(token_file)
    if not source.exists():
        raise ValueError("token file does not exist")
    meta = _read_token_metadata(source)
    if not meta["has_refresh"] and not meta["has_access"]:
        raise ValueError("token file has no refresh_token or access token")
    scopes = set(meta["scopes"] or [])
    if scopes and "https://www.googleapis.com/auth/gmail.readonly" not in scopes:
        raise ValueError("token is missing the gmail.readonly scope")

    target = mailbox_token_path(mailbox_id)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if source.resolve() != target.resolve():
        if target.exists() and not replace_token:
            raise ValueError("mailbox token already exists; use --replace")
        tmp = target.with_suffix(".tmp")
        shutil.copyfile(source, tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    os.chmod(target, 0o600)
    try:
        target.parent.chmod(0o700)
    except OSError:
        pass

    now = db.utcnow()
    doc = {
        "mailbox_id": mailbox_id,
        "label": label or mailbox_id,
        "email_masked": mask_email(email_hint or meta.get("account")),
        "token_path": str(target),
        "credentials_path": str(Path(credentials) if credentials else credentials_path()),
        "scopes": meta["scopes"] or SCOPES,
        "allowlist": [a.lower() for a in (allowlist_values or allowlist())],
        "subject_hints": subject_hints or ["code", "verification", "OTP"],
        "status": "active" if meta["has_refresh"] else "expired",
        "legacy": False,
        "updated_at": now,
        "last_error": None,
    }
    _collection().update_one(
        {"mailbox_id": mailbox_id},
        {"$set": doc, "$setOnInsert": {"created_at": now, "last_verified": None}},
        upsert=True,
    )
    return get_mailbox(mailbox_id)


def get_mailbox(mailbox_id: str = DEFAULT_MAILBOX_ID) -> dict[str, Any] | None:
    return _collection().find_one({"mailbox_id": mailbox_id})


def list_mailboxes() -> list[dict[str, Any]]:
    rows = list(_collection().find({}))
    rows.sort(key=lambda row: (0 if row.get("mailbox_id") == DEFAULT_MAILBOX_ID else 1,
                               row.get("mailbox_id", "")))
    return rows


def public_mailbox(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not doc:
        return None
    token = Path(doc.get("token_path") or "")
    return {
        "mailbox_id": doc.get("mailbox_id"),
        "label": doc.get("label"),
        "email_masked": doc.get("email_masked"),
        "status": doc.get("status"),
        "scopes": doc.get("scopes") or [],
        "allowlist": doc.get("allowlist") or [],
        "legacy": bool(doc.get("legacy")),
        "token_present": token.exists(),
        "created_at": doc.get("created_at"),
        "updated_at": doc.get("updated_at"),
        "last_verified": doc.get("last_verified"),
        "last_error": doc.get("last_error"),
    }


def list_public() -> list[dict[str, Any]]:
    return [public_mailbox(row) for row in list_mailboxes()]


def remove_mailbox(mailbox_id: str, delete_token: bool = False) -> bool:
    if mailbox_id == DEFAULT_MAILBOX_ID:
        raise ValueError("the primary mailbox cannot be removed")
    from . import db

    doc = get_mailbox(mailbox_id)
    if not doc:
        return False
    if delete_token:
        try:
            Path(doc["token_path"]).unlink()
            Path(doc["token_path"]).parent.rmdir()
        except OSError:
            pass
    db.auth_accounts().update_many(
        {"gmail_mailbox_id": mailbox_id},
        {"$set": {"gmail_mailbox_id": DEFAULT_MAILBOX_ID,
                  "updated_at": db.utcnow()}},
    )
    _collection().delete_one({"mailbox_id": mailbox_id})
    return True


def _service_for_mailbox(mailbox_id: str = DEFAULT_MAILBOX_ID):
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build

    doc = get_mailbox(mailbox_id)
    if not doc:
        raise RuntimeError(f"mailbox_unavailable: {mailbox_id}")
    path = Path(doc.get("token_path") or mailbox_token_path(mailbox_id))
    if not path.exists():
        raise RuntimeError(f"mailbox_token_missing: {mailbox_id}")
    creds = Credentials.from_authorized_user_file(str(path), SCOPES)
    if not creds.valid:
        if creds.expired and creds.refresh_token:
            creds.refresh(Request())
            path.write_text(creds.to_json())
            path.chmod(0o600)
            _collection().update_one(
                {"mailbox_id": mailbox_id},
                {"$set": {"status": "active", "updated_at": _now(),
                          "last_error": None}},
            )
        else:
            _collection().update_one(
                {"mailbox_id": mailbox_id},
                {"$set": {"status": "expired", "updated_at": _now(),
                          "last_error": "authorization expired"}},
            )
            raise RuntimeError(f"mailbox_authorization_expired: {mailbox_id}")
    scopes = set(doc.get("scopes") or [])
    if scopes and "https://www.googleapis.com/auth/gmail.readonly" not in scopes:
        raise RuntimeError(f"mailbox_scope_invalid: {mailbox_id}")
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def _now():
    from . import db

    return db.utcnow()


def test_mailbox(mailbox_id: str = DEFAULT_MAILBOX_ID) -> dict[str, Any]:
    """Read Gmail profile metadata for one mailbox. Never returns tokens or mail."""
    try:
        service = _service_for_mailbox(mailbox_id)
        profile = service.users().getProfile(userId="me").execute()
        masked = mask_email(profile.get("emailAddress"))
        result = {
            "ok": True,
            "mailbox_id": mailbox_id,
            "email_masked": masked,
            "messages_total": profile.get("messagesTotal"),
            "threads_total": profile.get("threadsTotal"),
        }
        _collection().update_one(
            {"mailbox_id": mailbox_id},
            {"$set": {"status": "active", "last_verified": _now(),
                      "updated_at": _now(), "last_error": None,
                      "email_masked": masked}},
        )
        return result
    except Exception as exc:
        message = config.redact(str(exc))[:300]
        _collection().update_one(
            {"mailbox_id": mailbox_id},
            {"$set": {"status": "error", "last_error": message,
                      "updated_at": _now()}},
        )
        return {"ok": False, "mailbox_id": mailbox_id,
                "error": type(exc).__name__, "reason": message}


def _decode(data: str) -> str:
    return base64.urlsafe_b64decode(data.encode("utf-8")).decode("utf-8", "replace")


def _text_parts(payload: dict[str, Any]) -> str:
    chunks: list[str] = []
    stack = [payload]
    while stack:
        part = stack.pop()
        mime = part.get("mimeType", "")
        body = part.get("body", {})
        if body.get("data") and mime in ("text/plain", "text/html"):
            chunks.append(_decode(body["data"]))
        stack.extend(part.get("parts") or [])
    return "\n".join(chunks)


def _headers(payload: dict[str, Any]) -> dict[str, str]:
    out = {}
    for header in payload.get("headers") or []:
        out[header.get("name", "").lower()] = header.get("value", "")
    return out


def extract_code(text: str) -> tuple[str | None, str]:
    """Return (code, reason). Only a code with OTP context is accepted."""
    plain = re.sub(r"<[^>]+>", " ", text or "")
    phrase = OTP_PHRASE_RE.search(plain)
    if phrase:
        return phrase.group(1), "otp phrase match"
    contextual = CONTEXT_RE.search(plain)
    if contextual:
        code = contextual.group(2) or contextual.group(3)
        return code, "contextual match"
    codes = CODE_RE.findall(plain)
    unique = list(dict.fromkeys(codes))
    if len(unique) == 1:
        return unique[0], "single numeric code"
    if not unique:
        return None, "no numeric code found"
    return None, f"ambiguous: {len(unique)} numeric codes"


def _sender_allowed(sender: str, allow: list[str]) -> bool:
    if not allow:
        return False
    low = sender.lower()
    for item in allow:
        if item.startswith("@") and item in low:
            return True
        if item in low:
            return True
    return False


def search_messages(*, since: datetime, mailbox_id: str = DEFAULT_MAILBOX_ID,
                    allow: list[str] | None = None,
                    subject_hints: Iterable[str] | None = None,
                    service: Any = None, max_results: int = 10) -> list[dict[str, Any]]:
    svc = service or _service_for_mailbox(mailbox_id)
    doc = get_mailbox(mailbox_id) or {}
    if allow is None:
        allow = doc.get("allowlist") or allowlist()
    if not allow:
        raise RuntimeError("GMAIL_ALLOWLIST is empty; refusing to read arbitrary mail")
    query = "newer_than:1d"
    if subject_hints:
        hints = " OR ".join(f'"{h}"' for h in subject_hints)
        query += f" subject:({hints})"
    listed = svc.users().messages().list(userId="me", q=query, maxResults=max_results).execute()
    out = []
    for ref in listed.get("messages", []):
        msg = svc.users().messages().get(userId="me", id=ref["id"], format="full").execute()
        payload = msg.get("payload", {})
        headers = _headers(payload)
        sender = headers.get("from", "")
        if not _sender_allowed(sender, allow):
            continue
        received = int(msg.get("internalDate", "0")) / 1000
        if received < since.timestamp() - 60:
            continue
        out.append({
            "id": ref["id"],
            "thread_id": msg.get("threadId"),
            "from": sender,
            "subject": headers.get("subject", ""),
            "received_at": datetime.fromtimestamp(received, tz=timezone.utc),
            "text": _text_parts(payload),
        })
    out.sort(key=lambda m: m["received_at"], reverse=True)
    return out


def fetch_code(*, since: datetime, attempt_id: str,
               mailbox_id: str = DEFAULT_MAILBOX_ID,
               allow: list[str] | None = None,
               subject_hints: Iterable[str] | None = None,
               service: Any = None) -> dict[str, Any]:
    """Find one OTP in exactly one mailbox. Never returns the code to API callers."""
    from . import db

    started = db.utcnow()
    if not get_mailbox(mailbox_id):
        db.otp_attempts().insert_one({
            "attempt_id": attempt_id, "mailbox_id": mailbox_id,
            "created_at": started, "result": "error",
            "reason": "mailbox_unavailable",
        })
        return {"ok": False, "mailbox_id": mailbox_id,
                "reason": f"mailbox_unavailable: {mailbox_id}"}
    try:
        messages = search_messages(since=since, mailbox_id=mailbox_id, allow=allow,
                                   subject_hints=subject_hints, service=service)
    except Exception as exc:
        db.otp_attempts().insert_one({
            "attempt_id": attempt_id, "mailbox_id": mailbox_id,
            "created_at": started, "result": "error",
            "reason": str(exc)[:300],
        })
        return {"ok": False, "mailbox_id": mailbox_id,
                "reason": f"gmail error: {type(exc).__name__}"}
    candidates = []
    for msg in messages:
        code, reason = extract_code(msg["text"])
        candidates.append((msg, code, reason))
    with_code = [c for c in candidates if c[1]]
    result: dict[str, Any]
    if len(with_code) == 1:
        msg, code, reason = with_code[0]
        result = {"ok": True, "mailbox_id": mailbox_id, "code": code,
                  "message_id": msg["id"],
                  "received_at": msg["received_at"].isoformat(), "reason": reason}
    elif len(with_code) > 1:
        newest = with_code[0]
        if (newest[0]["received_at"] - with_code[1][0]["received_at"]).total_seconds() < 60:
            result = {"ok": False, "mailbox_id": mailbox_id,
                      "reason": "ambiguous: several recent OTP messages",
                      "message_id": newest[0]["id"]}
        else:
            msg, code, reason = newest
            result = {"ok": True, "mailbox_id": mailbox_id, "code": code,
                      "message_id": msg["id"],
                      "received_at": msg["received_at"].isoformat(),
                      "reason": "newest of several"}
    else:
        reasons = "; ".join({c[2] for c in candidates}) or "no matching sender"
        result = {"ok": False, "mailbox_id": mailbox_id, "reason": reasons[:300]}

    db.otp_attempts().insert_one({
        "attempt_id": attempt_id,
        "mailbox_id": mailbox_id,
        "created_at": started,
        "result": "ok" if result.get("ok") else "failed",
        "reason": result.get("reason", "")[:300],
        "message_id": result.get("message_id"),
        "message_count": len(messages),
        # The code itself is never persisted.
    })
    return result


# --- owner setup -----------------------------------------------------------

def authorize_interactive(port: int = 8765, mailbox_id: str = DEFAULT_MAILBOX_ID,
                          label: str = "", email_hint: str = "",
                          allowlist_values: list[str] | None = None,
                          credentials: str | Path | None = None,
                          force: bool = False) -> str:
    """Owner authorization for one mailbox. Writes only that mailbox's token."""
    from google_auth_oauthlib.flow import InstalledAppFlow

    mailbox_id = mailbox_id.strip().lower()
    if not MAILBOX_ID_RE.match(mailbox_id) and mailbox_id != DEFAULT_MAILBOX_ID:
        raise ValueError("invalid mailbox id")
    creds_path = Path(credentials) if credentials else credentials_path()
    target = mailbox_token_path(mailbox_id)
    if target.exists() and not force:
        raise ValueError(f"mailbox {mailbox_id} is already authorized; use --force")
    if not creds_path.exists():
        raise ValueError(
            f"Missing Google OAuth client file at {creds_path}."
        )
    flow = InstalledAppFlow.from_client_secrets_file(str(creds_path), SCOPES)
    url_options = {"access_type": "offline", "prompt": "consent"}
    if email_hint:
        url_options["login_hint"] = email_hint
    auth_url, _ = flow.authorization_url(**url_options)
    print("Open this URL in a browser (use an SSH tunnel for 127.0.0.1:%d):" % port)
    print(auth_url)
    creds = flow.run_local_server(port=port, open_browser=False,
                                  access_type="offline", prompt="consent")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target.write_text(creds.to_json())
    target.chmod(0o600)
    register_mailbox(mailbox_id=mailbox_id, token_file=target, label=label,
                     email_hint=email_hint, credentials=creds_path,
                     allowlist_values=allowlist_values)
    return str(target)
