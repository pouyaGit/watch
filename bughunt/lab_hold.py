"""Owner-authorized stop state for isolated labs.

The authoritative hold is a root-owned file outside the Agent-writable lab
database.  A hold is deliberately separate from a normal scheduler pause and
from a request cooldown.  Cooldown expiry, worker availability or a restarted
frontend must never clear it.  Only an explicit root-owned release can.
"""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

HOLD_DIR = Path("/etc/bughunt")
RELEASE_DIR = Path("/etc/bughunt")
RELEASE_SUFFIX = ".release"


def _context() -> str:
    return os.environ.get("BUGHUNT_EXECUTION_CONTEXT", "")


def _path(context: str) -> Path:
    return HOLD_DIR / f"{context}.hold.json"


def state_for(context: str) -> dict[str, Any] | None:
    if not context:
        return None
    try:
        doc = json.loads(_path(context).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("active") is True else None


def state() -> dict[str, Any] | None:
    return state_for(_context())


def active() -> bool:
    return state() is not None


def problem(action: str = "target access") -> str | None:
    doc = state()
    if not doc:
        return None
    reason = str(doc.get("reason") or "owner/operator hold")
    return f"operator hold active; {action} denied: {reason}"


def _write(doc: dict[str, Any]) -> None:
    path = _path(str(doc.get("context") or ""))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o640)
    try:
        import grp
        os.chown(temporary, 0, grp.getgrnam("openbot").gr_gid)
    except (KeyError, OSError):
        pass
    temporary.replace(path)


def release_authorized() -> bool:
    """A release file is created only by the owner/operator as root."""
    doc = state()
    if not doc:
        return True
    path = RELEASE_DIR / f"{_context()}{RELEASE_SUFFIX}"
    try:
        stat = path.stat()
        if stat.st_uid != 0 or stat.st_mode & 0o077:
            return False
        token = path.read_text(encoding="utf-8").strip()
    except OSError:
        return False
    return bool(token) and token == str(doc.get("release_token") or "")


def set_hold(*, context: str, reason: str, source: str,
             source_message_ids: list[str] | None = None,
             issued_by: str = "owner/operator") -> dict[str, Any]:
    import sys
    from datetime import datetime, timezone
    from . import context_guard
    if _context() != context:
        raise ValueError(
            "hold context does not match BUGHUNT_EXECUTION_CONTEXT; refusing "
            "to write a hold into the wrong database")
    # A matching context string is not enough: the Mongo/Watch namespace and
    # the lab origin selectors must also belong to this lab.  This is the
    # regression guard for the helper that once paused production without the
    # lab Mongo environment.
    context_guard.require_lab_context(context, operation="operator hold write")
    token = secrets.token_urlsafe(24)
    doc = {
        "active": True,
        "context": context,
        "reason": str(reason)[:2000],
        "source": source,
        "source_message_ids": list(source_message_ids or []),
        "issued_by": issued_by,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "release_token": token,
        "release_requires": (
            f"root-owned {RELEASE_DIR / (context + RELEASE_SUFFIX)} containing "
            "this token"),
        "authority_file": str(_path(context)),
    }
    _write(doc)
    # The database copy is an audit convenience only; it is not the authority.
    try:
        from . import db
        db.set_state("operator_hold", doc)
        previous = db.get_state("paused_meta", {})
        db.set_state("paused", True)
        db.set_state("paused_meta", {
            **(previous if isinstance(previous, dict) else {}),
            "paused": True, "at": db.iso(), "actor": issued_by,
            "reason": "operator hold: " + str(reason)[:500],
        })
        db.event("operator_hold", "set", {
            "context": context, "reason": doc["reason"], "source": source,
            "source_message_ids": doc["source_message_ids"],
            "issued_at": doc["issued_at"]}, actor=issued_by)
    except Exception as exc:  # file hold remains authoritative
        print(f"lab_hold: audit write failed: {type(exc).__name__}",
              file=sys.stderr)
    return doc


def release(*, actor: str, source: str, authorized: bool = False) -> dict[str, Any]:
    from . import context_guard
    doc = state()
    if not doc:
        return {"active": False, "already": True}
    # Releasing a hold mutates the same namespace as setting it.  Validate the
    # full lab selection before writing the release audit record.
    context_guard.require_lab_context(str(doc.get("context") or ""),
                                      operation="operator hold release")
    if not authorized and not release_authorized():
        raise PermissionError(
            "operator hold release requires the root-owned release token")
    released = {**doc, "active": False,
                "released_at": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc).isoformat(),
                "released_by": actor, "release_source": source}
    _write(released)
    try:
        from . import db
        db.set_state("operator_hold", released)
        previous = db.get_state("paused_meta", {})
        db.set_state("paused_meta", {
            **(previous if isinstance(previous, dict) else {}),
            "hold_released_at": db.iso(), "hold_released_by": actor,
            "hold_release_source": source,
        })
        db.event("operator_hold", "released",
                 {"context": doc.get("context"), "actor": actor,
                  "source": source}, actor=actor)
    except Exception:
        pass
    return {"active": False, "released": True}
