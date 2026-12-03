"""Fail-closed execution-context checks for production vs isolated labs.

The 2026-11-07 control repair established that a hold written without the lab
Mongo environment could pause the production database.  This module makes the
reverse impossible: any process that declares a lab execution context must
also select the matching lab databases.  A production context may never open a
lab database, and a lab context may never open ``bughunt``/``watch``.

The check runs from :func:`bughunt.db.db` and :func:`bughunt.db.watch`, so it
covers every mutating helper, CLI command and Agent task path that uses the
database.  There is no separate service or background process.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit

PRODUCTION_CONTEXT = ""
PRODUCTION_DB = "bughunt"
PRODUCTION_WATCH_DB = "watch"
LAB_DB_PREFIX = "bughunt_"
LAB_WATCH_PREFIX = "watch_"
ADMIN_DB_NAMES = {"admin", "local", "config"}


class ContextMismatch(RuntimeError):
    """Raised before a database operation when context and namespace differ."""


def context() -> str:
    return (os.environ.get("BUGHUNT_EXECUTION_CONTEXT") or "").strip()


def enabled() -> bool:
    return bool(context())


def _uri_database(uri: str) -> str:
    """Return the database path from a Mongo URI, or '' when omitted."""
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return ""
    return (parsed.path or "").strip("/").split("/", 1)[0]


def validate(*, operation: str = "database access") -> dict[str, str]:
    """Return a description of the selected namespace or raise ContextMismatch.

    Fail closed on missing context, missing lab scope, and production/lab
    cross-selection.  The caller must not fall back to a default when this
    raises.
    """
    ctx = context()
    db_name = (os.environ.get("BUGHUNT_DB") or PRODUCTION_DB).strip()
    watch_name = (os.environ.get("WATCH_DB") or PRODUCTION_WATCH_DB).strip()
    uri = (os.environ.get("BUGHUNT_MONGO_URI") or "").strip()
    uri_db = _uri_database(uri)

    problems: list[str] = []
    if not ctx:
        # Production mode.  It must not silently open a lab namespace.
        if db_name != PRODUCTION_DB:
            problems.append(
                f"production context selected non-production BUGHUNT_DB={db_name!r}")
        if watch_name != PRODUCTION_WATCH_DB:
            problems.append(
                f"production context selected non-production WATCH_DB={watch_name!r}")
        if uri_db and uri_db not in {PRODUCTION_DB, *ADMIN_DB_NAMES}:
            problems.append(
                f"production context selected Mongo database {uri_db!r} in the URI")
        if problems:
            raise ContextMismatch(
                f"{operation} refused: " + "; ".join(problems) +
                "; refuse to cross the production/lab boundary")
        return {"mode": "production", "context": "", "db": db_name,
                "watch_db": watch_name, "mongo_db": uri_db}

    # Lab mode.  The context is declared, so every selector must agree with it.
    if not uri:
        problems.append("BUGHUNT_MONGO_URI is missing for a lab context")
    if db_name in {PRODUCTION_DB, PRODUCTION_WATCH_DB}:
        problems.append(
            f"lab context {ctx!r} selected production database {db_name!r}")
    if not db_name.startswith(LAB_DB_PREFIX):
        problems.append(
            f"lab BUGHUNT_DB={db_name!r} does not use the {LAB_DB_PREFIX!r} namespace")
    if not watch_name.startswith(LAB_WATCH_PREFIX):
        problems.append(
            f"lab WATCH_DB={watch_name!r} does not use the {LAB_WATCH_PREFIX!r} namespace")
    if uri_db and uri_db not in {db_name, *ADMIN_DB_NAMES}:
        problems.append(
            f"Mongo URI selects {uri_db!r}, not the lab database {db_name!r}")
    for key in ("BUGHUNT_LAB_PROGRAM", "BUGHUNT_LAB_HOST", "BUGHUNT_LAB_IP",
                "BUGHUNT_LAB_PORT"):
        if not (os.environ.get(key) or "").strip():
            problems.append(f"{key} is missing for lab context {ctx!r}")
    if problems:
        raise ContextMismatch(
            f"{operation} refused for context {ctx!r}: " + "; ".join(problems) +
            "; the lab mutation was not applied")
    return {"mode": "lab", "context": ctx, "db": db_name,
            "watch_db": watch_name, "mongo_db": uri_db}


def require_lab_context(expected_context: str, *,
                        operation: str = "lab mutation") -> dict[str, str]:
    """Require the process to be inside the named lab context before writing."""
    ctx = context()
    if not ctx:
        raise ContextMismatch(
            f"{operation} refused: BUGHUNT_EXECUTION_CONTEXT is not set; "
            "refusing to mutate a lab or production database by default")
    if ctx != expected_context:
        raise ContextMismatch(
            f"{operation} refused: process context {ctx!r} does not match "
            f"requested lab context {expected_context!r}")
    return validate(operation=operation)


def describe() -> dict[str, str]:
    try:
        return validate(operation="context audit")
    except ContextMismatch as exc:
        return {"mode": "invalid", "error": str(exc)}
