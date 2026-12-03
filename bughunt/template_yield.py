"""Target-agnostic, yield-based template suppression.

A single endpoint-template (normalized path, scoped per program so a generic
path like /login on one program never suppresses it on another) that is
observed repeatedly yet never yields a testable signal — no input parameter, no
object identifier, no semantic oracle — is noise: many near-identical CMS hosts
share one such template and re-observing it forever spends capacity for nothing.

This records per-(program, template) yield stats on every observation and lets
scoring deprioritise a template proven non-yielding ACROSS all hosts that share
it. Nothing here names a host or program; suppression is purely behavioral.
"""
from __future__ import annotations

import time
from typing import Any

from . import coverage, db

COLLECTION = "template_yield"
MIN_OBSERVATIONS = 6
_CACHE_TTL = 120.0
_LOW_YIELD_CACHE: dict[str, tuple[float, set[str]]] = {}


def template_key(program: str, path: str) -> str:
    return f"{str(program or '').lower()}|{coverage.normalize_path(path or '/')}"


def record(program: str, path: str, *, yielded: bool) -> None:
    if not program or not path:
        return
    try:
        db.db()[COLLECTION].update_one(
            {"_id": template_key(program, path)},
            {"$inc": {"observations": 1, "yields": 1 if yielded else 0},
             "$set": {"program": str(program).lower(), "last_at": db.utcnow()},
             "$setOnInsert": {"first_at": db.utcnow()}},
            upsert=True)
    except Exception:
        pass


def low_yield_paths(program: str) -> set[str]:
    prog = str(program or "").lower()
    now = time.time()
    cached = _LOW_YIELD_CACHE.get(prog)
    if cached and now - cached[0] < _CACHE_TTL:
        return cached[1]
    out: set[str] = set()
    try:
        for row in db.db()[COLLECTION].find(
                {"program": prog, "observations": {"$gte": MIN_OBSERVATIONS},
                 "yields": 0}, {"_id": 1}):
            out.add(str(row["_id"]))
    except Exception:
        return cached[1] if cached else set()
    _LOW_YIELD_CACHE[prog] = (now, out)
    return out


def is_low_yield(program: str, path: str) -> bool:
    return template_key(program, path) in low_yield_paths(program)
