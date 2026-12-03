"""Public, pseudonymous metadata for resources observed by the live Broker.

Raw resource identifiers stay encrypted in the Vault.  Agents and the dashboard
receive only ``rid_*`` references plus ownership/endpoint provenance.  A
pseudonym alone is never ownership proof; only an explicit same-object owner
field correlated with the authenticated principal's response is recorded as
owned.
"""
from __future__ import annotations

from typing import Any, Iterable

from . import db

COLLECTION = "resource_evidence"
VERSION = "dell-resource-evidence-v1"
OWNED_STATUS = "explicit_owner_reference_matches_principal_response"

_ALLOWED = {
    "resource_ref", "kind", "endpoint", "method", "status", "observed_at",
    "principal_ref", "principal_subject_ref", "owner_field_path",
    "principal_field_path", "ownership_status", "ownership_basis",
}


def record(
    *,
    program: str,
    target: str,
    account: str,
    principal_ref: str | None,
    records: Iterable[dict[str, Any]],
    host: str = "",
    evidence_path: str = "",
) -> int:
    """Upsert safe metadata for observed resources.

    This intentionally drops any raw identifier, cookie, token or response
    body that a caller might accidentally include.
    """
    changed = 0
    for item in records:
        if not isinstance(item, dict):
            continue
        ref = str(item.get("resource_ref") or "").strip()
        if not ref.startswith("rid_"):
            continue
        metadata = {key: item.get(key) for key in _ALLOWED if item.get(key) is not None}
        metadata.update({
            "version": VERSION,
            "program": program,
            "target": target,
            "host": host or target,
            "account": account,
            "principal_ref": principal_ref,
            "evidence_path": evidence_path,
            "pseudonym_is_ownership_proof": False,
            "updated_at": db.utcnow(),
        })
        db.db()[COLLECTION].update_one(
            {"program": program, "target": target, "account": account,
             "resource_ref": ref},
            {"$set": metadata, "$setOnInsert": {"created_at": db.utcnow()}},
            upsert=True,
        )
        changed += 1
    return changed


def summary(program: str, *, host: str | None = None,
            account: str | None = None) -> dict[str, Any]:
    from . import readiness

    return readiness.resource_summary(program, host=host, account=account)


def list_rows(program: str, *, host: str | None = None,
              account: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    query: dict[str, Any] = {"program": program}
    if host:
        query["host"] = host
    if account:
        query["account"] = account
    return list(db.db()[COLLECTION].find(query, {"_id": 0})
                .sort("observed_at", -1).limit(max(1, min(limit, 1000))))
