"""Program-agnostic ownership correlation.

This generalizes the Dell-specific resource-evidence / ownership flow
(``dell_playwright._response_identifiers`` + ``_request_resource_evidence``)
into a layer that ANY program can use, so the system's IDOR/BOLA capability
is not coupled to a single target.  Given one authenticated JSON response it:

* extracts allowlisted resource identifiers and owner/subject fields from the
  body (bounded walk, no raw value is exported);
* learns the authenticated principal's own subject identifiers from
  identity-context responses and from the account's known identity markers,
  persisted per ``(program, account)`` as Vault pseudonyms only;
* marks a resource ``explicit_owner_reference_matches_principal_response``
  only when a same-object owner field matches a known principal subject
  (strict HMAC-pseudonym equality — the safeguard against false ownership);
* pseudonymizes every raw identifier through the Vault and records
  ``resource_evidence``.

The matching is deliberately identical in spirit to the Dell path (same-object
owner field equals a principal subject), so ``readiness.resource_summary`` /
``evograph`` see owned resources for any program, not just Dell.  No raw
identifier, cookie, token or response body ever leaves this module.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable
from urllib.parse import urlsplit

from . import config, db, resource_evidence as resource_evidence_log, vault

# --- Allowlisted field vocabulary ------------------------------------------
# Generic REST/identity nouns, plus e-commerce (Dell) and CMS/portal (Liferay,
# government form servers) object nouns.  A program may extend each set through
# config without code changes.  Keys are compared lower-cased.
_SUBJECT_ID_FIELDS = {
    # who the response belongs to / references as an actor
    "profileid", "principalid", "ownerid", "userid", "accountid",
    "customerid", "customersetid", "accessgroupid", "memberid", "personid",
    "uuid", "useruuid", "screenname", "login", "subjectid",
}
_RESOURCE_ID_FIELDS = {
    # e-commerce (Dell)
    "cartid": "cart", "quoteid": "quote", "orderid": "order",
    "addressid": "address", "resourceid": "resource",
    # generic / CMS / portal / document servers (wien Liferay, form servers)
    "documentid": "document", "docid": "document", "fileentryid": "file",
    "folderid": "folder", "resourceprimkey": "record", "entryid": "entry",
    "recordid": "record", "itemid": "item", "objectid": "object",
    "articleid": "article", "artikel": "article", "p_l_id": "page",
    "plid": "page", "groupid": "group", "messageid": "message",
    "ticketid": "ticket", "invoiceid": "invoice", "requestid": "request",
}
_RESOURCE_LIST_FIELDS = {
    "activecarts": "cart", "carts": "cart", "activequotes": "quote",
    "quotes": "quote", "orders": "order", "addresses": "address",
    "documents": "document", "files": "file", "folders": "folder",
    "entries": "entry", "records": "record", "items": "item",
    "articles": "article", "messages": "message", "tickets": "ticket",
    "invoices": "invoice", "requests": "request",
}

# Path heuristics for an "identity context" response: one whose subject fields
# describe the logged-in principal itself (a profile / "who am I" API).  A
# program can add exact paths via BUGHUNT_IDENTITY_ENDPOINTS (comma-separated,
# matched as a case-insensitive suffix of the URL path).
_IDENTITY_PATH_RE = re.compile(
    r"(?:^|/)(?:getusercontext|usercontext|whoami|currentuser|current-user|"
    r"me|myaccount|my-account|myprofile|my-profile|mein-profil|profile|"
    r"account|session|userinfo|user/info|users/me|identity|principal)"
    r"(?:/|\.|$)", re.I)

# Root-object JSON node paths (dict root, or an item of a top-level array).
_ROOT_PATHS = {"", "/", "/[]"}
_PRINCIPAL_SUBJECTS_COLLECTION = "principal_subjects"
_OWNED_STATUS = "explicit_owner_reference_matches_principal_response"
_CONTEXT_STATUS = "authenticated_context_only"
OWNERSHIP_CORRELATION_VERSION = "ownership-correlation-v1"


def _config_set(name: str) -> set[str]:
    raw = config.get(name) or ""
    return {part.strip().lower() for part in str(raw).replace(";", ",").split(",")
            if part.strip()}


def _subject_fields() -> set[str]:
    return _SUBJECT_ID_FIELDS | _config_set("BUGHUNT_OWNERSHIP_SUBJECT_FIELDS")


def _resource_fields() -> dict[str, str]:
    out = dict(_RESOURCE_ID_FIELDS)
    # Extra fields map to a generic "resource" kind unless already known.
    for name in _config_set("BUGHUNT_OWNERSHIP_RESOURCE_FIELDS"):
        out.setdefault(name, "resource")
    return out


def _list_fields() -> dict[str, str]:
    return _RESOURCE_LIST_FIELDS


def _identity_endpoints() -> set[str]:
    return _config_set("BUGHUNT_IDENTITY_ENDPOINTS")


def _is_identity_endpoint(path: str, program: str = "") -> bool:
    low = (path or "").rstrip("/").lower()
    if not low:
        return False
    for suffix in _identity_endpoints():
        if low.endswith(suffix.rstrip("/").lower()):
            return True
    return bool(_IDENTITY_PATH_RE.search(low))


def _safe_id(raw: Any) -> Any | None:
    """A conservative, non-PII, non-URL identifier (ported from the Dell flow)."""
    if isinstance(raw, bool) or not isinstance(raw, (str, int)):
        return None
    text = str(raw).strip()
    if (not text or len(text) > 256 or
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~:+-]{0,255}", text) or
            "@" in text or "://" in text):
        return None
    return raw


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _safe_json_key(value: Any) -> str:
    key = _EMAIL_RE.sub("{email}", str(value))
    if (re.fullmatch(r"[0-9a-fA-F-]{8,}", key) or
            re.fullmatch(r"\d{4,}", key) or
            not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,99}", key)):
        return "{dynamic_key}"
    return key


def response_identifiers(value: Any, *, subject_fields: set[str],
                         resource_fields: dict[str, str],
                         list_fields: dict[str, str]
                         ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collect allowlisted resource ids and subject ids from a JSON body.

    Returns ``(resources, subjects)``.  Each resource carries the owner fields
    found in its own object (``owner_values``) so same-object ownership can be
    decided later.  ``subjects`` are every subject-field occurrence (used both
    as candidate owners and, on an identity response, as the principal's ids).
    Bounded identically to the Dell walk (<=2500 nodes, <=500 resources).
    """
    resources: list[dict[str, Any]] = []
    subjects: list[dict[str, Any]] = []
    nodes = 0

    def walk(node: Any, path: str = "", resource_context: str = "",
             inherited_owners: list[dict[str, Any]] | None = None) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > 2500 or len(resources) >= 500:
            return
        if isinstance(node, list):
            for item in node[:200]:
                walk(item, path + "/[]", resource_context, inherited_owners)
            return
        if not isinstance(node, dict):
            return

        owners: list[dict[str, Any]] = list(inherited_owners or [])
        for key, raw in list(node.items())[:250]:
            normalized = str(key).lower()
            value_id = _safe_id(raw)
            if normalized in subject_fields and value_id is not None:
                safe_field = _safe_json_key(key)
                field_path = path + "/" + safe_field.replace("~", "~0").replace("/", "~1")
                owners.append({"field": str(key)[:80], "field_path": field_path[:400],
                               "node_path": path[:400], "value": value_id})
                subjects.append({"identifier": value_id, "field_path": field_path[:400],
                                 "node_path": path[:400]})

        for key, child in list(node.items())[:250]:
            normalized = str(key).lower()
            safe_key = _safe_json_key(key)
            child_path = path + "/" + safe_key.replace("~", "~0").replace("/", "~1")
            kind = resource_fields.get(normalized)
            if normalized == "id" and resource_context:
                kind = resource_context
            if kind:
                value_id = _safe_id(child)
                if value_id is not None:
                    resources.append({
                        "kind": kind, "identifier": value_id,
                        "field_path": child_path[:400],
                        "node_path": path[:400],
                        "owner_values": owners[:8],
                    })
            nested_context = list_fields.get(normalized, resource_context)
            walk(child, child_path, nested_context, owners[:8])

    walk(value)
    return resources, subjects


def _learned_key(program: str, account: str) -> dict[str, str]:
    return {"program": str(program or ""), "account": str(account or "")}


def _load_learned_subject_refs(program: str, account: str) -> set[str]:
    try:
        doc = db.db()[_PRINCIPAL_SUBJECTS_COLLECTION].find_one(
            _learned_key(program, account), {"_id": 0, "subject_refs": 1})
    except Exception:
        return set()
    return {str(r) for r in (doc or {}).get("subject_refs") or [] if r}


def _store_learned_subject_refs(program: str, account: str,
                                refs: Iterable[str]) -> None:
    refs = sorted({str(r) for r in refs if r})[:200]
    if not refs:
        return
    try:
        db.db()[_PRINCIPAL_SUBJECTS_COLLECTION].update_one(
            _learned_key(program, account),
            {"$addToSet": {"subject_refs": {"$each": refs}},
             "$set": {"updated_at": db.utcnow()},
             "$setOnInsert": {"created_at": db.utcnow()}},
            upsert=True)
    except Exception:
        pass


def correlate_and_record(*, program: str, target: str, account: str,
                         url: str, method: str, status: Any,
                         body: str, content_type: str,
                         identity_markers: Iterable[str] = (),
                         session_key: str = "") -> dict[str, Any]:
    """Correlate owners with the principal and record resource_evidence.

    ``identity_markers`` are the account's known identities (username / email /
    identity marker) — an owner field whose raw value equals one of them (via
    the account-scoped HMAC) is ownership proof even without an identity-context
    response.  Returns a summary dict; never raises into the caller.
    """
    evidence: dict[str, Any] = {
        "version": OWNERSHIP_CORRELATION_VERSION,
        "principal_ref": None, "resource_count": 0, "owned_count": 0,
        "stored_count": 0, "storage_status": "not_attempted",
    }
    try:
        if not account:
            evidence["storage_status"] = "anonymous_no_principal"
            return evidence
        try:
            code = int(status or 0)
        except (TypeError, ValueError):
            code = 0
        if not (200 <= code < 300):
            evidence["storage_status"] = "non_2xx"
            return evidence
        if "json" not in str(content_type or "").lower():
            stripped = str(body or "").lstrip()
            if not stripped.startswith(("{", "[")):
                evidence["storage_status"] = "body_not_json"
                return evidence
        parsed_body = json.loads(str(body or "")[:100_000])
        path = urlsplit(url).path
        host = (urlsplit(url).hostname or target or "").lower()
        resource_program = str(db.resolve_watch_program(host) or program or "")

        resources, subjects = response_identifiers(
            parsed_body, subject_fields=_subject_fields(),
            resource_fields=_resource_fields(), list_fields=_list_fields())

        principal_ref = None
        markers = [str(m).strip() for m in identity_markers if str(m or "").strip()]
        if markers:
            principal_ref = vault.principal_ref(target, account, markers[0])

        # Known principal subjects: persisted + from the account's own identity
        # markers + (on an identity-context response) the subjects in this body.
        known_subject_refs: set[str] = _load_learned_subject_refs(resource_program or program, account)
        for marker in markers:
            ref = vault.subject_ref(target, account, marker)
            if ref:
                known_subject_refs.add(ref)
        is_identity = _is_identity_endpoint(path, resource_program)
        newly_learned: set[str] = set()
        if is_identity:
            # Only the ROOT-level subject fields of a "who am I" response are the
            # principal's OWN identifiers. A subject field nested inside a
            # resource list (e.g. an order's ownerId) is that object's owner, NOT
            # the principal — learning it would falsely mark a foreign object as
            # owned. Restricting to the root object is the false-ownership guard.
            for subject in subjects[:100]:
                if subject.get("node_path") not in _ROOT_PATHS:
                    continue
                ref = vault.subject_ref(target, account, subject["identifier"])
                if ref:
                    known_subject_refs.add(ref)
                    newly_learned.add(ref)
            if newly_learned:
                _store_learned_subject_refs(resource_program or program, account, newly_learned)

        records: list[dict[str, Any]] = []
        unique_refs: set[str] = set()
        owned = 0
        for item in resources[:500]:
            ref = vault.resource_ref(target, account, item["kind"], item["identifier"])
            if not ref or ref in unique_refs:
                continue
            unique_refs.add(ref)
            matched_owner: dict[str, Any] | None = None
            first_owner_ref: str | None = None
            for owner in item.get("owner_values") or []:
                owner_ref = vault.subject_ref(target, account, owner.get("value"))
                if not owner_ref:
                    continue
                if first_owner_ref is None:
                    first_owner_ref = owner_ref
                same_object = owner.get("node_path") == item.get("node_path")
                if (same_object and owner_ref in known_subject_refs
                        and matched_owner is None):
                    matched_owner = {
                        "subject_ref": owner_ref,
                        "owner_field_path": owner.get("field_path"),
                    }
            owner_match = matched_owner is not None
            if owner_match:
                owned += 1
            records.append({
                "resource_ref": ref, "kind": item["kind"],
                "identifier": item["identifier"],
                "field_path": item["field_path"],
                "endpoint": path, "method": str(method or "").upper(),
                "status": code, "observed_at": db.iso(),
                "principal_ref": principal_ref,
                "principal_subject_ref": (matched_owner or {}).get("subject_ref") or first_owner_ref,
                "owner_field_path": (matched_owner or {}).get("owner_field_path"),
                "ownership_status": _OWNED_STATUS if owner_match else _CONTEXT_STATUS,
                "ownership_basis": ("same_object_owner_field_matches_principal_subject"
                                    if owner_match else "no_same_object_owner_field_match"),
            })

        stored = 0
        if records:
            stored = vault.store_resource_identifiers(
                target, account, session_key or f"{resource_program or program}:{account}", records)
            if stored:
                try:
                    resource_evidence_log.record(
                        program=resource_program or program, target=target,
                        account=account, principal_ref=principal_ref,
                        host=host, records=records)
                except Exception:
                    pass
        evidence.update({
            "principal_ref": principal_ref,
            "resource_refs": sorted(unique_refs)[:50],
            "resource_count": len(unique_refs),
            "owned_count": owned,
            "stored_count": stored,
            "identity_response": is_identity,
            "learned_subjects": len(newly_learned),
            "storage_status": ("no_resources" if not unique_refs else
                               "stored" if stored else "storage_failed"),
        })
    except Exception as exc:
        evidence["storage_status"] = type(exc).__name__
    return evidence
