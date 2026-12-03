"""Structured application workflows from retained application evidence.

Discovery used to treat every observed URL as an independent endpoint.  A real
browser capture, however, contains an application *workflow*: one page issues a
sequence of XHR/fetch requests, some of which return account-owned objects.  The
request/response pairing, the observed inputs and the owning principal are the
facts a security hypothesis needs; the bare URL is not.

This module extracts that structure from the evidence Watch already retains.
It never generates a route, never invents an object id and never creates target
traffic.  It records one durable document per workflow and exposes a dependency
ledger so the normal tick can reconsider a parked workflow only when the
external prerequisite (host cooldown, session usability, second principal)
actually changes.

Every document carries explicit provenance.  A response that was retained from
an earlier investigation is *historical evidence*: it is never labelled as a
fresh production observation, even when the same application behaviour is
still live.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlparse

from . import config, db

VERSION = "application-workflow-v2"
COLLECTION = "application_workflows"

# How a document was obtained.  Only a browser capture can be a fresh
# observation; every other importer records historical application evidence.
EVIDENCE_LEVELS = {
    "browser_capture": "authenticated browser capture retained by Watch",
    "retained_exchange": "retained request/response exchange from an earlier task",
    "executed_test": "retained exchange that already ran a security test",
}

_SURFACE = re.compile(r"^BROWSER_SURFACE\s+(\S+)\s*$", re.M)
_IDENTITY = re.compile(r"^identity_match:\s*(\w+)\s*$", re.M)
_REQUEST = re.compile(r"^API_REQUEST\s+(\d+)\s+([A-Z]+)\s+(\S+)\s+(.*)$")
_RESPONSE = re.compile(r"^API_RESPONSE\s+(\d+)\s+status=(\d+)\s+([A-Z]+)\s+(\S+)\s+(.*)$")
_QUERY_NAMES = re.compile(r"query_names=(\[[^\]]*\])")
_CONTENT_TYPE = re.compile(r"content_type=([^\s]*)")
_SHAPE = re.compile(r"shape=(.*)$")

# Bootstrap/config responses carry no owned object.  They stay in the request
# list for context but can never become a resource candidate.
_NON_RESOURCE = re.compile(
    r"(manifest|nginit|loader|config|locales|version|bootstrap|"
    r"app/ereg|prediction|unified-communication|cart-bridge-context|"
    r"\.(?:js|mjs|css|map|woff2?|ttf|svg|png|jpe?g|gif|ico)(?:$|\?))",
    re.I)
_RESOURCE_WORDS = (
    (re.compile(r"payments?|cards?|creditcards?|threeds", re.I), "payment_methods"),
    (re.compile(r"address(es)?", re.I), "addresses"),
    (re.compile(r"saved[-_]?items?", re.I), "saved_items"),
    (re.compile(r"orders?", re.I), "orders"),
    (re.compile(r"quotes?", re.I), "quotes"),
    (re.compile(r"\bcart\b", re.I), "cart"),
    (re.compile(r"subscriptions?|entitlements?", re.I), "subscriptions"),
    (re.compile(r"invoices?|receipts?", re.I), "invoices"),
    (re.compile(r"warrant(y|ies)", re.I), "warranties"),
    (re.compile(r"certificates?|\bca\b", re.I), "certificates"),
    (re.compile(r"roles?|permissions?", re.I), "role_assignments"),
    (re.compile(r"/user(/me)?$|/profile$|/account(/me)?$", re.I), "user_profile"),
    (re.compile(r"accounts?", re.I), "account"),
)
_OWNER_FIELDS = (
    "owner", "ownerId", "owner_id", "userId", "user_id", "customerId",
    "customer_id", "accountId", "account_id", "profileId", "profile_id",
    "email", "userName", "user_name",
)

# Explicitly declared external prerequisites.  The tick only re-considers a
# parked workflow when the named dependency changes.
DEPENDENCIES = {
    "host_cooldown": "target host is under the existing WAF/access-denial cooldown",
    "session_unusable": "no usable approved session for the owning account",
    "second_principal_missing": "a second independent in-scope principal is required",
    "owned_resource_missing": "the captured responses contain no account-owned object",
    "selector_missing": "no observed request input selects the object",
}

# Dependencies that forbid any request.  Missing resource/selector evidence is
# exactly what the bounded read is meant to obtain, so it is not in this set.
_EXTERNAL_DEPENDENCIES = {"host_cooldown", "session_unusable",
                          "second_principal_missing"}

# Security value of an observed resource kind.  Higher means the object, role or
# data boundary is more meaningful than a bootstrap/config surface.
_RESOURCE_VALUE = {
    "role_assignments": 95, "payment_methods": 90, "certificates": 85,
    "invoices": 80, "orders": 80, "subscriptions": 72, "addresses": 70,
    "account": 70, "quotes": 68, "user_profile": 75, "saved_items": 64,
    "cart": 58, "warranties": 55,
}
_BOOTSTRAP_WORDS = re.compile(
    r"(manifest|nginit|loader|bootstrap|config|locales|registry|theme|"
    r"feature[-_]?flag|version|healthz?|ping|sitemap|robots)", re.I)
_ROLE_WORDS = re.compile(r"(/roles?(?:/|$)|/permission|/authoriz|/admin(?:/|$)|"
                         r"/members?(?:/|$)|/access(?:/|$))", re.I)
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_INVALID_STATUSES = {400, 401, 403, 404, 405, 409, 422, 429}


def _naive(value: Any) -> Any:
    if value is None or isinstance(value, datetime):
        return value.replace(tzinfo=None) if isinstance(value, datetime) and value.tzinfo else value
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed.replace(tzinfo=None) if parsed.tzinfo else parsed


def _now() -> datetime:
    return db.utcnow().replace(tzinfo=None)


def _query_names(raw: str) -> list[str]:
    match = _QUERY_NAMES.search(raw or "")
    if not match:
        return []
    try:
        values = json.loads(match.group(1))
    except (TypeError, ValueError):
        return []
    return [str(value) for value in values if str(value).strip()]


def _content_type(raw: str) -> str:
    match = _CONTENT_TYPE.search(raw or "")
    return (match.group(1) if match else "") or ""


def _shape(raw: str) -> dict[str, Any]:
    """Bounded structural summary; never invent fields that were not observed."""
    match = _SHAPE.search(raw or "")
    if not match:
        return {"kind": "absent", "fields": []}
    text = match.group(1).strip()
    if text in {"", "null", "unavailable"}:
        return {"kind": "empty" if text == "" else text, "fields": []}
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        return {"kind": "unparsed", "fields": []}
    if isinstance(value, dict):
        if value.get("type") == "array":
            item = value.get("item")
            fields = sorted(str(key) for key in item) if isinstance(item, dict) else []
            return {"kind": "array", "count": value.get("count"), "fields": fields}
        if value.get("type") == "object":
            keys = value.get("keys")
            if isinstance(keys, list):
                return {"kind": "object", "fields": sorted(str(key) for key in keys)}
            item = value.get("item")
            if isinstance(item, dict):
                return {"kind": "object", "fields": sorted(str(key) for key in item)}
        return {"kind": "object", "fields": sorted(str(key) for key in value)}
    if isinstance(value, list):
        first = value[0] if value else None
        fields = sorted(str(key) for key in first) if isinstance(first, dict) else []
        return {"kind": "array", "count": len(value), "fields": fields}
    return {"kind": type(value).__name__, "fields": []}


def _resource_kind(path: str) -> str:
    if _NON_RESOURCE.search(path or ""):
        return ""
    for pattern, kind in _RESOURCE_WORDS:
        if pattern.search(path or ""):
            return kind
    return ""


def _owner_fields(fields: Iterable[str]) -> list[str]:
    return [name for name in fields if name in _OWNER_FIELDS]


def _workflow_id(program: str, host: str, surface: str, account: str,
                 method: str, path: str) -> str:
    raw = "|".join((program, host, surface, account, method.upper(), path)).lower()
    return "wf_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _capture_time(path: Path) -> str:
    match = re.match(r"(\d{8}T\d{6})", path.name)
    if not match:
        return ""
    try:
        stamp = datetime.strptime(match.group(1), "%Y%m%dT%H%M%S")
        return stamp.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return ""


def _account_from_directory(directory: str, host: str) -> str:
    prefix = f"{host}-"
    return directory[len(prefix):] if directory.startswith(prefix) else ""


def _principal(program: str, host: str, account: str) -> dict[str, Any]:
    """Correlate the capture's account to its independently verified identity."""
    session = db.auth_sessions().find_one(
        {"target": host, "account": account},
        {"_id": 0, "identity_evidence_path": 1, "identity_verified": 1,
         "identity_verification_method": 1, "identity_verified_at": 1})
    if not session:
        return {"account": account, "verified": False, "basis": ""}
    # Stored booleans may be strings; a "false" string must never read as true.
    raw_verified = session.get("identity_verified")
    verified = raw_verified is True or str(raw_verified).strip().lower() == "true"
    out = {"account": account,
           "verified": verified,
           "basis": str(session.get("identity_verification_method") or ""),
           "verified_at": session.get("identity_verified_at")}
    evidence_path = str(session.get("identity_evidence_path") or "")
    if evidence_path:
        try:
            payload = json.loads(Path(evidence_path).read_text(errors="replace"))
            if payload.get("observed_email"):
                out["observed_email"] = payload["observed_email"]
            out["identity_evidence"] = evidence_path
        except (OSError, ValueError):
            pass
    return out


# ---------------------------------------------------------------------------
# Importers.  Each one reads an *existing retained artifact* and returns one
# workflow document.  None of them sends traffic or invents a route.
# ---------------------------------------------------------------------------

def parse_capture(path: Path) -> dict[str, Any] | None:
    """Parse one real ``BROWSER_SURFACE`` file into a workflow document."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    surface_match = _SURFACE.search(text)
    if not surface_match:
        return None
    surface = surface_match.group(1)
    parsed_surface = urlparse(surface)
    host = (parsed_surface.hostname or "").lower()
    if not host:
        return None
    identity = _IDENTITY.search(text)
    identity_match = bool(identity and identity.group(1).lower() == "true")

    requests: dict[int, dict[str, Any]] = {}
    responses: dict[int, dict[str, Any]] = {}
    for line in text.splitlines():
        match = _REQUEST.match(line)
        if match:
            index, method, url_path, rest = match.groups()
            requests[int(index)] = {
                "index": int(index),
                "method": method.upper(),
                "path": url_path,
                "query_names": _query_names(rest),
                "content_type": _content_type(rest),
            }
            continue
        match = _RESPONSE.match(line)
        if match:
            index, status, method, url_path, rest = match.groups()
            shape = _shape(rest)
            responses[int(index)] = {
                "index": int(index),
                "status": int(status),
                "method": method.upper(),
                "path": url_path,
                "query_names": _query_names(rest),
                "content_type": _content_type(rest),
                "shape": shape,
            }

    # Pair by exact method/path.  The capture's ordinals are completion order,
    # not request order, so position alone is not evidence.
    pending: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for request in requests.values():
        pending.setdefault((request["method"], request["path"]), []).append(request)
    for response in responses.values():
        key = (response["method"], response["path"])
        queue = pending.get(key) or []
        if not queue:
            continue
        request = queue.pop(0)
        request["response_index"] = response["index"]
        request["response_status"] = response["status"]
        request["response_content_type"] = response["content_type"]
        request["response_shape"] = response["shape"]
        request["paired"] = True
    for request in requests.values():
        request.setdefault("paired", False)

    resources = []
    for request in requests.values():
        kind = _resource_kind(request["path"])
        status = request.get("response_status")
        content_type = str(request.get("response_content_type") or "").lower()
        shape = request.get("response_shape") or {"fields": []}
        if not kind or status != 200 or "json" not in content_type:
            continue
        if shape.get("kind") not in {"object", "array"}:
            # A boolean/string/number response is not an object collection.
            continue
        resources.append({
            "kind": kind,
            "method": request["method"],
            "path": request["path"],
            "status": status,
            "content_type": content_type,
            "fields": list(shape.get("fields") or []),
            "owner_fields": _owner_fields(shape.get("fields") or []),
            "selector_inputs": list(request.get("query_names") or []),
        })

    directory = path.parent.name
    account = _account_from_directory(directory, host)
    principal = {"account": account, "verified": False, "basis": ""}

    return {
        "version": VERSION,
        "surface": surface,
        "host": host,
        "identity_match": identity_match,
        "source_evidence": [str(path)],
        "captured_at": _capture_time(path),
        "account": account,
        "principal": principal,
        "requests": [requests[index] for index in sorted(requests)],
        "responses": [responses[index] for index in sorted(responses)],
        "resources": resources,
        # A browser capture is the only importer that can be a fresh
        # observation; whether it *is* fresh is decided in record().
        "evidence_level": "browser_capture",
        "importer": "browser_capture",
    }


def _digicert_matrix_path() -> Path:
    return (config.REPORTS / "evidence" / "digicert-role-matrix-20261110"
            / "matrix-evidence-audit.json")


def parse_digicert_matrix(path: Path | None = None) -> dict[str, Any] | None:
    """One authorization role-read workflow from the retained 2x2 matrix.

    The document keeps every cell (reader, requested uid, status, role names,
    division count, Guard receipts, retained body hash) and the observed input
    values.  It is historical evidence: the exchanges happened on 2026-11-10.
    """
    path = path or _digicert_matrix_path()
    try:
        audit = json.loads(Path(path).read_text(errors="replace"))
    except (OSError, ValueError):
        return None
    cells = audit.get("matrix_cells") or []
    if not isinstance(cells, list) or not cells:
        return None
    host = "accounts.digicert.com"
    path_only = "/app/account/ui-api/v1/role"
    surface = f"https://{host}{path_only}?userId=<uid>&isRefresh=true"
    readers = sorted({str(cell.get("reader_account") or "") for cell in cells
                      if cell.get("reader_account")})
    targets: dict[str, list[str]] = {}
    for cell in cells:
        target = str(cell.get("target_uid") or "")
        reader = str(cell.get("reader_account") or "")
        if target and reader:
            targets.setdefault(reader, []).append(target)
    requests = [{
        "method": "GET",
        "path": path_only,
        "query_inputs": ["userId", "isRefresh"],
        "observed_values": sorted({value for values in targets.values()
                                   for value in values}),
        "observed_readers": readers,
    }]
    responses = [{
        "status": 200,
        "content_type": "application/json",
        "cells": [{
            "cell": cell.get("cell"),
            "reader_account": cell.get("reader_account"),
            "target_uid": cell.get("target_uid"),
            "task_id": cell.get("task_id"),
            "status": cell.get("status"),
            "role_names": list(cell.get("role_names") or []),
            "division_count": cell.get("division_count"),
            "guard_request_ids": list(cell.get("guard_request_ids") or []),
            "retained_body_sha256": cell.get("retained_body_sha256"),
            "original_evidence": cell.get("original_evidence"),
        } for cell in cells],
    }]
    resources = [
        {"kind": "user", "ref": "rid_e69b69288412509e9d05a568f0288ff4",
         "account": "pouyabehnia", "owner_field": "id"},
        {"kind": "user", "ref": "rid_d8b1a5aa1ee63f090c60bee99b9e1232",
         "account": "tester2", "owner_field": "id"},
    ]
    return {
        "version": VERSION,
        "surface": surface,
        "host": host,
        "kind": "authorization_role_read",
        "identity_match": False,
        "source_evidence": [str(path)],
        "captured_at": str(audit.get("at") or ""),
        "observed_at": str(audit.get("at") or ""),
        "account": "+".join(readers),
        "principal": {
            "accounts": readers,
            "verified": bool(audit.get("shared_primary_account")),
            "basis": "retained /app/account/api/v1/user/me bodies",
            "shared_primary_account": bool(audit.get("shared_primary_account")),
        },
        "requests": requests,
        "responses": responses,
        "resources": resources,
        "security_boundary": "same primary account, different user role assignment",
        "observed_differential": {
            "role_changes_with_observed_userId": bool(
                (audit.get("uid_selection") or {}).get(
                    "target_user_role_assignment_demonstrated_for_two_owned_uids")),
            "division_visibility_caller_correlated": bool(
                audit.get("division_visibility_caller_correlated")),
            "intended_policy_documented": bool(
                (audit.get("uid_selection") or {}).get(
                    "shared_primary_account_intended_policy_documented", False)),
        },
        "prior_outcome": "INCONCLUSIVE",
        "task_ids": sorted({str(cell.get("task_id")) for cell in cells
                            if cell.get("task_id")}),
        "guard_request_ids": sorted({str(gid) for cell in cells
                                     for gid in (cell.get("guard_request_ids") or [])}),
        "evidence_level": "retained_exchange",
        "importer": "digicert_matrix",
    }


_WIEN_ACCOUNTS_EVIDENCE = (
    "T-20261111-1b1f67/20261111T122723-d92067.txt",
    "T-20261111-9ffcb2/20261111T122430-12ee9d.txt",
)


def _guard_receipts(text: str) -> list[str]:
    """Guard request ids recorded on the exchange, in order, deduplicated."""
    out = re.findall(r"\bG-[0-9a-f]{16}\b", text or "")
    return list(dict.fromkeys(out))


def _transcript_time(text: str) -> str:
    """The exchange's own timestamp or HTTP Date header; never 'now'."""
    stamp = re.search(r"(?m)^TIMESTAMP:\s*(\S+)", text)
    if stamp:
        parsed = _naive(stamp.group(1))
        if parsed is not None:
            return parsed.replace(tzinfo=timezone.utc).isoformat() \
                if parsed.tzinfo is None else parsed.isoformat()
    date = re.search(r'"Date":\s*"([^"]+)"', text)
    if date:
        try:
            return datetime.strptime(date.group(1), "%a, %d %b %Y %H:%M:%S %Z") \
                .replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            pass
    return ""


def parse_wien_accounts() -> dict[str, Any] | None:
    """The observed Wien account-list request and its retained 401 response."""
    root = config.REPORTS / "evidence"
    found: list[dict[str, Any]] = []
    for relative in _WIEN_ACCOUNTS_EVIDENCE:
        path = root / relative
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        match = re.search(r"^(GET|POST)\s+(https?://\S+)", text, re.M)
        status = re.search(r"^status:\s*(\d{3})", text, re.M | re.I)
        task_id = re.search(r"^TASK:\s*(\S+)", text, re.M)
        if not match or not status:
            continue
        found.append({
            "method": match.group(1).upper(),
            "url": match.group(2),
            "status": int(status.group(1)),
            "task_id": (task_id.group(1) if task_id else ""),
            "evidence": str(path),
            "at": _transcript_time(text),
            "guard_request_ids": _guard_receipts(text),
        })
    if not found:
        return None
    first = found[0]
    parsed = urlparse(first["url"])
    host = (parsed.hostname or "").lower()
    return {
        "version": VERSION,
        "surface": first["url"],
        "host": host,
        "kind": "account_list",
        "identity_match": False,
        "source_evidence": [row["evidence"] for row in found],
        "captured_at": first.get("at") or "",
        "observed_at": first.get("at") or "",
        "account": "pouyabehnia",
        "principal": {
            "account": "pouyabehnia",
            "user_id": "7f32d9d5-ffe5-4241-80ba-5007b91d16c0",
            "verified": True,
            "basis": "retained profile response",
        },
        "requests": [{"method": row["method"], "path": parsed.path,
                      "query_inputs": []} for row in found],
        "responses": [{"status": row["status"],
                       "content_type": "application/json",
                       "body": '{"message": "Portal request check failed", '
                               '"statusCode": 401}',
                       "task_id": row["task_id"]} for row in found],
        "resources": [],
        "security_boundary": "portal request check (page-issued request-verification-token) + session",
        "prior_outcome": "BLOCKED",
        "task_ids": sorted({row["task_id"] for row in found if row["task_id"]}),
        "guard_request_ids": sorted({gid for row in found
                                     for gid in row.get("guard_request_ids") or []}),
        "evidence_level": "retained_exchange",
        "importer": "wien_accounts",
    }


_WIEN_FORM_SURFACE = (
    "https://mein.wien.gv.at/formularserver-mw/user/formular.aspx"
    "?path=(mw%2fstandard)&pid=06a2e3ecbb6b4302b4f134a505de83b8"
    "&pn=Bea673af71345444e9fd3364e639823b3"
)
_WIEN_FORM_EVIDENCE = {
    "baseline": "intel/20261112T093013668575-d0525f72.txt",
    "control": "intel/20261112T093022806487-abd9a1e6.txt",
    "security_probe": "intel/20261112T093032979949-db96b4c5.txt",
}
_WIEN_FORM_ORIGINAL = "intel/20261106T070343024449-d0525f72.txt"


def parse_wien_form() -> dict[str, Any] | None:
    """The executed public-form test, kept as historical executed evidence.

    Two distinct form-definition values were observed in the crawl
    (``(mw/standard)`` and ``(mw/finanzen)``); that is the observable basis for
    a definition-resolution hypothesis and is recorded, not invented.
    """
    root = config.REPORTS / "evidence"
    rows: list[dict[str, Any]] = []
    for role, relative in _WIEN_FORM_EVIDENCE.items():
        path = root / relative
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        url = re.search(r"^REQUEST:\s*\S+\s+(\S+)", text, re.M)
        status = re.search(r"^STATUS:\s*(\d{3})", text, re.M)
        digest = re.search(r"^BODY_SHA256:\s*(\S+)", text, re.M)
        if not status:
            continue
        rows.append({"role": role, "status": int(status.group(1)),
                     "url": url.group(1) if url else "",
                     "sha256": digest.group(1) if digest else "",
                     "at": _transcript_time(text),
                     "guard_request_ids": _guard_receipts(text),
                     "evidence": str(path)})
    if not rows:
        return None
    host = "mein.wien.gv.at"
    observed_at = next((row["at"] for row in rows if row.get("at")), "")
    return {
        "version": VERSION,
        "surface": _WIEN_FORM_SURFACE,
        "host": host,
        "kind": "public_form",
        "identity_match": False,
        "source_evidence": [row["evidence"] for row in rows],
        "captured_at": observed_at,
        "observed_at": observed_at,
        "account": "",
        "principal": {"account": "", "auth": "anonymous", "verified": True,
                      "basis": "anonymous public form"},
        "requests": [{"method": "GET",
                      "path": "/formularserver-mw/user/formular.aspx",
                      "query_inputs": ["path", "pid", "pn"],
                      "observed_path_value": "(mw/standard)"}],
        "responses": rows,
        "resources": [],
        "security_boundary": "anonymous public form; path selects a form definition",
        "observed_alternate_inputs": {
            "path": ["(mw/standard)", "(mw/finanzen)"],
            "basis": "observed in retained crawl URLs for the same form server",
        },
        "prior_outcome": "INCONCLUSIVE",
        "test": {
            "task_id": "T-20261112-cf9d25",
            "test_validity": "INSUFFICIENT_EVIDENCE",
            "conclusion": "INCONCLUSIVE",
            "guard_receipts": ["G-79c1adb9578e45b1", "G-b07e2f2a4b0f8cee",
                               "G-22565b7876f08882"],
        },
        "task_ids": ["T-20261112-cf9d25"],
        "guard_request_ids": sorted({
            gid for row in rows
            for gid in (row.get("guard_request_ids") or [])} | {
            "G-79c1adb9578e45b1", "G-b07e2f2a4b0f8cee", "G-22565b7876f08882"}),
        "evidence_level": "executed_test",
        "importer": "wien_form",
    }


def _intel_timestamp_iso(value: Any) -> str:
    stamp = _naive(value)
    return stamp.replace(tzinfo=timezone.utc).isoformat() if stamp else ""


_LIVE_NOISE_PATH = re.compile(
    r"(?:^|/)(?:docs?|documentation|help|knowledge|kb|blog|news|support|"
    r"articles?|careers|legal|privacy|policies|about|marketing|solutions|"
    r"learn|theme|lib|static|assets|dist|bundles|cdn)(?:/|$)"
    r"|/auth/realms/|/oauth2?/|/openid|/sso|/authorize|/login|/logout",
    re.I)


def _live_surface_meaningful(record: dict[str, Any], path: str,
                             parameters: list[str],
                             behaviors: list[dict[str, Any]],
                             network_inputs: list[Any]) -> bool:
    """Is this a real application workflow, not a doc/asset/identity shell?

    A workflow must expose application behaviour: a measured input
    differential, a correlated network/fetch input, or a concrete input on a
    non-static application route.  Object-slug doc pages, OAuth transitions and
    asset paths are excluded; they never become security hypotheses.
    """
    if _LIVE_NOISE_PATH.search(path or ""):
        return False
    if _NON_RESOURCE.search(path or "") and not behaviors:
        return False
    if behaviors or network_inputs:
        return True
    return bool(parameters)


def parse_live_observations(limit: int = 400) -> list[dict[str, Any]]:
    """Workflows from genuine current Watch observations in Target Intel.

    The five original workflows were historical imports.  Nothing let a *new*
    application observation update the ledger, so autonomous discovery could
    never create a workflow.  This reads only records the existing observation
    path already wrote (``http_verified``), keeps their real timestamps and
    provenance, and never invents a route, selector or object.

    A workflow here does not need an owned object: an anonymous surface with a
    measured input differential is a legitimate input-processing workflow.
    """
    out: list[dict[str, Any]] = []
    query = {
        "observation_level": "http_verified",
        "endpoint_valid": {"$ne": False},
        "waf_blocked": {"$ne": True},
        "observed_status": {"$in": [200, 201, 204]},
        # A workflow must expose real application functionality: a measured
        # input differential, a fetch/host input with processing evidence, or
        # an observed object id.  A 200 config/manifest/shell response is not a
        # workflow and would only inflate the ledger.
        "$or": [
            {"input_behavior_evidence.0": {"$exists": True}},
            {"observed_network_inputs.0": {"$exists": True}},
            {"observed_object_ids.0": {"$exists": True}},
        ],
    }
    projection = {
        "_id": 0, "program": 1, "host": 1, "normalized_endpoint": 1, "endpoint": 1,
        "method": 1, "methods": 1, "observed_status": 1, "content_type": 1,
        "authentication_required": 1, "observed_parameters": 1,
        "observed_request_parameters": 1, "observed_body_parameters": 1,
        "observed_object_ids": 1, "known_functionality": 1, "confidence_score": 1,
        "last_observed": 1, "evidence_path": 1, "request_provenance": 1,
        "semantic_oracle": 1, "input_behavior_evidence": 1, "input_processing_evidence": 1,
        "observed_network_inputs": 1, "discovery_source": 1, "request_body_template": 1,
        "request_content_type": 1,
    }
    for record in db.target_intel().find(query, projection).sort(
            "last_observed", -1).limit(max(1, limit)):
        host = str(record.get("host") or "").lower()
        path = str(record.get("normalized_endpoint") or "/")
        if not host or not path:
            continue
        program = str(record.get("program") or "")
        observed_at = _intel_timestamp_iso(record.get("last_observed"))
        method = str(record.get("method") or "GET").upper()
        parameters = list(dict.fromkeys(
            [str(name) for name in (record.get("observed_request_parameters") or [])
             if str(name).strip()] +
            [str(name) for name in (record.get("observed_parameters") or [])
             if str(name).strip()]))
        body_parameters = [str(name) for name in
                           (record.get("observed_body_parameters") or [])
                           if str(name).strip()]
        behaviors = [row for row in (record.get("input_behavior_evidence") or [])
                     if isinstance(row, dict)]
        network_inputs = [row for row in (record.get("observed_network_inputs") or [])
                          if isinstance(row, dict)]
        if not _live_surface_meaningful(record, path, parameters, behaviors,
                                        network_inputs):
            continue
        controls = [row for row in behaviors
                    if row.get("input_behavior_observed") or row.get("response_changed")]
        # Ownership evidence from the existing resource ledger only.
        resources: list[dict[str, Any]] = []
        for row in db.db()["resource_evidence"].find(
                {"program": program, "host": host,
                 "endpoint": path,
                 "ownership_status": {"$ne": None}},
                {"_id": 0, "resource_ref": 1, "kind": 1, "account": 1,
                 "ownership_status": 1}).limit(20):
            if row.get("resource_ref"):
                resources.append({"kind": str(row.get("kind") or "resource"),
                                  "ref": row["resource_ref"],
                                  "account": str(row.get("account") or ""),
                                  "owner_field": "id",
                                  "ownership_status": row.get("ownership_status")})
        surface = str(record.get("endpoint") or f"https://{host}{path}")
        provenance_basis = (record.get("request_provenance") or {}).get("source") or \
            str(record.get("discovery_source") or "")
        out.append({
            "version": VERSION,
            "surface": surface,
            "host": host,
            "program": program,
            "kind": ("public_form" if ("form" in path.lower() and
                                       record.get("authentication_required") is False)
                     else "observed_surface"),
            "identity_match": bool(record.get("authentication_required")),
            "source_evidence": [str(record.get("evidence_path") or "")],
            "captured_at": observed_at,
            "observed_at": observed_at,
            "account": "",
            "principal": {
                "account": "",
                "verified": True,
                "basis": f"current Watch observation ({provenance_basis})",
                "authenticated": bool(record.get("authentication_required")),
            },
            "requests": [{
                "method": method,
                "path": path,
                "query_inputs": parameters,
                "body_inputs": body_parameters,
                "observed_status": record.get("observed_status"),
            }],
            "responses": [{
                "status": record.get("observed_status"),
                "content_type": str(record.get("content_type") or ""),
                "at": observed_at,
            }],
            "resources": resources,
            "controls": [{
                "parameter": row.get("parameter"),
                "location": row.get("location"),
                "method": row.get("method"),
                "behavior": row.get("behavior"),
                "semantic_effect": row.get("semantic_effect"),
                "response_changed": bool(row.get("response_changed")),
                "baseline_value": row.get("baseline_value"),
                "comparison_value": row.get("comparison_value"),
                "evidence": list(row.get("evidence") or [])[:4],
            } for row in controls[:8]],
            "processing_control_observed": bool(controls) or \
                record.get("semantic_oracle") is True or \
                bool(record.get("observed_network_inputs")),
            "security_boundary": ("anonymous input processing"
                                  if record.get("authentication_required") is False
                                  else "authenticated application surface"),
            "known_functionality": str(record.get("known_functionality") or ""),
            "evidence_level": "live_observation",
            "importer": "live_observation",
            "intel_id": str(record.get("intel_id") or ""),
        })
    return out


IMPORTERS = (
    ("browser_capture", parse_capture),
    ("digicert_matrix", parse_digicert_matrix),
    ("wien_accounts", parse_wien_accounts),
    ("wien_form", parse_wien_form),
    ("live_observation", parse_live_observations),
)


def _candidate_files(limit: int = 4000) -> list[Path]:
    root = config.REPORTS / "evidence"
    files: list[Path] = []
    try:
        for path in root.glob("*/*.txt"):
            try:
                if path.stat().st_size > 2_000_000:
                    continue
            except OSError:
                continue
            files.append(path)
    except OSError:
        return []
    files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
    return files[:limit]


def _fresh_days() -> int:
    try:
        return max(0, config.get_int("BUGHUNT_WORKFLOW_FRESH_DAYS", 2))
    except (TypeError, ValueError):
        return 2


def _provenance(document: dict[str, Any]) -> dict[str, Any]:
    """Label every imported fact with its real origin and age.

    A historical retained exchange is never presented as a fresh production
    observation.  ``is_fresh`` is true only for an importer that represents a
    current application observation and whose own timestamp is inside the
    freshness window.  ``live_observation`` is the Target Intel path, so a
    genuinely new Watch observation can refresh the ledger; the four historical
    importers never can.
    """
    importer = str(document.get("importer") or "browser_capture")
    level = str(document.get("evidence_level") or "browser_capture")
    observed = document.get("observed_at") or document.get("captured_at") or ""
    basis = str(document.get("principal", {}).get("basis") or "")
    is_fresh = False
    age_hours = None
    stamp = _naive(observed)
    if stamp is not None:
        age = _now() - stamp
        age_hours = round(age.total_seconds() / 3600.0, 2)
        if (importer in {"browser_capture", "live_observation"}
                and timedelta(0) <= age <= timedelta(days=_fresh_days())):
            is_fresh = True
    return {
        "importer": importer,
        "evidence_level": level,
        "evidence_level_detail": EVIDENCE_LEVELS.get(
            level, "current Watch application observation"),
        "historical": not is_fresh,
        "is_fresh_observation": is_fresh,
        "observed_at": observed,
        "age_hours": age_hours,
        "freshness_window_days": _fresh_days(),
        "observation_basis": basis,
        "source_evidence": list(document.get("source_evidence") or []),
        "task_ids": list(document.get("task_ids") or []),
        "guard_request_ids": list(document.get("guard_request_ids") or []),
        "imported_at": db.iso(),
    }


def _selectivity(document: dict[str, Any]) -> dict[str, Any]:
    """How much real security surface this workflow exposes.

    Only observed facts count.  Bootstrap manifests, loaders, config and a
    repeatedly invalid input rank low; an owned object, a role boundary or a
    state transition ranks high.
    """
    resources = document.get("resources") or []
    requests = document.get("requests") or []
    reasons: list[str] = []
    score = 0
    kinds = [str(row.get("kind") or "") for row in resources]
    if kinds:
        best = max((_RESOURCE_VALUE.get(kind, 50) for kind in kinds), default=0)
        score = max(score, best)
        reasons.append("resource:" + ",".join(sorted({kind for kind in kinds if kind})))
    if any(row.get("owner_fields") or row.get("owner_field") for row in resources):
        score += 12
        reasons.append("explicit_owner_field")
    paths = [str(row.get("path") or "") for row in requests]
    if any(_ROLE_WORDS.search(path) for path in paths) or "role_assignments" in kinds:
        score += 10
        reasons.append("role_or_permission_boundary")
    if any(str(row.get("method") or "GET").upper() in _WRITE_METHODS for row in requests):
        score += 8
        reasons.append("state_changing_method")
    if (document.get("principal") or {}).get("verified"):
        score += 5
        reasons.append("verified_principal")
    controls = [row for row in (document.get("controls") or [])
                if isinstance(row, dict)]
    if controls or document.get("processing_control_observed"):
        # A measured input differential is the scarce input for an
        # input-processing hypothesis; rank it above a bare observed surface.
        strong = any(str(row.get("semantic_effect") or "") in
                     {"distinct_application_object", "numeric_equivalence"}
                     for row in controls)
        score += 30 if strong else 22
        reasons.append("processing_control:" + ",".join(sorted({
            str(row.get("semantic_effect") or "") for row in controls if row}))[:80])
    bootstrap_only = bool(paths) and all(_BOOTSTRAP_WORDS.search(path) or _NON_RESOURCE.search(path)
                                         for path in paths)
    if bootstrap_only:
        score -= 40
        reasons.append("bootstrap_or_config_surface")
    if not resources and not bootstrap_only and not controls \
            and not document.get("processing_control_observed"):
        score -= 15
        reasons.append("no_owned_resource_observed")
    statuses = [row.get("status") for row in (document.get("responses") or [])
                if isinstance(row.get("status"), int)]
    invalid = sum(1 for status in statuses if status in _INVALID_STATUSES)
    if invalid > 1:
        score -= 10 * min(3, invalid - 1)
        reasons.append(f"repeated_invalid_input:{invalid}")
    if str(document.get("kind") or "") == "public_form":
        score -= 10
        reasons.append("anonymous_public_form")
    # A surface whose only measured differential is reflection or a rejection
    # page cannot support ever-stronger injection claims.  Rank it below a
    # surface with genuine application-data control, and below a real
    # ownership/role boundary.
    strong_controls = [row for row in controls
                       if str(row.get("semantic_effect") or "") in
                       _SEMANTIC_CONTROL_EFFECTS]
    if controls and not strong_controls:
        score -= 20
        reasons.append("reflection_only_control")
    # An exhausted strategy must not be chosen again merely because the surface
    # is accessible.  The dedup gate blocks the dispatch; this keeps it from
    # occupying the top of the ranking window in the first place.
    blocked = str((document.get("hypothesis_blocked") or {}).get("reason") or "")
    if blocked:
        score -= 35
        reasons.append(f"hypothesis_blocked:{blocked}")
    return {"score": max(0, min(100, score)), "reasons": reasons}


def _outcome(document: dict[str, Any]) -> dict[str, Any]:
    """Separate a real negative from inconclusive and operationally blocked.

    A linked task's authoritative validity is preferred over the imported
    record's prior outcome, so the ledger reflects what the specialist actually
    established rather than what was suspected before the test.
    """
    linked = str(document.get("hypothesis_task_id") or "")
    if linked:
        task = db.tasks().find_one({"task_id": linked},
                                   {"_id": 0, "status": 1, "result.test_validity": 1,
                                    "result.conclusion": 1})
        if task:
            validity = ((task.get("result") or {}).get("test_validity") or {})
            status = str(validity.get("status") or "").upper()
            if status == "VALID_NEGATIVE":
                return {"state": "NEGATIVE", "basis": "authoritative validity",
                        "task_id": linked}
            if status in {"CREDIBLE_CANDIDATE", "CANDIDATE"}:
                return {"state": "CANDIDATE", "basis": "authoritative validity",
                        "task_id": linked}
            if status in {"INCONCLUSIVE", "INSUFFICIENT_EVIDENCE"}:
                return {"state": "INCONCLUSIVE", "basis": "authoritative validity",
                        "task_id": linked}
            if status.startswith("BLOCKED"):
                return {"state": "BLOCKED", "basis": "authoritative validity",
                        "task_id": linked}
    test = document.get("test") if isinstance(document.get("test"), dict) else {}
    prior = str(document.get("prior_outcome") or "").upper()
    validity = str(test.get("test_validity") or "").upper()
    if validity == "VALID_NEGATIVE":
        return {"state": "NEGATIVE", "basis": "authoritative validity",
                "task_id": test.get("task_id")}
    if validity in {"INCONCLUSIVE", "INSUFFICIENT_EVIDENCE"}:
        return {"state": "INCONCLUSIVE", "basis": "authoritative validity",
                "task_id": test.get("task_id")}
    if validity.startswith("BLOCKED") or prior in {"BLOCKED", "BLOCKED_BY_POLICY"}:
        return {"state": "BLOCKED", "basis": "session/access prerequisite",
                "task_id": test.get("task_id")}
    if prior in {"INCONCLUSIVE", "INSUFFICIENT_EVIDENCE"}:
        return {"state": "INCONCLUSIVE", "basis": "prior retained outcome",
                "task_id": test.get("task_id")}
    return {"state": "UNTESTED", "basis": "no test recorded", "task_id": ""}


def record(*, programs: Iterable[str] | None = None,
           limit: int = 4000) -> dict[str, Any]:
    """Upsert workflows from all retained evidence.  Never touches traffic."""
    wanted = {str(name).lower() for name in (programs or []) if str(name).strip()}
    seen: set[str] = set()
    written = 0
    scanned = 0
    skipped = 0
    collection = db.db()[COLLECTION]

    documents: list[dict[str, Any]] = []
    files = _candidate_files(limit=limit)
    scanned = len(files)
    for path in files:
        document = parse_capture(path)
        if not document:
            continue
        if not document.get("identity_match"):
            # An unauthenticated capture of the same page is not an application
            # workflow: it carries a login shell, not account-issued requests.
            skipped += 1
            continue
        documents.append(document)
    for name, importer in IMPORTERS:
        if name == "browser_capture":
            continue
        try:
            produced = importer()  # type: ignore[operator]
        except Exception:
            produced = None
        if not produced:
            continue
        # An importer may return one workflow or a bounded list of them (the
        # live-observation lane emits many surfaces per run).
        if isinstance(produced, dict):
            documents.append(produced)
        elif isinstance(produced, list):
            documents.extend(row for row in produced if isinstance(row, dict))
            scanned += len(produced)

    for document in documents:
        program = (db.resolve_watch_program(document["host"]) or "").strip()
        if not program or (wanted and program.lower() not in wanted):
            skipped += 1
            continue
        document["program"] = program
        if not document.get("principal", {}).get("verified"):
            document["principal"] = _principal(program, document["host"],
                                               document.get("account") or "")
        workflow_id = _workflow_id(
            program, document["host"], document["surface"],
            document.get("account") or "", "SURFACE", document["surface"])
        document["workflow_id"] = workflow_id
        document["updated_at"] = db.iso()
        document["created_at"] = document.get("captured_at") or db.iso()
        document["provenance"] = _provenance(document)
        existing = collection.find_one({"workflow_id": workflow_id}, {"_id": 0})
        if existing:
            document = _merge(existing, document)
        document["missing_evidence"] = _missing_evidence(document)
        dependency = _dependency(document)
        document["dependency"] = dependency
        document["eligible"] = not document["missing_evidence"] and not dependency
        document["selectivity"] = _selectivity(document)
        document["outcome"] = _outcome(document)
        document["parked"] = _parked_state(existing, dependency)
        first_seen = document.pop("first_seen", None)
        collection.update_one(
            {"workflow_id": workflow_id},
            {"$set": document,
             "$setOnInsert": {"first_seen": first_seen or db.iso()}},
            upsert=True)
        seen.add(workflow_id)
        written += 1
    return {"scanned": scanned, "written": written, "skipped": skipped,
            "workflows": sorted(seen)}


def _parked_state(existing: dict[str, Any] | None, dependency: dict[str, Any]) -> dict[str, Any]:
    """Remember *why* a workflow is parked and when that reason last changed.

    Reconsideration is allowed only after the observable dependency changes, so
    an unchanged block cannot generate repeated work.
    """
    if not dependency:
        return {}
    fingerprint = dependency_fingerprint(dependency)
    previous = (existing or {}).get("parked") or {}
    same = str(previous.get("fingerprint") or "") == fingerprint
    return {
        "kind": str(dependency.get("kind") or ""),
        "fingerprint": fingerprint,
        "since": previous.get("since") if same else db.iso(),
        "reason": str(dependency.get("detail") or dependency.get("reason") or ""),
        "state": dependency.get("state"),
        "until": dependency.get("until"),
    }


def dependency_fingerprint(dependency: dict[str, Any]) -> str:
    """Stable identity of the observable values that gate a workflow."""
    values = {
        "kind": str(dependency.get("kind") or ""),
        "state": str(dependency.get("state") or ""),
        "until": str(dependency.get("until") or ""),
    }
    explicit = dependency.get("fingerprint_values")
    if isinstance(explicit, dict):
        values.update({str(key): str(value) for key, value in explicit.items()})
    raw = json.dumps(values, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item).strip()]
    return []


def _merge(existing: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Union two successful observations of the same workflow.

    The same profile page may be captured twice; one capture can contain a
    request whose response arrived after the other capture ended.  Request
    identity is the exact observed method/path, never a generated name.
    """
    requests: dict[tuple[str, str], dict[str, Any]] = {}
    for row in existing.get("requests") or []:
        requests[(row.get("method") or "", row.get("path") or "")] = row
    for row in new.get("requests") or []:
        key = (row.get("method") or "", row.get("path") or "")
        previous = requests.get(key)
        if previous is None or (not previous.get("paired") and row.get("paired")):
            requests[key] = row
    resources: dict[tuple[str, str], dict[str, Any]] = {}
    for row in (existing.get("resources") or []) + (new.get("resources") or []):
        resources[(row.get("kind") or "", row.get("path") or row.get("ref") or "")] = row
    sources = list(dict.fromkeys(
        [*(_as_list(existing.get("source_evidence"))),
         *(_as_list(new.get("source_evidence")))]))
    shaped = {**existing, **new}
    shaped["requests"] = [requests[key] for key in sorted(requests)]
    shaped["resources"] = [resources[key] for key in sorted(resources)]
    shaped["source_evidence"] = [value for value in sources if value]
    stamps = [value for value in (existing.get("captured_at"), new.get("captured_at"),
                                  existing.get("observed_at"), new.get("observed_at"))
              if value]
    shaped["captured_at"] = max(stamps) if stamps else ""
    shaped["created_at"] = existing.get("created_at") or new.get("created_at")
    # Freshness belongs to the *observation*, not to the importer run.  A
    # historical import must never reset or downgrade an already-recorded fresh
    # observation, and re-importing the same unchanged historical artifact must
    # not clone its old timestamp forward as if it were new.
    prior = existing.get("provenance") or {}
    incoming = new.get("provenance") or {}
    prior_fresh_at = str(prior.get("last_fresh_observation_at") or "")
    if prior.get("is_fresh_observation") and not prior_fresh_at:
        prior_fresh_at = str(prior.get("observed_at") or "")
    if incoming.get("is_fresh_observation"):
        shaped["provenance"] = {
            **prior, **incoming,
            "is_fresh_observation": True,
            "historical": False,
            "last_fresh_observation_at": max(
                [value for value in (prior_fresh_at, str(incoming.get("observed_at") or ""))
                 if value]) or "",
        }
    else:
        # Combine as historical only; carry the previous fresh marker forward.
        shaped["provenance"] = {
            **incoming, **prior,
            "is_fresh_observation": bool(prior.get("is_fresh_observation")),
            "historical": not bool(prior.get("is_fresh_observation")),
            "last_fresh_observation_at": prior_fresh_at,
        }
    return shaped


def _missing_evidence(document: dict[str, Any]) -> list[str]:
    """Exact facts a workflow still lacks before it can support a hypothesis."""
    missing: list[str] = []
    if (document.get("importer") or "browser_capture") == "browser_capture" \
            and not document.get("identity_match"):
        missing.append("capture_identity_not_verified")
    if not (document.get("principal") or {}).get("verified"):
        missing.append("principal_not_independently_verified")
    resources = document.get("resources") or []
    # A selector is an *observed* input that selects the object.  It may be
    # declared on the resource (browser capture) or on the workflow request
    # (matrix-style evidence); both are real observations.
    selected = {str(name).lower() for request in document.get("requests") or []
                for name in (request.get("query_inputs") or [])}
    has_control = bool(document.get("processing_control_observed")
                       or (document.get("controls") or []))
    if not resources:
        # An owned object is not mandatory.  An anonymous surface with a
        # measured input differential is a legitimate input-processing
        # workflow; it simply cannot support an ownership-boundary hypothesis.
        if not has_control:
            missing.append("owned_resource_missing")
    else:
        if not any(row.get("owner_fields") or row.get("owner_field")
                   for row in resources):
            missing.append("explicit_owner_field_missing")
        concrete = re.compile(
            r"(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|/\d{3,})(?:/|$)",
            re.I)
        has_selector = any(
            row.get("selector_inputs") or concrete.search(row.get("path") or "")
            for row in resources) or bool(selected)
        if not has_selector:
            missing.append("selector_missing")
    if (str(document.get("kind") or "") == "authorization_role_read"
            and not (document.get("observed_differential") or {}).get(
                "intended_policy_documented")):
        # The exchanges prove the input is processed; they do not prove what
        # the intended cross-user visibility policy is.
        missing.append("intended_access_policy_not_documented")
    return list(dict.fromkeys(missing))


def _accounts(document: dict[str, Any]) -> list[str]:
    """Every principal this workflow depends on, from observed evidence."""
    principal = document.get("principal") or {}
    accounts = [str(value) for value in (principal.get("accounts") or []) if value]
    if accounts:
        return accounts
    raw = str(document.get("account") or "")
    return [part for part in raw.split("+") if part]


def _dependency(document: dict[str, Any]) -> dict[str, Any]:
    from . import coverage, readiness
    program = document.get("program") or ""
    host = document.get("host") or ""
    accounts = _accounts(document)
    blocked = coverage.host_blocked(program, host) if program and host else None
    if blocked:
        until = blocked.get("until")
        until_iso = until.isoformat() if isinstance(until, datetime) else str(until or "")
        return {"kind": "host_cooldown", "until": until_iso,
                "fingerprint_values": {"until": until_iso},
                "detail": DEPENDENCIES["host_cooldown"]}
    states: dict[str, str] = {}
    for account in accounts:
        try:
            states[account] = str(readiness.session_readiness(host, account).get("state") or "")
        except Exception:
            states[account] = ""
    unusable = {account: state for account, state in states.items()
                if state not in {"ACTIVE", "REFRESHABLE"}}
    if unusable:
        # One unusable principal blocks the comparison, not only the whole host.
        return {"kind": "session_unusable",
                "state": ",".join(sorted(set(unusable.values()))),
                "accounts": sorted(unusable),
                "fingerprint_values": {f"state:{account}": state
                                       for account, state in sorted(unusable.items())},
                "detail": DEPENDENCIES["session_unusable"]}
    has_control = bool(document.get("processing_control_observed")
                       or (document.get("controls") or []))
    if not document.get("resources") and not has_control:
        # Without an owned object, the only remaining path is an anonymous
        # input-processing hypothesis, which needs a measured control.  With a
        # control present there is no missing *external* prerequisite.
        return {"kind": "owned_resource_missing",
                "detail": DEPENDENCIES["owned_resource_missing"]}
    if document.get("resources") and not any(
            row.get("owner_fields") or row.get("owner_field")
            for row in document["resources"]):
        return {"kind": "owned_resource_missing",
                "detail": "captured response shape has no explicit owner field"}
    # A role/visibility claim needs a boundary outside the shared account.  One
    # account comparing against its own users proves the input is processed,
    # not that a visibility policy is violated.
    if (str(document.get("kind") or "") == "authorization_role_read"
            and len(set(accounts)) < 2):
        return {"kind": "second_principal_missing",
                "present": sorted(set(accounts)),
                "fingerprint_values": {"principal_count": len(set(accounts))},
                "detail": DEPENDENCIES["second_principal_missing"]}
    return {}


def entry_candidates(program: str | None = None) -> list[dict[str, Any]]:
    """Workflows whose dependency is now clear (cooldown/session changed)."""
    query: dict[str, Any] = {"eligible": True}
    if program:
        query["program"] = program
    rows = []
    for document in db.db()[COLLECTION].find(query, {"_id": 0}):
        if _dependency(document):
            continue
        rows.append(document)
    return rows


def summary(*, program: str | None = None) -> dict[str, Any]:
    query: dict[str, Any] = {}
    if program:
        query["program"] = program
    collection = db.db()[COLLECTION]
    total = collection.count_documents(query)
    resources = collection.count_documents({**query, "resources.0": {"$exists": True}})
    eligible = 0
    dependencies: dict[str, int] = {}
    outcomes: dict[str, int] = {}
    importers: dict[str, int] = {}
    fresh = 0
    for document in collection.find(query, {"_id": 0, "dependency": 1, "eligible": 1,
                                            "outcome": 1, "provenance": 1}):
        dependency = (document.get("dependency") or {}).get("kind") or ""
        if document.get("eligible") and not dependency:
            eligible += 1
        if dependency:
            dependencies[dependency] = dependencies.get(dependency, 0) + 1
        state = str((document.get("outcome") or {}).get("state") or "UNTESTED")
        outcomes[state] = outcomes.get(state, 0) + 1
        provenance = document.get("provenance") or {}
        importer = str(provenance.get("importer") or "browser_capture")
        importers[importer] = importers.get(importer, 0) + 1
        if provenance.get("is_fresh_observation"):
            fresh += 1
    return {"workflows": total, "resource_workflows": resources,
            "eligible": eligible, "dependencies": dependencies,
            "outcomes": outcomes, "importers": importers,
            "fresh_observations": fresh}


def _next_surface(document: dict[str, Any]) -> dict[str, Any] | None:
    """The highest-value app-issued resource request that lacks a 2xx baseline.

    The request must have appeared in the retained evidence.  A path containing
    a template placeholder or a non-resource bootstrap name is never selected.
    """
    for request in document.get("requests") or []:
        path = request.get("path") or ""
        if not path or "{" in path or "%" in path:
            continue
        kind = _resource_kind(path)
        if not kind:
            continue
        status = request.get("response_status")
        if request.get("paired") and isinstance(status, int) and 200 <= status < 300:
            continue
        return {"method": request.get("method") or "GET", "path": path,
                "url": f"https://{document['host']}{path}",
                "resource_kind": kind,
                "query_names": list(request.get("query_names") or []),
                "reason": ("application-issued resource request in a retained "
                           "authenticated capture; no 2xx baseline retained")}
    return None


def ensure_due_observations(limit: int = 1) -> list[dict[str, Any]]:
    """Queue one exact-surface read when a parked workflow's dependency clears.

    This reuses the existing discovery Task contract and Broker/Guard path; it
    does not create a new scheduler, request budget or transport.  A workflow is
    reconsidered only when its recorded dependency fingerprint changes, and a
    workflow whose authoritative outcome is a real negative is not repeated
    without new evidence.
    """
    from . import coverage, readiness, tasks
    created: list[dict[str, Any]] = []
    collection = db.db()[COLLECTION]
    for document in collection.find({}, {"_id": 0}):
        if len(created) >= limit:
            break
        outcome = str((document.get("outcome") or {}).get("state") or "UNTESTED")
        if outcome == "NEGATIVE":
            # A coverage-eligible negative must not be replayed unchanged.
            continue
        dependency = _dependency(document)
        if (dependency or {}).get("kind") in _EXTERNAL_DEPENDENCIES:
            # These are external prerequisites no read can clear.
            continue
        surface = _next_surface(document)
        if not surface:
            # A second principal's capture of the same page may end before the
            # resource response arrives while the first capture contains the
            # application-issued request.  Reuse that exact request for the
            # sibling account; the path is still a real captured route.
            for sibling in collection.find(
                    {"program": document.get("program"), "host": document.get("host"),
                     "surface": document.get("surface"),
                     "workflow_id": {"$ne": document.get("workflow_id")}},
                    {"_id": 0}):
                candidate = _next_surface(sibling)
                if candidate:
                    surface = {**candidate,
                               "borrowed_from": sibling.get("workflow_id")}
                    break
        if not surface:
            continue
        program = document.get("program") or ""
        host = document.get("host") or ""
        account = document.get("account") or ""
        if not program or not host:
            continue
        if coverage.host_blocked(program, host) and not \
                verified_resource_surface(program, host, surface["url"]):
            continue
        if account:
            try:
                state = readiness.session_readiness(host, account).get("state")
            except Exception:
                state = ""
            if state not in {"ACTIVE", "REFRESHABLE"}:
                continue
        prior = db.tasks().find_one({
            "program_name": program, "asset": host,
            "endpoint": surface["url"],
            "metadata.workflow_discovery": True,
            "status": {"$in": ["queued", "assigned", "running"]}})
        if prior:
            continue
        prior = db.tasks().find_one({
            "program_name": program, "asset": host,
            "endpoint": surface["url"],
            "metadata.workflow_discovery": True,
            "created_at": {"$gte": _now() - timedelta(hours=12)}})
        if prior:
            continue
        # A read already attempted at this exact dependency fingerprint is not
        # repeated; the next legitimate attempt happens after the dependency
        # changes again (for example cooldown expiry then resource missing).
        current_fingerprint = dependency_fingerprint(dependency) if dependency else ""
        completed = db.tasks().find_one({
            "program_name": program, "asset": host,
            "endpoint": surface["url"],
            "metadata.workflow_discovery": True,
            "metadata.dependency_fingerprint": current_fingerprint,
            "status": {"$in": ["completed", "needs_review", "failed", "timeout"]}})
        if completed:
            continue
        brief = (
            "WORKFLOW RESOURCE READ - bounded, read-only discovery.\n"
            "This is not a vulnerability test and cannot create a finding.\n"
            f"Program: {program}\nHost: {host}\nAccount: {account or 'anonymous'}\n"
            f"Workflow: {document.get('surface')}\n"
            f"Application-issued request: {surface['method']} {surface['url']}\n"
            f"Resource kind: {surface['resource_kind']}\n"
            f"Evidence: {', '.join(document.get('source_evidence') or [])}\n\n"
            "Read the exact observed method/path once with the existing session. "
            "Do not add parameters, change the path, follow redirects or try a "
            "guessed sibling. Record status, content-type, every object id and any "
            "explicit owner/principal field. If the response is 401/403/404, a "
            "login shell or contains no object, report RESOURCE_NOT_OBSERVED or "
            "BLOCKED_AUTH and STOP. Do not infer ownership from a pseudonymous id.\n"
        )
        task, made = tasks.create(
            program=program, asset=host, endpoint=surface["url"],
            category="WATCH_ENRICHMENT",
            agent_role="WATCH_SECURITY_RESEARCH",
            title=f"Workflow resource: {surface['path']}",
            brief=brief, priority=46, created_by="workflow-discovery",
            parameter="workflow_resource", max_requests=2, timeout_minutes=20,
            auth_required=bool(account), auth_target=host if account else "",
            auth_account=account, authenticated_account=account,
            quality_gate_passed=True,
            quality_gate={"ok": True, "action": "discovery", "missing": [],
                          "category": "WATCH_ENRICHMENT"},
            target_intel={"method": surface["method"], "host": host,
                          "normalized_endpoint": surface["path"],
                          "endpoint": surface["url"],
                          "known_functionality": "application workflow resource"},
            metadata={"workflow_discovery": True, "workflow_id": document.get("workflow_id"),
                      "workflow_surface": document.get("surface"),
                      "resource_kind": surface["resource_kind"],
                      "dependency_fingerprint": current_fingerprint,
                      "auth_account": account, "auth_origin": host})
        if made:
            created.append({"task_id": task.get("task_id"), "program": program,
                            "host": host, "endpoint": surface["url"],
                            "account": account})
            collection.update_one(
                {"workflow_id": document.get("workflow_id")},
                {"$set": {"last_read_at": db.iso(),
                          "last_read_fingerprint": current_fingerprint,
                          "last_read_task_id": task.get("task_id")}})
    return created


def verified_resource_surface(program: str, host: str, url: str) -> bool:
    from . import intel
    return intel.verified_path_survives_host_cooldown(program, host, url)


_WORKFLOW_CATEGORY: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"role|permission", re.I), "WATCH_IDOR_BAC"),
    (re.compile(r"payment|card|address|order|invoice|quote|subscription|"
                r"certificate|account|user", re.I), "WATCH_IDOR_BAC"),
)


def _workflow_category(document: dict[str, Any]) -> str:
    """The specialist class the observed surface actually supports."""
    if str(document.get("kind") or "") in {"public_form"}:
        return "WATCH_INJECTION"
    kinds = {str(row.get("kind") or "") for row in document.get("resources") or []}
    for pattern, category in _WORKFLOW_CATEGORY:
        if any(pattern.search(kind) for kind in kinds):
            return category
    # An anonymous surface with a measured input differential supports an
    # input-processing hypothesis; it simply cannot support an ownership claim.
    if (document.get("controls") or document.get("processing_control_observed")) \
            and not (document.get("principal") or {}).get("authenticated"):
        return "WATCH_INJECTION"
    return ""


# A control that only proves the response changed is usually reflection or
# input rejection, not application processing.  For an input-processing
# hypothesis the observed differential must change *application data*: a
# different object/record or a numerically equivalent result.
_SEMANTIC_CONTROL_EFFECTS = {"distinct_application_object", "numeric_equivalence"}


def _control_for(document: dict[str, Any], selector: str) -> dict[str, Any] | None:
    """The strongest *semantic* control on this surface for the selected input.

    A reflected marker or a generic error page is deliberately excluded: those
    are the exact "response-size change" signals that must not become a quote
    probe.  Only a measured change in application data counts.
    """
    controls = [row for row in (document.get("controls") or [])
                if isinstance(row, dict)
                and str(row.get("semantic_effect") or "") in _SEMANTIC_CONTROL_EFFECTS]
    if not controls:
        return None
    exact = [row for row in controls
             if str(row.get("parameter") or "").lower() == selector.lower()]
    pool = exact or controls
    return max(pool, key=lambda row: (
        1 if row.get("semantic_effect") == "distinct_application_object" else 0,
        1 if row.get("response_changed") else 0))


def _real_intel(document: dict[str, Any]) -> dict[str, Any]:
    """The genuine Target Intel record backing this workflow, if one exists.

    The gate must evaluate real observed facts (verification level, evidence
    path, observed inputs).  A synthesized shell would fail its own gate and
    turn a qualified hypothesis into pointless discovery.
    """
    program = str(document.get("program") or "")
    host = str(document.get("host") or "")
    path = str((document.get("requests") or [{}])[0].get("path") or "")
    if not program or not host or not path:
        return {}
    record = db.target_intel().find_one(
        {"program": program, "host": host,
         "normalized_endpoint": coverage_path(path)}, {"_id": 0})
    return record or {}


def hypothesis_item(document: dict[str, Any]) -> dict[str, Any] | None:
    """A specialist item built strictly from this workflow's observed facts.

    No route, parameter or object id is invented: the endpoint and input come
    from the retained request list.  Whether it is *releasable* is decided
    downstream by the existing quality gate and discrimination contract.
    """
    category = _workflow_category(document)
    if not category:
        return None
    requests = [row for row in document.get("requests") or []
                if str(row.get("method") or "GET").upper() == "GET"
                and row.get("path") and "{" not in str(row.get("path"))]
    if not requests:
        return None
    resources = document.get("resources") or []
    selector = next((name for request in requests
                     for name in (request.get("query_inputs") or [])
                     if str(name).strip()), "")
    if not selector and resources:
        selector = next((name for row in resources
                         for name in (row.get("selector_inputs") or [])
                         if str(name).strip()), "")
    host = document.get("host") or ""
    request = requests[0]
    endpoint = (str(document.get("surface") or "") if str(document.get("surface") or "").startswith("http")
                else f"https://{host}{request['path']}")
    # A retained observation's URL may already contain a prior probe value.  The
    # specialist must start from the benign observed baseline, so rebuild the
    # query from the observed parameter names and the control's baseline value.
    baseline_endpoint = endpoint
    if control := _control_for(document, selector) if not resources else None:
        baseline_value = str(control.get("baseline_value") or "").strip()
        if baseline_value and selector:
            parsed = urlparse(endpoint)
            query = [(name, value) for name, value in
                     parse_qsl(parsed.query, keep_blank_values=True)
                     if name.lower() != selector.lower()]
            query.append((selector, baseline_value))
            baseline_endpoint = parsed._replace(
                query="&".join(f"{name}={value}" for name, value in query)).geturl()
    endpoint = baseline_endpoint
    accounts = _accounts(document)
    two_principal = len(accounts) >= 2 and bool(resources)
    boundary = str(document.get("security_boundary") or "")
    if not boundary and resources:
        boundary = f"owner boundary for {resources[0].get('kind')}"
    prior = str(document.get("prior_outcome") or "").upper()
    control = _control_for(document, selector) if not resources else None
    if not resources and not control:
        # No owned object and no *semantic* control: there is no measured
        # processing signal, so nothing here justifies a specialist test.  An
        # ownership item must never be fabricated for an anonymous surface.
        return None
    if control:
        # Anonymous input-processing workflow.  The hypothesis is that the
        # observed input reaches an interpreter/sink unsafely; the measured
        # control is the evidence that it reaches processing at all, so this is
        # a real test rather than a generic quote probe on a 200.
        item = {
            "program_name": document.get("program") or "",
            "subdomain": host, "asset": host,
            "path": request["path"], "endpoint": endpoint,
            "category": "WATCH_INJECTION",
            "priority": max(45, int((document.get("selectivity") or {}).get("score") or 0)),
            "requires_auth": False, "auth_account": "", "owner_account": "",
            "auth_level": "anonymous",
            "security_boundary": boundary or "anonymous input processing",
            "resource_ready": False,
            "test_parameter": str(control.get("parameter") or selector),
            "test_method": str(control.get("method") or request.get("method") or "GET").upper(),
            "test_location": str(control.get("location") or "query"),
            "test_behavior": "injection_quote",
            "control_evidence": control,
            "params": [str(control.get("parameter") or selector)],
            "body_params": [],
            "tech": [],
            "evidence": list(control.get("evidence") or [])[:4],
            "workflow_id": document.get("workflow_id"),
            "vulnerability_hypothesis": (
                f"The observed {control.get('parameter')} input at {endpoint} "
                f"demonstrably changes the application response "
                f"({control.get('semantic_effect')}), so it reaches processing; "
                f"it may reach an interpreter or template without context-safe "
                f"validation."),
            "attack_preconditions": (
                "The selected input is already measured to reach application "
                "processing in a retained baseline/control exchange; no "
                "authentication, write or data extraction is required."),
            "proposed_safe_test": (
                "Replay the recorded baseline exactly, then change only the "
                "selected observed input to one context-appropriate quoting "
                "probe; stop after one probe and one repeat."),
            "expected_secure_behavior": (
                "Input is treated as data: no interpreter error, evaluation, "
                "unauthorized result or material timing differential occurs."),
            "baseline_plan": (
                "Reuse the retained baseline and benign control that established "
                f"processing ({control.get('behavior')}); do not re-establish it."),
            "validation_criteria": (
                "CONFIRMED only with a stable, repeatable interpreter "
                "differential; a single random error is INCONCLUSIVE."),
            "max_requests": 3,
            "budget": {"max_requests": 3, "timeout_minutes": 20},
            "metadata": {"workflow_id": document.get("workflow_id"),
                         "workflow_surface": document.get("surface"),
                         "workflow_prior_outcome": prior,
                         "workflow_stage": "SECURITY_HYPOTHESIS",
                         "control_parameter": str(control.get("parameter") or "")},
            "intel": {
                "program": document.get("program"), "host": host,
                "normalized_endpoint": request["path"], "endpoint": endpoint,
                "method": str(request.get("method") or "GET").upper(),
                "observation_level": "http_verified",
                "observed_status": (document.get("responses") or [{}])[0].get("status"),
                "observed_parameters": [str(control.get("parameter") or selector)],
                "observed_request_parameters": [str(control.get("parameter") or selector)],
                "authentication_required": False,
                "known_functionality": str(document.get("known_functionality")
                                           or "anonymous input-processing surface"),
                "confidence_score": 0.9,
                "input_behavior_evidence": [{
                    "parameter": control.get("parameter"),
                    "location": control.get("location"),
                    "method": control.get("method"),
                    "behavior": control.get("behavior"),
                    "semantic_effect": control.get("semantic_effect"),
                    "input_behavior_observed": True,
                    "response_changed": bool(control.get("response_changed")),
                    "evidence": list(control.get("evidence") or []),
                }],
            },
        }
        # Prefer the genuine Target Intel record; only fall back to the observed
        # workflow facts when the record is genuinely absent.  ``_observed_intel``
        # is the field ``intel.from_endpoint`` merges into the rebuilt record
        # inside ``capacity.create_item`` — without it the gate would evaluate a
        # fresh, unverified shell and refuse a fully evidenced surface.
        real = _real_intel(document)
        if real:
            merged = dict(real)
            merged["input_behavior_evidence"] = (
                list(real.get("input_behavior_evidence") or [])
                or item["intel"]["input_behavior_evidence"])
            item["intel"] = merged
            item["_observed_intel"] = merged
            item["test_request_provenance"] = real.get("request_provenance") or {}
        else:
            item["_observed_intel"] = item["intel"]
        return item
    return {
        "program_name": document.get("program") or "",
        "subdomain": host,
        "asset": host,
        "path": request["path"],
        "endpoint": endpoint,
        "category": category,
        "priority": max(45, int((document.get("selectivity") or {}).get("score") or 0)),
        "requires_auth": bool(accounts),
        "auth_account": accounts[0] if accounts else "",
        "owner_account": accounts[1] if two_principal else "",
        "auth_level": "two_principal" if two_principal else "single_principal",
        "security_boundary": boundary,
        "resource_ready": bool(resources),
        "test_parameter": selector,
        "test_method": str(request.get("method") or "GET").upper(),
        "test_location": "query",
        "workflow_id": document.get("workflow_id"),
        "vulnerability_hypothesis": (
            f"The {selector or 'object'} input at {endpoint} may be authorized by "
            f"identifier/role assignment only, allowing one principal to read a "
            f"controlled object or role object it does not own."),
        "attack_preconditions": (
            f"Two independent in-scope principals with usable sessions; a "
            f"controlled object owned by the other account. Observed principals: "
            f"{', '.join(accounts) or 'none'}."),
        "proposed_safe_test": (
            "Read the owner's object as the owner (positive control), then repeat "
            "the identical read as the other account; stop after one comparison "
            "and do not write or enumerate."),
        "expected_secure_behavior": (
            "The other account receives a consistent 403/404 or an equivalent "
            "response with no object data or sensitive fields."),
        "baseline_plan": (
            "Record the owner's successful read as the positive control, then "
            "record the same request as the negative control."),
        "validation_criteria": (
            "CONFIRMED only when the other account receives the same object "
            "identity and sensitive fields; a 403 is a tested negative."),
        "max_requests": 4,
        "budget": {"max_requests": 4,
                   "timeout_minutes": 20},
        "metadata": {"workflow_id": document.get("workflow_id"),
                     "workflow_surface": document.get("surface"),
                     "workflow_prior_outcome": prior},
        "intel": {
            "program": document.get("program"),
            "host": host,
            "normalized_endpoint": request["path"],
            "endpoint": endpoint,
            "method": str(request.get("method") or "GET").upper(),
            "observation_level": "http_verified",
            "observed_status": (document.get("responses") or [{}])[0].get("status"),
            "observed_parameters": [selector] if selector else [],
            "observed_request_parameters": [selector] if selector else [],
            "authentication_required": bool(accounts),
            "known_functionality": str(
                (resources[0].get("kind") if resources else document.get("kind"))
                or "application workflow"),
            "confidence_score": 0.9,
        },
    }


def _exhausted(document: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    """Reuse the scheduler's execution-dedup decision for a workflow item.

    The workflow lane calls ``capacity.create_item`` directly, which does not
    apply execution history.  Without this guard a workflow would replay an
    already-exhausted hypothesis (the wienatshop surface has two INCONCLUSIVE
    attempts) or re-run a coverage-eligible negative.  Reuse the same decision
    the capacity ranking uses so both lanes agree.
    """
    from . import scoring
    program = str(document.get("program") or "")
    host = str(document.get("host") or "")
    path = coverage_path(item.get("path") or "/")
    if not program or not host:
        return {"blocked_automatic": False, "reason": "none"}
    _keys, _paths, prior = scoring._existing_task_index(program)
    rows = prior.get((host, path, str(item.get("category") or "")), [])
    parameter = str(item.get("test_parameter") or "").lower()
    if parameter:
        # Scope to this exact input.  If nothing matches the input, do NOT fall
        # back to every row on the path: a different parameter's history cannot
        # evidence this hypothesis, and a fallback would either block unrelated
        # work or, worse, let an exhausted sibling be treated as clean.
        rows = [row for row in rows
                if scoring._prior_matches_parameter(row, parameter)
                and scoring._prior_matches_behavior(
                    row, str(item.get("test_behavior") or ""))
                and scoring._prior_matches_scope(
                    row, scoring._input_scope(item, parameter))]
    return scoring.execution_dedup_decision(rows, item)


def coverage_path(path: str) -> str:
    from . import coverage
    return coverage.normalize_path(path or "/")


def ensure_eligible_hypotheses(limit: int = 1) -> list[dict[str, Any]]:
    """Let a genuinely eligible workflow reach its specialist automatically.

    "Eligible" is the workflow ledger's own definition: every evidence gap is
    closed and no external dependency remains.  The item still passes through
    the existing quality gate, discrimination contract and execution dedup, so
    an ineligible or exhausted surface is not manufactured into a test.  This
    creates no new scheduler.
    """
    from . import capacity
    created: list[dict[str, Any]] = []
    for document in entry_candidates():
        if len(created) >= limit:
            break
        if str((document.get("outcome") or {}).get("state") or "") == "NEGATIVE":
            continue
        item = hypothesis_item(document)
        if not item:
            continue
        # Do not repeat an exhausted hypothesis without materially new evidence.
        # This is the same rule the capacity ranking applies; the workflow lane
        # must not be a bypass around it.
        dedup = _exhausted(document, item)
        if dedup.get("blocked_automatic"):
            db.application_workflows().update_one(
                {"workflow_id": document.get("workflow_id")},
                {"$set": {"hypothesis_blocked": {
                    "at": db.iso(), "reason": dedup.get("reason"),
                    "task_ids": list(dedup.get("task_ids") or []),
                    "re_evaluation": dedup.get("re_evaluation"),
                    "new_evidence": bool(dedup.get("new_evidence")),
                }}})
            continue
        # One hypothesis task per workflow revision; a new dependency fingerprint
        # or a new observed input value is the only reason to look again.
        revision = hashlib.sha256(json.dumps(
            {"workflow_id": document.get("workflow_id"),
             "inputs": [request.get("query_inputs") for request in
                        document.get("requests") or []],
             "resources": [row.get("ref") for row in document.get("resources") or []]},
            sort_keys=True, default=str).encode()).hexdigest()[:16]
        prior = db.tasks().find_one({
            "metadata.workflow_id": document.get("workflow_id"),
            "metadata.workflow_revision": revision,
            "test_mode": {"$ne": True}}, {"_id": 0, "task_id": 1})
        if prior:
            continue
        item["metadata"]["workflow_revision"] = revision
        result = capacity.create_item(item, actor="workflow-discovery",
                                      verify_session=False)
        if result.get("ok"):
            created.append({"task_id": result.get("task_id"),
                            "workflow_id": document.get("workflow_id"),
                            "program": document.get("program")})
            db.application_workflows().update_one(
                {"workflow_id": document.get("workflow_id")},
                {"$set": {"hypothesis_task_id": result.get("task_id"),
                          "hypothesis_revision": revision,
                          "hypothesis_at": db.iso()}})
        elif result.get("discovery_task_id"):
            created.append({"task_id": result.get("discovery_task_id"),
                            "workflow_id": document.get("workflow_id"),
                            "program": document.get("program"),
                            "discovery": True,
                            "reason": result.get("reason")})
        else:
            db.event("", "workflow_hypothesis_deferred",
                     {"workflow_id": document.get("workflow_id"),
                      "reason": result.get("reason"),
                      "missing": result.get("missing") or []},
                     actor="workflow-discovery")
    return created


def quality_report(*, since_hours: int = 24) -> dict[str, Any]:
    """Measured workflow→hypothesis→test funnel.  Read-only.

    Counts only facts already stored by the native Task/Delivery/Guard/Validator
    path.  A workflow count is not a test; the funnel stops at real evidence.
    """
    collection = db.db()[COLLECTION]
    documents = list(collection.find({}, {"_id": 0}))
    usable = [row for row in documents
              if row.get("eligible")
              or (row.get("provenance") or {}).get("importer") and
              (row.get("dependency") or {}).get("kind") not in
              {"host_cooldown", "session_unusable", "second_principal_missing"}]
    workflow_ids = {row.get("workflow_id") for row in documents}
    # A workflow's own document names the tasks that produced it; older tasks
    # predate the metadata link, and an untracked task must not disappear from
    # the funnel merely because the ledger field was added later.
    linked_ids = {str(task_id) for row in documents
                  for task_id in (row.get("task_ids") or []) if task_id}
    test_ids = {str((row.get("test") or {}).get("task_id"))
                for row in documents if (row.get("test") or {}).get("task_id")}
    query = {"$or": [
        {"metadata.workflow_id": {"$in": sorted(workflow_ids)}},
        {"task_id": {"$in": sorted(linked_ids | test_ids)}},
    ]}
    workflow_tasks = list(db.tasks().find(query, {
        "_id": 0, "task_id": 1, "category": 1, "status": 1,
        "evidence_criterion": 1, "result.conclusion": 1,
        "result.test_validity": 1, "result.coverage_eligible": 1,
        "result.security_behavior_reached": 1, "metadata.workflow_discovery": 1}))
    specialist = [row for row in workflow_tasks
                  if not (row.get("metadata") or {}).get("workflow_discovery")]
    reached = sum(1 for row in specialist
                  if ((row.get("result") or {}).get("test_validity") or {}).get(
                      "security_behavior_reached"))
    sufficient = sum(1 for row in specialist
                     if ((row.get("result") or {}).get("test_validity") or {}).get(
                         "hypothesis_evaluated"))
    negatives = sum(1 for row in specialist
                    if ((row.get("result") or {}).get("test_validity") or {}).get(
                        "status") == "VALID_NEGATIVE")
    confirmed = [row for row in db.findings().find(
        {"state": "CONFIRMED", "test_mode": {"$ne": True}},
        {"_id": 0, "task_id": 1})]
    confirmed_workflow_ids = {str(row.get("task_id")) for row in confirmed}
    return {
        "at": db.iso(),
        "since_hours": since_hours,
        "workflows_total": len(documents),
        "workflows_usable_by_engine": len(usable),
        "workflows_by_importer": summary().get("importers", {}),
        "workflows_by_outcome": summary().get("outcomes", {}),
        "fresh_observation_workflows": summary().get("fresh_observations", 0),
        "workflow_linked_tasks": sorted(linked_ids | test_ids),
        "specialist_investigations": len(specialist),
        "security_behavior_reached": reached,
        "tests_with_sufficient_evidence": sufficient,
        "valid_negatives": negatives,
        "independently_confirmed_findings": len(confirmed_workflow_ids & (
            linked_ids | test_ids)),
        "program_wide_confirmed_findings": len(confirmed),
        "discovery_reads": sum(1 for row in workflow_tasks
                               if (row.get("metadata") or {}).get("workflow_discovery")),
    }


def tick(*, dry_run: bool = False, force: bool = False) -> dict[str, Any]:
    """Record evidence and report the exact dependency for every parked workflow.

    This is intentionally not a new scheduler.  It runs inside the existing
    three-minute tick and only records evidence.  Task creation stays in the
    existing exact-surface selector so Broker/Guard/scope/budget controls are
    unchanged.
    """
    previous = db.get_state("workflows_tick", {}) or {}
    if not force and not dry_run:
        stamp = _naive(previous.get("at"))
        try:
            interval = max(1, config.get_int("BUGHUNT_WORKFLOW_SCAN_HOURS", 1))
        except (TypeError, ValueError):
            interval = 1
        if stamp and _now() - stamp < timedelta(hours=interval):
            return {**previous, "skipped": "scan_interval"}
    recorded = record()
    state = summary()
    state["recorded"] = recorded
    state["at"] = db.iso()
    due = entry_candidates()
    state["due"] = [{"workflow_id": row["workflow_id"],
                     "program": row["program"], "host": row["host"],
                     "surface": row["surface"]} for row in due[:10]]
    state["dry_run"] = bool(dry_run)
    state["created"] = [] if dry_run else ensure_due_observations(limit=1)
    state["hypotheses"] = [] if dry_run else ensure_eligible_hypotheses(limit=1)
    try:
        db.set_state("workflows_tick", state)
    except Exception:
        pass
    return state
