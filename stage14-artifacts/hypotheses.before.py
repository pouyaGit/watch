"""Structured security hypotheses used by the Watch hunting queue.

The queue is intentionally conservative: reconnaissance may suggest a target,
but a specialist is not dispatched until the target has a concrete, safe test
and an observable secure expectation.  This module is deterministic so the
same Watch endpoint produces the same starting hypothesis without asking an
LLM to invent payloads.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable
from urllib.parse import urlparse


SECURITY_ROLES = {
    "WATCH_XSS", "WATCH_SSRF", "WATCH_INJECTION", "WATCH_MASS_ASSIGNMENT",
    "WATCH_FILE_UPLOAD", "WATCH_AUTH_SESSION", "WATCH_IDOR_BAC",
    "WATCH_BUSINESS_LOGIC",
}

AUTH_ROLES = {
    "WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT", "WATCH_FILE_UPLOAD",
    "WATCH_AUTH_SESSION", "WATCH_BUSINESS_LOGIC",
}

HYPOTHESIS_KEYS = (
    "vulnerability_hypothesis", "attack_preconditions",
    "proposed_safe_test", "expected_secure_behavior",
)


def candidate_id(item: dict[str, Any]) -> str:
    """Return a stable identity for one evidence-backed hypothesis surface.

    Values are deliberately excluded: changing ``?url=a`` to ``?url=b`` must
    not manufacture a new candidate.  Distinct observed inputs or HTTP methods
    remain visible for review, but execution dedup still decides whether they
    may run.
    """
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    endpoint = str(item.get("endpoint") or item.get("path") or "/")
    parsed = urlparse(endpoint if "://" in endpoint else f"https://candidate.invalid{endpoint}")
    path = str(item.get("normalized_path") or intel.get("normalized_endpoint") or
               parsed.path or "/").lower().rstrip("/") or "/"
    query_inputs = sorted({str(value).strip().lower() for value in
                           (item.get("params") or intel.get("observed_parameters") or [])
                           if str(value).strip()})
    body_inputs = sorted({str(value).strip().lower() for value in
                          (item.get("body_params") or []) if str(value).strip()})
    methods = item.get("methods") or intel.get("methods") or [intel.get("method") or "GET"]
    if isinstance(methods, str):
        methods = [methods]
    identity = {
        "program": str(item.get("program_name") or intel.get("program") or "").lower(),
        "host": str(item.get("subdomain") or item.get("asset") or
                    intel.get("host") or parsed.hostname or "").lower(),
        "path": path,
        "category": str(item.get("category") or item.get("agent_role") or "").upper(),
        "methods": sorted({str(value).upper() for value in methods if value}),
        "query_inputs": query_inputs,
        "body_inputs": body_inputs,
    }
    # A parameter-level hypothesis is independent from another parameter on
    # the same path/category. Values are still excluded, so a random payload
    # does not create a new identity.
    test_parameter = str(item.get("test_parameter") or "").strip().lower()
    if test_parameter:
        identity["test_parameter"] = test_parameter
    if item.get("test_location"):
        identity["test_location"] = str(item["test_location"]).lower()
    test_behavior = str(item.get("test_behavior") or "").strip().lower()
    if test_behavior:
        identity["test_behavior"] = test_behavior
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "C-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def evidence_fingerprint(item: dict[str, Any]) -> str:
    """Identify the observation used to make the current gate decision."""
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else item
    evidence = {
        "candidate_id": candidate_id(item),
        "observation_level": intel.get("observation_level"),
        "last_observed": str(intel.get("last_observed") or ""),
        "status": intel.get("observed_status"),
        "final_status": intel.get("final_status"),
        "endpoint_valid": intel.get("endpoint_valid"),
        "waf_blocked": intel.get("waf_blocked"),
        "functionality": intel.get("known_functionality"),
        "parameters": sorted(str(value).lower() for value in
                             (intel.get("observed_parameters") or [])),
        "evidence_path": str(intel.get("evidence_path") or ""),
        "supporting_evidence": sorted(str(value) for value in
                                      (intel.get("supporting_evidence") or [])),
    }
    raw = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _text(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        return "; ".join(str(item).strip() for item in value if str(item).strip())
    if isinstance(value, dict):
        return str(value.get("text") or value.get("description") or "").strip()
    return str(value or "").strip()


def _first(values: Iterable[str]) -> str:
    return next((str(value).strip() for value in values if str(value).strip()), "")


def _build_base(*, category: str, endpoint: str, path: str = "", params: list[str] | None = None,
                body_params: list[str] | None = None, requires_auth: bool = False,
                account: str = "", owner_account: str = "") -> dict[str, str]:
    """Build a context-specific hypothesis and a non-destructive first test."""
    role = (category or "").upper()
    endpoint = endpoint or path or "/"
    fields = [str(item) for item in (params or []) + (body_params or []) if item]
    field = _first(fields) or "the observed input"
    auth = (f"using authenticated account {account}" if account else
            "using the configured authenticated account" if requires_auth else
            "without authentication first")

    if role == "WATCH_IDOR_BAC":
        return {
            "vulnerability_hypothesis":
                f"The {field} object reference at {endpoint} may be authorized by identifier "
                "only, allowing a principal to read a controlled object owned by another "
                "account or tenant.",
            "attack_preconditions":
                f"Two independent in-scope accounts are active; an object owned by the "
                f"control account is available; {auth}.",
            "proposed_safe_test":
                "GET the owner object's read endpoint as the owner (positive control), then "
                "repeat the identical read as the other account. Compare status, response "
                "schema, object identity and sensitive fields; do not write or enumerate.",
            "expected_secure_behavior":
                "The owner receives its object; the other account receives a consistent 403/404 "
                "or an equivalent response with no object data or sensitive fields.",
        }
    if role == "WATCH_BUSINESS_LOGIC":
        return {
            "vulnerability_hypothesis":
                f"The workflow at {endpoint} may accept a state transition or business value "
                f"without enforcing the preceding state, ownership or role invariant ({field}).",
            "attack_preconditions":
                f"A reversible workflow and a test-owned object exist; {auth}; no real payment "
                "or irreversible action is needed.",
            "proposed_safe_test":
                "Record the read-only baseline, replay one allowed step out of order or with "
                "one boundary value, then read the object back and restore it if changed.",
            "expected_secure_behavior":
                "The server rejects the invalid transition/value, performs no side effect, and "
                "keeps the workflow state unchanged.",
        }
    if role == "WATCH_MASS_ASSIGNMENT":
        return {
            "vulnerability_hypothesis":
                f"The create/update endpoint {endpoint} may bind a sensitive property such as "
                f"{field} from an untrusted request body.",
            "attack_preconditions":
                f"An authenticated account owns a disposable test object; {auth}; the endpoint "
                "supports a reversible update.",
            "proposed_safe_test":
                "Send one extra sensitive field on the owner's disposable object, read it back, "
                "and restore the original value; never target another user's object.",
            "expected_secure_behavior":
                "The sensitive field is ignored or rejected server-side and the persisted object "
                "and effective permissions remain unchanged.",
        }
    if role == "WATCH_FILE_UPLOAD":
        return {
            "vulnerability_hypothesis":
                f"The upload or file retrieval flow at {endpoint} may trust filename/content "
                f"metadata ({field}), exposing an uploaded file to an unintended principal or "
                "content type.",
            "attack_preconditions":
                f"An authenticated account can use a disposable upload location; {auth}; a tiny "
                "harmless marker file is sufficient.",
            "proposed_safe_test":
                "Upload one tiny text/HTML marker with a controlled name, fetch the returned URL "
                "as the owner and without authentication where allowed, then delete it.",
            "expected_secure_behavior":
                "Only the owner can retrieve the marker, the content type is safe, and no server "
                "execution or path traversal occurs.",
        }
    if role == "WATCH_AUTH_SESSION":
        return {
            "vulnerability_hypothesis":
                f"The authentication/session flow at {endpoint} may accept an invalid state, "
                f"token or session transition ({field}).",
            "attack_preconditions":
                "A valid existing session and a read-only check endpoint are available; no brute "
                "force, MFA bypass or credential guessing is required.",
            "proposed_safe_test":
                "Repeat the documented read-only session check and compare authenticated and "
                "logged-out controls without changing credentials or account state.",
            "expected_secure_behavior":
                "Only the valid session is accepted; invalid, expired or mismatched state is "
                "rejected without exposing account data.",
        }
    if role == "WATCH_SSRF":
        return {
            "vulnerability_hypothesis":
                f"The URL-bearing feature at {endpoint} may make a server-side request to an "
                f"attacker-controlled destination ({field}) instead of enforcing an allow-list.",
            "attack_preconditions":
                "A callback host controlled by the program owner is available; no internal, loopback, "
                "metadata or third-party destination is needed.",
            "proposed_safe_test":
                "Submit one unique callback URL to the suspected fetcher and correlate a single "
                "DNS/HTTP hit; distinguish server fetch from a client-side redirect.",
            "expected_secure_behavior":
                "The server rejects non-allow-listed destinations or makes no server-side request; "
                "a browser-only redirect is not treated as SSRF.",
        }
    if role == "WATCH_INJECTION":
        return {
            "vulnerability_hypothesis":
                f"The query/template/command-like input {field} at {endpoint} may reach an "
                "interpreter without context-safe validation.",
            "attack_preconditions":
                "The endpoint accepts a controlled input and a baseline response can be compared; "
                "no data extraction or write is necessary.",
            "proposed_safe_test":
                "Compare one harmless baseline with one context-appropriate boolean, quoting or "
                "arithmetic probe and record status/body/timing; stop after a stable differential.",
            "expected_secure_behavior":
                "Input is treated as data: no interpreter error, evaluation, unauthorized result or "
                "material timing differential occurs.",
        }
    # XSS is the default only when the scorer selected it explicitly.
    return {
        "vulnerability_hypothesis":
            f"The input {field} at {endpoint} may be reflected into HTML/DOM without the "
            "context-appropriate encoding needed to prevent script execution.",
        "attack_preconditions":
            "The parameter is reflected in a real HTML/JSON/DOM context; a harmless unique marker "
            "can be used and no real cookie or user data is needed.",
        "proposed_safe_test":
            "Send a unique harmless marker, locate its reflection context, then use the smallest "
            "context-safe browser proof; do not use callbacks or cookie theft.",
        "expected_secure_behavior":
            "The marker is absent or correctly encoded and no script executes in the target origin.",
    }


BASELINE_PLANS = {
    "WATCH_IDOR_BAC":
        "Record the owner's successful read of a test-owned object as the positive control; "
        "record the same URL as the other account as the negative control.",
    "WATCH_BUSINESS_LOGIC":
        "Record the normal workflow state and one allowed transition before changing any value.",
    "WATCH_MASS_ASSIGNMENT":
        "Read the owner's disposable object, record its allowed fields, then send one extra field.",
    "WATCH_FILE_UPLOAD":
        "Record the authenticated owner's upload page and a normal retrieval of a harmless file.",
    "WATCH_AUTH_SESSION":
        "Record an authenticated read and a logged-out read of the same check endpoint.",
    "WATCH_SSRF":
        "Record the unmodified request and response before submitting one controlled callback URL.",
    "WATCH_INJECTION":
        "Record the baseline response for the same parameter with a harmless value.",
    "WATCH_XSS":
        "Record the response with a harmless unique marker and locate its exact reflection context.",
}

VALIDATION_CRITERIA = {
    "WATCH_IDOR_BAC":
        "CONFIRMED only when the other account receives the same controlled object identity "
        "and sensitive fields; a 403 alone is TESTED_NEGATIVE, and a 404/redirect to a generic "
        "error is INCONCLUSIVE or ENDPOINT_NOT_FOUND.",
    "WATCH_BUSINESS_LOGIC":
        "CONFIRMED only when an invalid state transition or value is accepted with a real, "
        "reversible side effect; otherwise TESTED_NEGATIVE.",
    "WATCH_MASS_ASSIGNMENT":
        "CONFIRMED only when the extra property is persisted and changes effective behavior; "
        "a reflected field without persistence is TESTED_NEGATIVE.",
    "WATCH_FILE_UPLOAD":
        "CONFIRMED only when the stored file is retrievable by an unintended principal, "
        "executes, or escapes the intended path/type restrictions.",
    "WATCH_AUTH_SESSION":
        "CONFIRMED only when an invalid/expired/mismatched session is accepted with account data; "
        "a normal login redirect is TESTED_NEGATIVE.",
    "WATCH_SSRF":
        "CONFIRMED only with a server-side callback hit; a client-side redirect or browser "
        "navigation is TESTED_NEGATIVE, not SSRF.",
    "WATCH_INJECTION":
        "CONFIRMED only with a stable, repeatable interpreter differential; a single random "
        "error or timing spike is INCONCLUSIVE.",
    "WATCH_XSS":
        "CONFIRMED only when the marker executes in the target origin or reaches an executable "
        "sink without correct encoding; raw reflection without execution is a candidate at most.",
}

QUALITY_CHECKLISTS = {
    "WATCH_XSS": [
        "Identify a real observed input and request path.",
        "Record the baseline response and the unique marker.",
        "Determine the reflection/DOM context and sink.",
        "Check encoding and browser execution; record HTTP/browser evidence.",
    ],
    "WATCH_IDOR_BAC": [
        "Prove object ownership with a positive control.",
        "Use two independent sessions and a test-owned object.",
        "Compare object identity and sensitive fields, not just status.",
        "Distinguish 403 WAF/authorization from a real cross-account read.",
    ],
    "WATCH_MASS_ASSIGNMENT": [
        "Read the real object schema and allowed editable fields.",
        "Send one extra sensitive field on a disposable object.",
        "Read it back and verify persistence/effective permission change.",
        "Restore the original value; do not touch another user's object.",
    ],
    "WATCH_BUSINESS_LOGIC": [
        "Identify the real workflow and state transitions.",
        "Record the expected business invariant and baseline state.",
        "Test one controlled out-of-order/boundary transition.",
        "Verify a real reversible side effect; otherwise mark negative.",
    ],
    "WATCH_INJECTION": [
        "Confirm the input reaches server-side processing.",
        "Record a stable baseline response.",
        "Use one minimal boolean/quoting/arithmetic probe.",
        "Require a repeatable differential; discard one-off false positives.",
    ],
    "WATCH_SSRF": [
        "Confirm a server-side fetch/URL-handling feature exists.",
        "Record the unmodified request and response.",
        "Use one controlled callback host and correlate a single hit.",
        "Separate client-side redirect/navigation from server fetch.",
    ],
    "WATCH_FILE_UPLOAD": [
        "Confirm a real upload endpoint and storage/retrieval location.",
        "Record validation rules and normal behavior.",
        "Upload one harmless marker with a controlled name.",
        "Verify retrieval, content type, path and authorization; delete it.",
    ],
    "WATCH_AUTH_SESSION": [
        "Record authenticated and logged-out controls.",
        "Test one invalid/expired/mismatched state only.",
        "Never brute force, spray or bypass MFA.",
        "Confirm only with account-data exposure or a real transition violation.",
    ],
    "WATCH_VALIDATOR": [
        "Independently inspect the evidence files and raw request/response.",
        "Check reproducibility with the least intrusive method.",
        "Analyze security impact and false-positive causes.",
        "Classify CONFIRMED / REJECTED / NEEDS_REVIEW with a rationale.",
    ],
}


def build(*, category: str, endpoint: str, path: str = "", params: list[str] | None = None,
          body_params: list[str] | None = None, requires_auth: bool = False,
          account: str = "", owner_account: str = "") -> dict[str, Any]:
    role = (category or "").upper()
    result = _build_base(category=role, endpoint=endpoint, path=path,
                         params=params, body_params=body_params,
                         requires_auth=requires_auth, account=account,
                         owner_account=owner_account)
    result["baseline_plan"] = BASELINE_PLANS.get(role, "")
    result["validation_criteria"] = VALIDATION_CRITERIA.get(role, "")
    result["quality_checklist"] = QUALITY_CHECKLISTS.get(role, [])
    return result


def from_item(item: dict[str, Any]) -> dict[str, Any]:
    return build(
        category=item.get("category") or item.get("agent_role") or "WATCH_XSS",
        endpoint=item.get("endpoint") or item.get("path") or "/",
        path=item.get("path") or "",
        params=list(item.get("params") or []),
        body_params=list(item.get("body_params") or []),
        requires_auth=bool(item.get("requires_auth") or item.get("auth_required")),
        account=item.get("auth_account") or item.get("authenticated_account") or "",
        owner_account=item.get("owner_account") or "",
    )


def contract_missing(task: dict[str, Any]) -> list[str]:
    """Return missing contract fields; an empty list means dispatchable."""
    missing: list[str] = []
    for key in ("program_name", "asset", "endpoint", "category", "agent_role"):
        if not _text(task.get(key)):
            missing.append(key)
    category = str(task.get("category") or "").upper()
    if task.get("test_mode") or task.get("created_by") == "test":
        return missing
    if category in {"AUTH_LOGIN", "VALIDATION", "WATCH_ENRICHMENT",
                    "WATCH_SECURITY_RESEARCH", "WATCH_PRIORITIZER"}:
        # Login/validation/enrichment/research tasks have their own audited
        # state machines and are not specialist vulnerability hypotheses.
        return missing
    if category in SECURITY_ROLES or task.get("created_by") == "WATCH_PRIORITIZER":
        nested = task.get("hypothesis") if isinstance(task.get("hypothesis"), dict) else {}
        for key in HYPOTHESIS_KEYS:
            if not _text(task.get(key) or nested.get(key)):
                missing.append(key)
        if category in AUTH_ROLES and not _text(
                task.get("authenticated_account") or task.get("auth_account") or
                task.get("owner_account")):
            # An explicitly anonymous authorization/logic boundary check does
            # not need an authenticated principal.  The scheduler records this
            # on the task metadata so the contract stays strict for real
            # authenticated work.
            metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            anonymous_level = (str(task.get("auth_level") or "").lower() == "anonymous"
                               or str(metadata.get("auth_level") or "").lower() == "anonymous")
            if not anonymous_level:
                missing.append("authenticated_account")
    return list(dict.fromkeys(missing))


def is_dispatchable(task: dict[str, Any]) -> bool:
    return not contract_missing(task)


def contract(task: dict[str, Any]) -> dict[str, Any]:
    missing = contract_missing(task)
    return {"ready": not missing, "missing": missing,
            "version": 1, "validated_at": task.get("updated_at")}
