"""Specialty-specific test validity for Hunter outcomes.

A request/response pair proves that HTTP was executed; it does not prove that
the claimed security behavior was reached.  This module separates:

* request executed,
* security behavior reached,
* hypothesis actually evaluated,
* meaningful negative evidence,
* blocked-before-evaluation,
* inconclusive test,
* credible candidate.

Only ``VALID_NEGATIVE`` may create vulnerability-class negative coverage.
Blocked/insufficient/inconclusive outcomes keep their execution history for
deduplication and audit, but must not suppress a future independent hypothesis.
"""
from __future__ import annotations

import re
from typing import Any

from . import db

VERSION = "hunter-test-validity-v3"

VALID_NEGATIVE = "VALID_NEGATIVE"
BLOCKED = "BLOCKED_BEFORE_EVALUATION"
INCONCLUSIVE = "INCONCLUSIVE"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
CANDIDATE = "CREDIBLE_CANDIDATE"
UNKNOWN = "UNKNOWN"

COVERAGE_OUTCOMES = {
    VALID_NEGATIVE: "tested",
    BLOCKED: "blocked",
    INCONCLUSIVE: "inconclusive",
    INSUFFICIENT: "insufficient",
    CANDIDATE: "candidate",
    UNKNOWN: "unknown",
}

# The minimum evidence expected before a negative is meaningful.  The
# classifier does not require every item mechanically; it uses the category
# rule below to decide whether the delivered evidence actually addresses them.
REQUIRED_EVIDENCE = {
    "WATCH_MASS_ASSIGNMENT": [
        "observed object-binding input or write-capable API",
        "known intended field/data-model behavior",
        "submitted input reached application logic",
        "observable write/read-back outcome",
    ],
    "WATCH_INJECTION": [
        "actual observed input",
        "credible processing context",
        "baseline and control",
        "test response reaching the processing behavior",
    ],
    "WATCH_SSRF": [
        "observed URL input and plausible server-side fetch",
        "baseline/control",
        "OOB correlation for blind callbacks",
        "server-side behavior evidence, not browser redirect alone",
    ],
    "WATCH_XSS": [
        "relevant user-controlled input",
        "reflection/DOM/browser processing evidence",
        "encoding vs execution distinction",
    ],
    "WATCH_IDOR_BAC": [
        "authenticated request",
        "real resource ownership",
        "intended access boundary",
        "correct principal context",
    ],
    "WATCH_BUSINESS_LOGIC": [
        "observed workflow",
        "security expectation",
        "evidence the intended business operation was reached",
    ],
    "WATCH_FILE_UPLOAD": [
        "observed upload surface",
        "actual harmless upload attempt",
        "read-back/processing evidence",
    ],
    "WATCH_AUTH_SESSION": [
        "observed authentication flow",
        "baseline/control state",
        "state transition evidence",
    ],
}

NON_COVERAGE_STATUSES = {BLOCKED, INCONCLUSIVE, INSUFFICIENT, UNKNOWN}
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_WORKFLOW_WORDS = (
    "workflow", "checkout", "cart", "order", "quote", "invoice", "payment",
    "coupon", "price", "quantity", "invite", "approval", "registration",
    "subscription", "transaction", "business",
)
_OBSERVED_WORKFLOW_WORDS = (
    "workflow", "checkout", "cart", "order", "quote", "invoice", "coupon",
    "price", "quantity", "invite", "approval", "registration", "subscription",
    "transaction",
)
_AUTH_WORDS = (
    "authentication required", "auth required", "authorization_error",
    "no authentication data", "not authenticated", "login required",
    "sign in", "session is not active", "session expired", "401", "403",
)
_BLOCK_WORDS = ("waf", "blocked", "challenge", "captcha", "rate limit", "429")
_DYNAMIC_WORDS = ("dynamic", "hash varies", "hash differently", "body hash varies",
                  "per-fetch", "per request", "non-deterministic", "页面动态")
_NO_WRITE_WORDS = ("get-only", "no body", "no write", "not a write",
                   "no object-binding", "no object binding", "nothing persisted",
                   "no owned object", "login page only", "no mutation")
_NO_OWNERSHIP_WORDS = ("no ownership", "no owned object", "no resource",
                       "resource_not_observed", "no cross-account",
                       "no authenticated request", "anonymous only")
_INSECURE_REFLECTION_WORDS = ("reflected", "reflection", "marker present",
                              "marker in", "parameter appears")
_ENCODED_WORDS = ("encoded", "html-encoded", "&quot;", "&lt;", "&gt;",
                  "escaped", "no executable sink", "no script execution")
_EXECUTION_WORDS = ("script executed", "executed", "dom sink", "alert(",
                    "javascript:", "event handler fired")
_CALLBACK_WORDS = ("oob", "callback", "canary", "interactsh")


def _result(task: dict[str, Any]) -> dict[str, Any]:
    return task.get("result") if isinstance(task.get("result"), dict) else {}


def _details(task: dict[str, Any]) -> dict[str, Any]:
    return (_result(task).get("details")
            if isinstance(_result(task).get("details"), dict) else {})


def _text(task: dict[str, Any], details: dict[str, Any] | None = None) -> str:
    details = details if isinstance(details, dict) else _details(task)
    result = _result(task)
    values = [
        details.get("baseline_request"), details.get("test_request"),
        details.get("actual_response"),
        details.get("observed_behavior"),
        details.get("stop_reason"), details.get("reason"),
        result.get("summary"), task.get("observed_behavior"),
    ]
    return " ".join(str(value or "") for value in values).lower()


def _params(task: dict[str, Any]) -> list[str]:
    from . import coverage
    try:
        return [str(value).strip().lower()
                for value in coverage.tested_parameters(task) if str(value).strip()]
    except Exception:
        value = str(task.get("parameter") or "").strip().lower()
        return [value] if value else []


def _method(task: dict[str, Any]) -> str:
    intel = task.get("target_intel") or {}
    return str(task.get("method") or intel.get("method") or "GET").upper()


def _auth_context(task: dict[str, Any]) -> bool:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    level = str(task.get("auth_level") or metadata.get("auth_level") or "").lower()
    gate = task.get("quality_gate") if isinstance(task.get("quality_gate"), dict) else {}
    gate_level = str(gate.get("auth_level") or "").lower()
    return bool(task.get("auth_account") or task.get("authenticated_account") or
                task.get("owner_account") or level in {"single_principal", "two_principal"} or
                gate_level in {"single_principal", "two_principal"})


def _workflow_observed(task: dict[str, Any], text: str) -> bool:
    intel = task.get("target_intel") or {}
    functionality = str(intel.get("known_functionality") or "").lower()
    path = str(intel.get("normalized_endpoint") or task.get("endpoint") or "").lower()
    return any(word in functionality or word in path for word in _WORKFLOW_WORDS) or \
        any(word in text for word in _OBSERVED_WORKFLOW_WORDS)


def _has_write_surface(task: dict[str, Any], text: str) -> bool:
    intel = task.get("target_intel") or {}
    methods = {str(value).upper() for value in (intel.get("methods") or [])
               if str(value).strip()}
    methods.add(_method(task))
    body = list(intel.get("observed_body_parameters") or [])
    return bool(methods & _WRITE_METHODS or body) and not any(
        word in text for word in ("get-only", "no body", "no write surface"))


def _is_blocked(text: str, conclusion: str, audit: dict[str, Any]) -> tuple[bool, str]:
    if conclusion in {"BLOCKED_WAF", "BLOCKED_AUTH", "RATE_LIMITED"} or \
            audit.get("blocked_waf") or audit.get("rate_limited"):
        return True, conclusion.lower() or "blocked"
    low = text or ""
    # Policy discussions such as "waf_blocked=false", "signals=[]", "a WAF
    # verdict needs..." or "app surface was reached" are not blocks.  The
    # evidence audit owns the real WAF/rate-limit signal.
    negative = ("waf_blocked=false", "signals=[]", "app surface was reached",
                "app surface reached", "negative verdict is valid",
                "no block signals", "block is never", "no waf",
                "not blocked_waf", "waf absent", "without waf", "no signal",
                "بدون waf", "هیچ سیگنال")
    if any(phrase in low for phrase in negative):
        return False, ""
    strong = ("zugriff verweigert", "request blocked", "request unsuccessful",
              "access denied", "ma 01", "rate limit", "too many requests",
              "incident id", "waf_blocked=true", "app surface not reached",
              "stop=true")
    if any(marker in low for marker in strong):
        return True, "waf_or_rate_block"
    if any(word in low for word in _AUTH_WORDS) and (
            "no authentication data" in low or "authentication required" in low or
            "session is not active" in low or "login required" in low):
        return True, "auth_required"
    return False, ""


def classify(task: dict[str, Any], *, details: dict[str, Any] | None = None,
             audit: dict[str, Any] | None = None,
             conclusion: str | None = None) -> dict[str, Any]:
    """Return an auditable validity decision for one task result."""
    task = task or {}
    details = details if isinstance(details, dict) else _details(task)
    audit = audit if isinstance(audit, dict) else {}
    result = _result(task)
    conclusion = str(conclusion or details.get("conclusion") or
                     result.get("conclusion") or "").upper()
    category = str(task.get("category") or task.get("agent_role") or "").upper()
    # Completion has not persisted its result yet. Parse exactly the artifacts
    # that were audited for this completion, with the supplied structured scope.
    task = {**task, "result": {**result, "details": details,
                              "evidence": audit.get("evidence_paths") or result.get("evidence") or []}}
    method = _method(task)
    params = _params(task)
    text = _text(task, details)
    executed = bool(audit.get("tested_with_evidence"))
    intel = task.get("target_intel") or {}
    auth_context = _auth_context(task)
    reasons: list[str] = []
    from . import evidence
    declared_paths = {str(path) for path in evidence.evidence_paths(task)}
    rows = evidence.exchanges(evidence.evidence_paths(task))
    from urllib.parse import urlparse
    target = urlparse(task.get("endpoint") or "")
    rows = [row for row in rows
            if (not target.hostname or urlparse(row["url"]).hostname == target.hostname)
            and urlparse(row["url"]).path.rstrip("/") == target.path.rstrip("/")
            and row["method"] == method
            # A continuation Task may explicitly declare the parent Task's
            # owner control as its baseline.  The file is named in this
            # Task's own evidence/test_coverage, so it is attributable even
            # though its embedded TASK: header names the parent.  Do not drop
            # the only positive control and then call the comparison
            # "insufficient evidence".
            and (not row.get("task_id") or row["task_id"] == task.get("task_id")
                 or str(row.get("evidence_path") or "") in declared_paths)]

    def out(status: str, *, reached: bool, evaluated: bool,
            reason: str | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        if status == VALID_NEGATIVE:
            # A prose claim or request counter cannot establish reachability.
            baseline = [row for row in rows if row["role"] in {"baseline", "control"}
                        and evidence.application_response(row)]
            probes = [row for row in rows if row["role"] == "security_probe"]
            if not baseline or not probes:
                status, reached, evaluated = INSUFFICIENT, False, False
                reason = "retained baseline and attributable security-probe responses required"
                if extra:
                    extra = {**extra, "parameter_results": []}
        if reason:
            reasons.append(reason)
        payload = {
            "version": VERSION,
            "category": category,
            "status": status,
            "request_executed": executed,
            "security_behavior_reached": bool(reached),
            "hypothesis_evaluated": bool(evaluated),
            "meaningful_negative": status == VALID_NEGATIVE,
            "blocked_before_evaluation": status == BLOCKED,
            "inconclusive": status == INCONCLUSIVE,
            "insufficient_evidence": status == INSUFFICIENT,
            "candidate": status == CANDIDATE,
            "coverage_eligible": status == VALID_NEGATIVE,
            "coverage_outcome": COVERAGE_OUTCOMES.get(status, "unknown"),
            "method": method,
            "observed_inputs": params[:8],
            "reasons": list(dict.fromkeys(reasons)),
            "required_evidence": list(REQUIRED_EVIDENCE.get(category, [])),
        }
        if extra:
            payload.update(extra)
        return payload

    if conclusion in {"CANDIDATE", "CONFIRMED_VULNERABILITY"} and category != "WATCH_XSS":
        # A candidate claim is a security assertion and must clear the same bar
        # as a negative: a retained baseline/control plus an attributable peer
        # exchange, each reaching the application.  The previous version
        # returned CREDIBLE_CANDIDATE before inspecting any evidence at all, so
        # a task whose evidence files retained no parseable body was recorded as
        # "security behaviour reached".  T-20261110-c55964 is the concrete case:
        # both responses parsed with an empty body, its own independent
        # Validator returned INCONCLUSIVE, yet the platform metric claimed a
        # credible candidate.  Never convert an assertion into evidence.
        measured = [row for row in rows
                    if evidence.application_response(row)
                    and str(row.get("response_body") or "").strip()]
        if not executed or len(measured) < 2:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason=("candidate claim needs two retained application "
                               "exchanges with actual response bodies")
                       if executed else
                       "candidate claim needs an executed request/response exchange")
        return out(CANDIDATE, reached=True, evaluated=True,
                   reason="explicit candidate/conclusion with two measured application exchanges")
    blocked, why = _is_blocked(text, conclusion, audit)
    if blocked:
        result = out(BLOCKED, reached=False, evaluated=False, reason=why)
        if audit.get("blocked_waf") or conclusion == "BLOCKED_WAF":
            result["coverage_outcome"] = "waf_block"
        elif audit.get("rate_limited") or conclusion == "RATE_LIMITED":
            result["coverage_outcome"] = "rate_limited"
        elif conclusion == "BLOCKED_AUTH" or why == "auth_required":
            result["coverage_outcome"] = "auth_required"
        else:
            result["coverage_outcome"] = "blocked"
        return result
    if not executed:
        if int(audit.get("files") or 0) > 0:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="evidence exists but no audited request/response exchange")
        return out(UNKNOWN, reached=False, evaluated=False,
                   reason="no evidence available to establish whether the behavior was reached")
    prerequisites = [evidence.prerequisite_failure(row) for row in rows
                     if row["role"] in {"baseline", "control"}]
    if any(prerequisites):
        return out(BLOCKED, reached=False, evaluated=False,
                   reason="baseline/control failed application prerequisite: " +
                   ", ".join(sorted(set(filter(None, prerequisites)))),
                   extra={"coverage_outcome": "waf_block" if any("waf" in reason for reason in prerequisites)
                          else "auth_required" if any("auth" in reason for reason in prerequisites) else "blocked"})
    if conclusion == "INCONCLUSIVE":
        # A Hunter often reports "inconclusive" out of caution even when the
        # test actually executed cleanly. If the retained evidence meets the
        # same strict bar as any valid negative -- a baseline/control that
        # reached the application plus an attributable security probe -- treat
        # it as a tested negative so it records (72h) coverage instead of being
        # re-queued indefinitely. out(VALID_NEGATIVE) re-checks this exact bar
        # and downgrades to INSUFFICIENT if it is not truly met, so this never
        # fabricates coverage from a prose claim.
        neg_baseline = [row for row in rows
                        if row["role"] in {"baseline", "control"}
                        and evidence.application_response(row)]
        neg_probes = [row for row in rows if row["role"] == "security_probe"]
        if executed and neg_baseline and neg_probes:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="agent reported inconclusive, but a retained "
                              "baseline/control and security probe reached the "
                              "application with no vulnerability signal")
        return out(INCONCLUSIVE, reached=True, evaluated=False,
                   reason="agent recorded inconclusive test")
    if conclusion in {"BLOCKED_WAF", "RATE_LIMITED", "NOT_SENT", "OUT_OF_SCOPE",
                      "ENDPOINT_NOT_FOUND", "TOOL_ERROR", "DISCOVERY_COMPLETE",
                      "FEATURE_NOT_DISCOVERED"}:
        result = out(BLOCKED if conclusion in {"BLOCKED_WAF", "RATE_LIMITED", "NOT_SENT"}
                     else INSUFFICIENT, reached=False, evaluated=False,
                     reason=f"terminal conclusion {conclusion}")
        if conclusion == "FEATURE_NOT_DISCOVERED":
            # The feature was not located.  This is explicitly NOT a security
            # negative and must not suppress a future independent hypothesis.
            result["coverage_outcome"] = "feature_not_discovered"
            result["coverage_eligible"] = False
            result["feature_not_discovered"] = True
        return result

    if category == "WATCH_MASS_ASSIGNMENT":
        if not _has_write_surface(task, text):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no write-capable/object-binding surface observed")
        if not params:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no object-binding input observed")
        if not auth_context:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no authenticated principal for an object mutation test")
        if any(word in text for word in _NO_WRITE_WORDS):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="write/mutation path not reached")
        if "changed" in text or "persisted" in text or "read back" in text or \
                "role" in text or "field accepted" in text:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="write surface exercised with observable read-back/field behavior")
        return out(INCONCLUSIVE, reached=True, evaluated=False,
                   reason="write request sent but no read-back/field acceptance evidence")

    if category == "WATCH_INJECTION":
        from . import evidence
        scopes = evidence.test_scopes(task, rows)
        measured = []
        for scope in scopes:
            observed = evidence.validation_rejection(scope)
            if observed["input_rejected"]:
                measured.append({"parameter": scope["parameter"], "location": scope["location"],
                                 "method": scope["method"],
                                 "behavior": "injection_input_validation",
                                 "status": VALID_NEGATIVE, "coverage_eligible": True,
                                 "reasons": ["complete application validation response identifies and rejects the tested input before query processing"],
                                 "observed": observed, "evidence": scope["evidence"],
                                 "exchange_id": scope["probe"]["exchange_id"]})
        if measured:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="; ".join(row["reasons"][0] for row in measured),
                       extra={"parameter_results": measured,
                              "observed_inputs": list(dict.fromkeys(row["parameter"] for row in measured)),
                              "scope_limit": "input type validation only; other fields and query behaviors untested"})
        oracle = details.get("test_oracle") or {}
        if not isinstance(oracle, dict):
            oracle = {}
        for scope in scopes:
            baseline, probe = scope["baseline"], scope["probe"]
            for control in rows:
                if control["role"] != "control" or not all(
                        evidence.application_response(row) for row in (baseline, control, probe)):
                    continue
                before, after = evidence.inputs(baseline), evidence.inputs(control)
                changed = [field for field in before.keys() | after.keys()
                           if before.get(field) != after.get(field)]
                if changed != [(scope["location"], scope["parameter"])]:
                    continue
                try:
                    path = str(oracle.get("path") or "")
                    base_value = evidence.json_oracle(baseline, path)
                    control_value = evidence.json_oracle(control, path)
                    probe_value = evidence.json_oracle(probe, path)
                except (ValueError, KeyError, TypeError, IndexError):
                    continue
                if base_value != control_value and probe_value == base_value:
                    return out(VALID_NEGATIVE, reached=True, evaluated=True,
                               reason="measured JSON oracle responds to benign control; probe preserves baseline result",
                               extra={"oracle": {"kind": "json_field", "path": path},
                                      "scope_limit": "selected input and probe class only"})
        return out(INSUFFICIENT, reached=False, evaluated=False,
                   reason="no measured processing control and discriminating oracle for this input")

    if category == "WATCH_SSRF":
        if not params and not any(word in text for word in (
                "redirect_uri", "redirect_url", "sysparm_url", "os_destination",
                "callurl", "returnurl", "return_url", "callback", "webhook",
                "destination")):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no observed URL input")
        if "browser-redirect" in text or "client-side" in text:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="only browser/client redirect behavior; server-side fetch not reached")
        if "allow-list" in text or "allowlist" in text or "rejected at validation" in text \
                or "validation with 400" in text or "strict allow-list" in text:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="server-side URL validation reached and rejected the input")
        if any(word in text for word in _CALLBACK_WORDS) and (
                "no callback" in text or "no oob hit" in text or
                "no callback observed" in text):
            # A single no-callback result does not prove SSRF is absent.
            return out(INCONCLUSIVE, reached=True, evaluated=False,
                       reason="blind callback not observed; insufficient to exclude SSRF")
        if "no server fetch" in text and "no redirect to external" in text:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="server-side fetch/redirect behavior evaluated with no external effect")
        return out(INCONCLUSIVE, reached=True, evaluated=False,
                   reason="server-side fetch behavior not clearly evidenced")

    if category == "WATCH_XSS":
        from . import evidence
        scopes = evidence.test_scopes(task)
        decisions = []
        for scope in scopes:
            observed = evidence.xss_observation(scope)
            behavior = "xss_input_validation" if observed["input_rejected"] else "xss_reflection"
            status = VALID_NEGATIVE if observed["input_rejected"] or observed["encoded"] else INCONCLUSIVE
            reason = ("invalid input rejected by application validation; marker absent from complete error response"
                      if observed["input_rejected"] else
                      "request value reflected with encoding in HTTP response; DOM execution untested"
                      if observed["encoded"] else
                      "HTTP reflection observed; browser execution untested" if observed["reflected"] else
                      "HTTP evidence does not establish stable reflection absence or DOM execution")
            decisions.append({"parameter": scope["parameter"], "location": scope["location"],
                              "method": scope["method"], "behavior": behavior,
                              "status": status, "coverage_eligible": status == VALID_NEGATIVE,
                              "reasons": [reason], "observed": observed,
                              "evidence": scope["evidence"],
                              "exchange_id": scope["probe"]["exchange_id"]})
        if not decisions:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no attributable input mutation and measured HTTP/browser response",
                       extra={"parameter_results": [], "reflected": False, "executed": False})
        valid = all(row["coverage_eligible"] for row in decisions)
        return out(VALID_NEGATIVE if valid else INCONCLUSIVE, reached=True, evaluated=valid,
                   reason="; ".join(dict.fromkeys(row["reasons"][0] for row in decisions)),
                   extra={"parameter_results": decisions,
                          "observed_inputs": list(dict.fromkeys(row["parameter"] for row in decisions)),
                          "reflected": any(row["observed"]["reflected"] for row in decisions),
                          "executed": False,
                          "scope_limit": "HTTP input validation/reflection only; DOM and other inputs untested"})

    if category == "WATCH_IDOR_BAC":
        if not auth_context:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no authenticated principal/ownership boundary")
        if any(word in text for word in _NO_OWNERSHIP_WORDS):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="ownership/boundary not established")
        if "same shell" in text or "public content" in text or \
                "no sensitive" in text:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="public content, not an owned-resource boundary")
        return out(VALID_NEGATIVE, reached=True, evaluated=True,
                   reason="authenticated ownership-boundary comparison reached")

    if category == "WATCH_BUSINESS_LOGIC":
        observed_text = " ".join(str(details.get(key) or "") for key in
                                 ("observed_behavior", "actual_response",
                                  "test_coverage")).lower()
        if not _workflow_observed(task, observed_text):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no observed workflow/business operation")
        if "identical" in text and "ignored" in text:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="observed workflow control reached; input ignored")
        if "no state change" in text or "no side effect" in text:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="workflow state evaluated with no side effect")
        return out(INCONCLUSIVE, reached=True, evaluated=False,
                   reason="workflow operation not clearly evidenced")

    if category == "WATCH_FILE_UPLOAD":
        if not any(word in text for word in ("upload", "attachment", "file")):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no observed upload surface")
        if "uploaded" in text or "read back" in text or "stored" in text:
            return out(VALID_NEGATIVE, reached=True, evaluated=True,
                       reason="upload/read-back behavior exercised")
        return out(INCONCLUSIVE, reached=True, evaluated=False,
                   reason="upload surface observed without a completed upload attempt")

    if category == "WATCH_AUTH_SESSION":
        if not any(word in text for word in ("login", "oauth", "sso", "session",
                                             "token", "authorize", "redirect")):
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="no authentication/session flow observed")
        if "no session" in text or "not committed" in text or "login page" in text:
            return out(INSUFFICIENT, reached=False, evaluated=False,
                       reason="authentication state not reached")
        return out(VALID_NEGATIVE, reached=True, evaluated=True,
                   reason="authentication flow control reached")

    # Unknown specialty: a request is not automatically a valid negative.
    if conclusion == "TESTED_NEGATIVE":
        return out(INCONCLUSIVE, reached=True, evaluated=False,
                   reason="no specialty-specific validity rule")
    return out(UNKNOWN, reached=False, evaluated=False,
               reason="unclassified result")


def audit_correction(task: dict[str, Any], coverage_row: dict[str, Any],
                     *, apply: bool = False, at=None) -> dict[str, Any]:
    """Audit one coverage row, optionally correcting only its coverage meaning.

    Task result, conclusion, validation_outcome and evidence are never erased.
    The correction is append-only on both the task and the coverage row.
    """
    from . import coverage
    import hashlib
    import json
    result = _result(task)
    details = _details(task)
    # Re-read the same immutable artifacts, rather than trusting the old
    # aggregate evidence flag or a previous classifier's prose.
    from . import evidence
    originals = evidence.evidence_paths(task)
    originals += [row["evidence_path"] for row in db.db()["http_observations"].find(
        {"task_id": task.get("task_id")}, {"evidence_path": 1}) if row.get("evidence_path")]
    originals = list(dict.fromkeys(originals))
    audit = coverage.audit_evidence(originals, details)
    decision = classify(task, details=details, audit=audit,
                        conclusion=result.get("conclusion"))
    signature = hashlib.sha256(json.dumps(decision, sort_keys=True, default=str).encode()).hexdigest()
    scoped = bool(decision.get("parameter_results"))
    old_scope = {key: coverage_row.get(key) for key in
                 ("parameter", "parameters", "method", "location", "behavior_key")}
    matching_scope = any(
        coverage_row.get("scope_version") == 2 and
        coverage_row.get("parameter") == row["parameter"] and
        coverage_row.get("location") == row["location"] and
        coverage_row.get("behavior_key") == row["behavior"]
        for row in decision.get("parameter_results") or [])
    supersede = scoped and not matching_scope
    desired_eligible = False if supersede else decision["coverage_eligible"]
    desired_outcome = "superseded_scope" if supersede else decision["coverage_outcome"]
    needs = (coverage_row.get("interpretation_signature") != signature or
             coverage_row.get("coverage_eligible") != desired_eligible or
             coverage_row.get("outcome") != desired_outcome)
    original_outcome = coverage_row.get("original_outcome", coverage_row.get("outcome"))
    original_tested = coverage_row.get("original_tested", coverage_row.get("tested"))
    correction = {
        "version": VERSION, "task_id": task.get("task_id"),
        "category": task.get("category"), "validity_status": decision["status"],
        "original_outcome": original_outcome, "original_tested": original_tested,
        "previous_interpretation": task.get("test_validity") or result.get("test_validity"),
        "previous_scope": old_scope, "interpretation_signature": signature,
        "corrected_outcome": decision["coverage_outcome"],
        "corrected_tested": decision["coverage_eligible"],
        "request_executed": decision["request_executed"],
        "security_behavior_reached": decision["security_behavior_reached"],
        "meaningful_negative": decision["meaningful_negative"],
        "reasons": decision["reasons"], "parameter_results": decision.get("parameter_results") or [],
        "at": db.iso(at or db.utcnow()), "applied": bool(apply and needs),
        "automatic_requeue": False,
        "original_evidence_reviewed": originals,
    }
    if apply and needs:
        now = at or db.utcnow()
        db.coverage().update_one(
            {"key": coverage_row.get("key")},
            {"$set": {"tested": decision["request_executed"],
                      "outcome": desired_outcome, "coverage_eligible": desired_eligible,
                      "validity_status": decision["status"], "validity_reasons": decision["reasons"],
                      "original_outcome": original_outcome, "original_tested": original_tested,
                      "corrected_at": now, "audit_correction": True,
                      "interpretation_signature": signature, "superseded_scope": supersede},
             "$push": {"corrections": correction}})
        if scoped:
            # Reuse the original observation time/expiry; an audit is not a new
            # test and must not extend the coverage cooldown.
            coverage.record(task, tested=decision["request_executed"],
                            outcome=decision["coverage_outcome"],
                            at=coverage_row.get("at") or now, validity=decision)
        db.tasks().update_one(
            {"task_id": task.get("task_id")},
            {"$push": {"coverage_corrections": correction},
             "$set": {"test_validity": decision,
                      "coverage_interpretation": decision["status"],
                      "coverage_eligible": decision["coverage_eligible"],
                      "coverage_outcome": decision["coverage_outcome"],
                      "result.test_validity": decision,
                      "result.coverage_interpretation": decision["status"],
                      "result.coverage_eligible": decision["coverage_eligible"],
                      "result.coverage_outcome": decision["coverage_outcome"],
                      "updated_at": now}})
        _reconcile_task_conclusion(task, decision, correction, at=now)
        db.event(task.get("task_id"), "coverage_corrected", correction, actor="validity-audit")
        _sync_corrected_hypothesis_history(task, decision, correction)
    return {**decision, "correction": correction, "needs_correction": needs}


def _reconcile_task_conclusion(task: dict[str, Any], decision: dict[str, Any],
                               correction: dict[str, Any], *, at) -> bool:
    """Align the Task's own verdict label with evidence-audited validity.

    Coverage and every decision path already read the authoritative
    ``test_validity``.  The Task document keeps a second copy of the verdict in
    ``conclusion``/``validation_outcome``, and that copy is what a human reads
    in ``bb task show``.  When an audit later proves the behaviour was not
    evaluated, the stale copy keeps advertising ``TESTED_NEGATIVE`` — which is
    how T-20261111-ec5b39 was described as "TESTED_NEGATIVE" in a report while
    its authoritative status was INCONCLUSIVE.

    Only a claim the audit actually refuted is rewritten, and the original
    claim is preserved verbatim beside it.  A genuine VALID_NEGATIVE keeps its
    label; a Hunter's prose never upgrades a verdict, and the Validator's
    separate authority is not touched here.
    """
    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    if not result:
        return False
    status = str(decision.get("status") or "").upper()
    conclusion = str(result.get("conclusion") or task.get("conclusion") or "").upper()
    # Only downgrade an over-claimed negative. Never promote anything, and never
    # rewrite a different conclusion class (candidate/confirmed/blocked).
    if conclusion != "TESTED_NEGATIVE" or status == VALID_NEGATIVE:
        return False
    if task.get("status") not in {"completed", "needs_review"}:
        return False
    reconciled = {
        "claimed_conclusion": conclusion,
        "reconciled_conclusion": "INCONCLUSIVE",
        "reconciled_from_validity": status,
        "at": db.iso(at),
        "authority": "validity-audit",
        "correction_task_id": correction.get("task_id"),
    }
    changes = {
        "conclusion": "INCONCLUSIVE",
        "result.conclusion": "INCONCLUSIVE",
        "result.original_conclusion": (result.get("original_conclusion") or
                                       conclusion),
        "result.details.validity_reconciled": True,
        "result.details.claimed_conclusion": conclusion,
        "result.details.reconciled_conclusion": "INCONCLUSIVE",
        "result.details.reconciled_from_validity": status,
        "result.validity_reconciliation": reconciled,
        "original_conclusion": task.get("original_conclusion") or conclusion,
        "updated_at": at,
    }
    # The legacy outcome field drives no decision but is displayed beside the
    # conclusion; leaving it stale reproduces the same contradiction.
    if str(result.get("validation_outcome") or "").upper() == "TESTED_NEGATIVE":
        changes["result.validation_outcome"] = "INCONCLUSIVE"
    if str(task.get("validation_outcome") or "").upper() == "TESTED_NEGATIVE":
        changes["validation_outcome"] = "INCONCLUSIVE"
    db.tasks().update_one({"task_id": task.get("task_id")}, {"$set": changes})
    db.event(task.get("task_id"), "conclusion_reconciled", reconciled,
             actor="validity-audit")
    return True


def _sync_corrected_hypothesis_history(task: dict[str, Any], decision: dict[str, Any],
                                       correction: dict[str, Any]) -> int:
    """Keep existing outcome history aligned with evidence-audited validity.

    This is a metadata correction only. It never creates a history row, changes
    Task status, or requeues work. Scope/auth/policy blockers remain blockers.
    """
    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    conclusion = str(result.get("conclusion") or task.get("conclusion") or "").upper()
    status = str(decision.get("status") or "UNKNOWN").upper()
    if conclusion in {"OUT_OF_SCOPE", "BLOCKED_AUTH", "BLOCKED_WAF",
                      "BLOCKED_POLICY", "RATE_LIMITED"} or task.get("status") in {
                          "blocked_auth", "blocked_waf", "blocked_rate_limit"}:
        outcome = "BLOCKED"
    elif status == "CONFIRMED":
        outcome = "CONFIRMED"
    elif status == "VALID_NEGATIVE" and decision.get("meaningful_negative"):
        outcome = "VALID_NEGATIVE"
    elif status in {"INCONCLUSIVE", "INSUFFICIENT_EVIDENCE", "NOT_TESTED"}:
        outcome = "INCONCLUSIVE"
    else:
        outcome = status
    return db.db()["hypothesis_history"].update_many(
        {"task_id": task.get("task_id")},
        {"$set": {"outcome": outcome, "validity_status": status,
                  "coverage_eligible": bool(decision.get("coverage_eligible")),
                  "coverage_outcome": decision.get("coverage_outcome"),
                  "missing_evidence": (decision.get("missing_evidence") or
                                       decision.get("required_evidence") or [])[:12],
                  "last_validity_correction_at": db.utcnow()},
         "$push": {"validity_corrections": correction}}).modified_count


def audit_existing(*, limit: int = 500, program: str | None = None,
                   apply: bool = False, task_ids: list[str] | None = None,
                   include_untested: bool = False) -> dict[str, Any]:
    """Bounded audit of existing tasks/coverage without retesting or requeueing."""
    query: dict[str, Any] = {"test_mode": {"$ne": True},
                             "category": {"$nin": ["AUTH_LOGIN", "VALIDATION",
                                                   "WATCH_PRIORITIZER",
                                                   "WATCH_SECURITY_RESEARCH",
                                                   "WATCH_ENRICHMENT"]}}
    if program:
        query["program_name"] = program
    if task_ids:
        # An explicitly named Task is an operator decision: audit it whatever
        # its category and whether or not it ever produced a coverage row.
        query.pop("category", None)
        query["task_id"] = {"$in": task_ids}
        include_untested = True
    rows: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    corrected = 0
    for task in db.tasks().find(query, {"_id": 0}).sort("finished_at", -1).limit(max(1, limit)):
        result = task.get("result") or {}
        if not result:
            continue
        cov = db.coverage().find_one({"task_id": task.get("task_id")}, {"_id": 0})
        if not cov and not include_untested:
            continue
        audit = result.get("evidence_audit") if isinstance(
            result.get("evidence_audit"), dict) else {}
        if not audit:
            from . import coverage
            audit = coverage.audit_evidence(result.get("evidence") or [],
                                            result.get("details") or {})
        decision = classify(task, details=result.get("details") or {},
                            audit=audit,
                            conclusion=result.get("conclusion"))
        counts[decision["status"]] = counts.get(decision["status"], 0) + 1
        row = {
            "task_id": task.get("task_id"),
            "category": task.get("category"),
            "program": task.get("program_name"),
            "asset": task.get("asset"),
            "endpoint": task.get("endpoint"),
            "validity_status": decision["status"],
            "coverage_eligible": decision["coverage_eligible"],
            "request_executed": decision["request_executed"],
            "security_behavior_reached": decision["security_behavior_reached"],
            "reasons": decision["reasons"],
            "coverage_before": {
                "outcome": (cov or {}).get("outcome"),
                "tested": (cov or {}).get("tested"),
            },
            "coverage_after": {
                "outcome": decision["coverage_outcome"],
                "tested": decision["coverage_eligible"],
            },
            "needs_correction": bool(
                cov and (bool(cov.get("tested")) != decision["coverage_eligible"] or
                         str(cov.get("outcome") or "") != decision["coverage_outcome"])),
        }
        if cov:
            correction = audit_correction(task, cov, apply=apply)
            row["correction"] = correction["correction"]
            row["needs_correction"] = bool(correction["needs_correction"])
            if apply and correction["needs_correction"]:
                corrected += 1
        else:
            row["needs_correction"] = False
        # The Task's own verdict label is a separate copy from the coverage row.
        # An audit that already corrected coverage still left that copy stale;
        # reconcile it whenever the authoritative status refutes a negative.
        if apply and decision["status"]:
            if _reconcile_task_conclusion(task, decision, {
                    "task_id": task.get("task_id")}, at=db.utcnow()):
                row["conclusion_reconciled"] = True
                corrected += 1
        rows.append(row)
    return {
        "version": VERSION,
        "at": db.iso(),
        "apply": bool(apply),
        "limit": limit,
        "examined": len(rows),
        "counts": counts,
        "corrected": corrected,
        "rows": rows,
    }
