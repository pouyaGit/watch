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
import re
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

# The five facts a specialist needs before a security hypothesis may be
# released.  Each is a *measured* observation, not a name or a status code.
# Ranking (how interesting a surface is) is deliberately separate from this
# contract: an interesting endpoint is not a releasable hypothesis.
DISCRIMINATION_FACTS = (
    "verified_input", "security_boundary", "baseline_control",
    "observable_discriminator", "execution_plan",
)

_SUFFICIENT_BEHAVIORS = {
    "distinct_application_object", "numeric_equivalence",
    "input_fallback_or_rejection", "equivalent_response",
    "observed_input_differential",
}

_BASELINE_MARKERS = (
    "baseline", "control", "positive control", "negative control",
    "unmodified", "before", "compare",
)
_DISCRIMINATOR_MARKERS = (
    "403", "404", "same object identity", "object identity", "sensitive field",
    "persisted", "read back", "read-back", "no side effect", "no state change",
    "identical", "byte-identical", "encoded", "executes", "executed",
    "callback", "differential", "count", "status", "boolean", "timing",
    "rejected", "validation error", "marker", "reflection",
)
_STOP_MARKERS = (
    "stop", "after one", "at most one", "one probe", "no further",
    "do not continue", "abort", "halt", "stop conditions",
)


def _behaviour_entries(item: dict[str, Any]) -> list[dict[str, Any]]:
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    if not intel:
        intel = item.get("_observed_intel") if isinstance(
            item.get("_observed_intel"), dict) else {}
    rows = intel.get("input_behavior_evidence") or []
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _selected_parameter(item: dict[str, Any]) -> str:
    return str(item.get("test_parameter") or item.get("parameter") or "").strip().lower()


def verified_input(item: dict[str, Any]) -> dict[str, Any]:
    """A concrete application input/resource observed in a real exchange."""
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    parameter = _selected_parameter(item)
    observed = {str(name).strip().lower() for name in
                (intel.get("observed_request_parameters") or []) +
                (intel.get("observed_body_parameters") or []) +
                (intel.get("observed_parameters") or []) if str(name).strip()}
    verified = intel.get("observation_level") == "http_verified"
    evidence = str(intel.get("evidence_path") or "")
    if parameter and parameter in observed and verified:
        return {"present": True,
                "evidence": {"parameter": parameter,
                             "location": item.get("test_location") or "query",
                             "method": item.get("test_method") or intel.get("method") or "GET",
                             "observed_value": _observed_value(item, parameter),
                             "evidence_path": evidence}}
    if parameter and parameter in observed:
        # The input was observed, but not in a verified exchange.
        return {"present": False,
                "reason": "input observed only in crawl/JS reference, not a verified exchange",
                "evidence": {"parameter": parameter, "evidence_path": evidence}}
    return {"present": False, "reason": "no verified application input selected"}


def _observed_value(item: dict[str, Any], parameter: str) -> str:
    from urllib.parse import parse_qsl, urlparse
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    url = str(item.get("endpoint") or intel.get("endpoint") or "")
    for name, value in parse_qsl(urlparse(url).query, keep_blank_values=True):
        if name.lower() == parameter:
            return value[:200]
    return ""


def security_boundary(item: dict[str, Any]) -> dict[str, Any]:
    """The concrete boundary that could be violated (not a generic category)."""
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    declared = str(item.get("security_boundary") or metadata.get("security_boundary") or "").strip()
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    owner_boundary = bool(item.get("owner_account") or
                          any(row.get("owner_fields") or row.get("owner_field")
                              for row in (item.get("resources") or [])))
    two_account = str(item.get("auth_level") or "").lower() == "two_principal"
    authentication_required = intel.get("authentication_required")
    present = bool(declared) or owner_boundary or two_account or authentication_required is True
    reason = ""
    if not present:
        reason = "no verified principal/ownership or access boundary"
    return {"present": present, "reason": reason,
            "evidence": {"declared": declared,
                         "owner_account": item.get("owner_account") or "",
                         "two_principal": two_account,
                         "authenticated_surface": authentication_required is True}}


def baseline_control(item: dict[str, Any]) -> dict[str, Any]:
    """A meaningful baseline or control to compare against."""
    plan = str(item.get("baseline_plan") or "").strip()
    text = " ".join(str(item.get(key) or "") for key in
                    ("baseline_plan", "proposed_safe_test", "attack_preconditions")).lower()
    measured = [row for row in _behaviour_entries_for(item)
                if str(row.get("behavior") or "") in _SUFFICIENT_BEHAVIORS]
    marker = any(word in text for word in _BASELINE_MARKERS)
    present = bool(measured) or (bool(plan) and marker)
    reason = ""
    if not present:
        reason = ("no measured baseline/control exchange and no explicit comparison plan"
                  if not plan else "comparison plan names no concrete baseline/control")
    return {"present": present, "reason": reason,
            "evidence": {"measured_behaviors": [row.get("behavior") for row in measured][:4],
                         "plan_declared": bool(plan)}}


def observable_discriminator(item: dict[str, Any]) -> dict[str, Any]:
    """A condition that differs between vulnerable and secure behaviour."""
    text = " ".join(str(item.get(key) or "") for key in
                    ("expected_secure_behavior", "validation_criteria",
                     "proposed_safe_test")).lower()
    measured = [row for row in _behaviour_entries(item)
                if row.get("response_changed") or row.get("input_behavior_observed")]
    markers = [word for word in _DISCRIMINATOR_MARKERS if word in text]
    present = bool(markers) and (bool(measured) or bool(text))
    reason = ""
    if not markers:
        reason = "no observable condition distinguishes vulnerable from secure behaviour"
    return {"present": bool(present), "reason": reason,
            "evidence": {"observed_markers": markers[:6],
                         "measured_response_changes": len(measured)}}


def execution_plan(item: dict[str, Any]) -> dict[str, Any]:
    """Exact test steps and stop conditions a specialist can execute."""
    steps = str(item.get("proposed_safe_test") or "").strip()
    text = " ".join(str(item.get(key) or "") for key in
                    ("proposed_safe_test", "validation_criteria")).lower()
    stops = [word for word in _STOP_MARKERS if word in text]
    budget = item.get("budget") if isinstance(item.get("budget"), dict) else {}
    max_requests = budget.get("max_requests") or item.get("max_requests")
    present = bool(steps) and bool(stops) and bool(max_requests)
    reason = ""
    if not steps:
        reason = "no concrete execution steps"
    elif not stops:
        reason = "no explicit stop condition"
    elif not max_requests:
        reason = "no request budget/stop bound"
    return {"present": present, "reason": reason,
            "evidence": {"step_count": len([part for part in steps.split(";") if part.strip()]),
                         "stop_markers": stops[:4],
                         "max_requests": max_requests}}


def discrimination_contract(item: dict[str, Any]) -> dict[str, Any]:
    """The five measured facts, each explicitly present or missing."""
    facts = {
        "verified_input": verified_input(item),
        "security_boundary": security_boundary(item),
        "baseline_control": baseline_control(item),
        "observable_discriminator": observable_discriminator(item),
        "execution_plan": execution_plan(item),
    }
    missing = [name for name in DISCRIMINATION_FACTS if not facts[name]["present"]]
    return {"facts": facts, "missing": missing,
            "complete": not missing, "version": 1}


# Categories whose hypothesis is an *input-processing* claim.  For these, an
# HTTP 200 proves the route exists, not that the selected input reaches
# processing, so one measured control is required before release.
CONTROL_REQUIRED_CATEGORIES = {"WATCH_INJECTION", "WATCH_SSRF", "WATCH_XSS"}


def _behaviour_entries_for(item: dict[str, Any]) -> list[dict[str, Any]]:
    """Measured behaviour rows for the selected input only.

    A control proves that *that* input reaches processing.  An endpoint's
    measured ``localchannel`` differential says nothing about whether
    ``sortOrder`` is interpolated, so it must not release a probe on
    ``sortOrder``.  Rows that record no parameter stay usable: legacy captures
    cannot be attributed more narrowly, and the conservative reading is that
    they describe the endpoint's observed input.
    """
    selected = _selected_parameter(item)
    rows = _behaviour_entries(item)
    if not selected:
        return rows
    return [row for row in rows
            if not str(row.get("parameter") or "").strip()
            or str(row.get("parameter") or "").strip().lower() == selected]


def control_missing(item: dict[str, Any]) -> list[str]:
    """Which measurement is missing before this input may be tested."""
    category = str(item.get("category") or item.get("agent_role") or "").upper()
    intel = item.get("intel") if isinstance(item.get("intel"), dict) else {}
    if intel.get("semantic_oracle") is True:
        return []
    measured = [row for row in _behaviour_entries_for(item)
                if row.get("input_behavior_observed") or row.get("response_changed")]
    if measured:
        return []
    if category == "WATCH_SSRF" and intel.get("observed_network_inputs"):
        # A captured, correlated server-side processing signal is itself the
        # control; a bare URL-looking name is not.
        return []
    if category == "WATCH_XSS" and any(
            str(row.get("behavior") or "") == "xss_input_validation"
            for row in _behaviour_entries_for(item)):
        # A stored validation rejection already measured this input.
        return []
    if category == "WATCH_XSS":
        return ["reflection_or_execution_observation"]
    return ["baseline_and_control_for_selected_input"]


def needs_processing_control(item: dict[str, Any]) -> bool:
    """True when a probe would be released on an endpoint's HTTP 200 alone.

    Discovery, enrichment and non-probe categories are unaffected: this only
    gates the specialist release of an input-processing hypothesis.
    """
    category = str(item.get("category") or item.get("agent_role") or "").upper()
    if category not in CONTROL_REQUIRED_CATEGORIES:
        return False
    if item.get("test_mode") or item.get("created_by") in {"test", "workflow-discovery"}:
        return False
    if item.get("_weak_param_discovery"):
        return False
    return bool(control_missing(item))


def release_decision(item: dict[str, Any]) -> dict[str, Any]:
    """Separate *ranking* from *evidence sufficiency*.

    ``rank_eligible`` says the surface scored high enough to be interesting.
    ``evidence_sufficient`` says a specialist can actually test it.  An
    endpoint that merely returns HTTP 200 is rankable but not releasable.
    """
    contract = discrimination_contract(item)
    nested = item.get("hypothesis") if isinstance(item.get("hypothesis"), dict) else {}
    text_missing = [key for key in HYPOTHESIS_KEYS
                    if not _text(item.get(key) or nested.get(key))]
    control = control_missing(item)
    return {
        "rank_eligible": bool(item.get("priority") or 0) > 0,
        "evidence_sufficient": (not contract["missing"] and not text_missing
                                and not control),
        "missing": contract["missing"] + [name for name in control
                                          if name not in contract["missing"]],
        "missing_text": text_missing,
        "contract": contract,
    }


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
    from . import coverage
    context = coverage.context_key(item)
    if context:
        identity["context"] = context
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "C-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def evidence_fingerprint(item: dict[str, Any]) -> str:
    """Identify material observation facts, excluding crawl timestamps/artifact paths.

    A recrawl can change ``last_observed`` or create a new evidence filename
    without changing application behavior. Those bookkeeping changes must not
    reopen an inconclusive investigation. Concrete request shape is already
    represented by candidate_id; response/status and observed behavior facts
    below represent material changes.
    """
    intel = (item.get("intel") if isinstance(item.get("intel"), dict) else
             item.get("_observed_intel") if isinstance(item.get("_observed_intel"), dict) else
             item.get("target_intel") if isinstance(item.get("target_intel"), dict) else item)
    params, body_params = _usable_params_for_fingerprint(intel)
    # When a specific input is selected, the endpoint's incidental list of
    # other observed parameters is bookkeeping, not evidence.  The intel record
    # records whichever input was observed *last*, so that list flips between
    # recrawls and previously manufactured a "material revision" that re-ran an
    # identical probe (T-20261109-d7bfe0 -> T-20261112-99a5f6).
    selected = str(item.get("test_parameter") or "").strip().lower()
    if selected:
        params = [name for name in params if name == selected]
        body_params = [name for name in body_params if name == selected]
    network_inputs = intel.get("observed_network_inputs") or []
    network_shape = sorted({(
        str(row.get("parameter") or row.get("name") or "").lower(),
        str(row.get("location") or "").lower(),
        str(row.get("method") or "GET").upper(),
        str(row.get("input_type") or "").lower(),
        str(row.get("kind") or "").lower(),
    ) for row in network_inputs if isinstance(row, dict)})
    behavior = intel.get("input_behavior_evidence") or []
    behavior_shape = sorted({(
        str(row.get("parameter") or "").lower(),
        str(row.get("location") or "").lower(),
        str(row.get("method") or "GET").upper(),
        str(row.get("behavior") or row.get("kind") or "").lower(),
        bool(row.get("reflected")), bool(row.get("encoded")),
        bool(row.get("executed")),
    ) for row in behavior if isinstance(row, dict)})
    evidence = {
        "candidate_id": candidate_id(item),
        "observation_level": intel.get("observation_level"),
        "status": intel.get("observed_status"),
        "final_status": intel.get("final_status"),
        "content_type": str(intel.get("content_type") or "").lower(),
        "endpoint_valid": intel.get("endpoint_valid"),
        "waf_blocked": intel.get("waf_blocked"),
        "functionality": intel.get("known_functionality"),
        "authentication_required": intel.get("authentication_required"),
        "parameters": params,
        "body_parameters": body_params,
        "response_fingerprint": (intel.get("response_fingerprint") or
                                 intel.get("body_fingerprint") or
                                 intel.get("content_hash") or ""),
        "observed_response_fields": sorted(str(value).lower() for value in
                                            (intel.get("observed_response_fields") or [])),
        "observed_object_count": len(intel.get("observed_object_ids") or []),
        "network_input_shape": network_shape,
        "input_behavior_shape": behavior_shape,
        "authorization_boundary_observed": bool(
            intel.get("authorization_boundary_evidence")),
        "semantic_oracle": bool(intel.get("semantic_oracle")),
    }
    raw = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _usable_params_for_fingerprint(intel: dict[str, Any]) -> tuple[list[str], list[str]]:
    query = sorted({str(value).strip().lower() for value in
                    (intel.get("observed_parameters") or []) if str(value).strip()})
    body = sorted({str(value).strip().lower() for value in
                   (intel.get("observed_body_parameters") or []) if str(value).strip()})
    return query, body


# Vulnerability classes a strategy identity must keep distinct.  Two tests on
# one endpoint are independent when they evaluate different security
# properties, even if they change the same input.
STRATEGY_CATEGORIES = {
    "WATCH_INJECTION", "WATCH_XSS", "WATCH_SSRF", "WATCH_IDOR_BAC",
    "WATCH_MASS_ASSIGNMENT", "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD",
    "WATCH_AUTH_SESSION",
}

# Probe tactics that are distinct experiments even on the same input.  These
# are the classes a specialist can actually choose between.  Order matters:
# more specific tactics are matched before the generic reflection/url words.
_PROBE_TACTICS = (
    ("timing", re.compile(r"\b(?:tim(?:e|ing)\s*(?:based|delay)|sleep|delay)\b", re.I)),
    ("boolean_pair", re.compile(r"\b(?:boolean|true\s*(?:or|and)?\s*false)\b", re.I)),
    ("template_expression", re.compile(r"(?:\b(?:template\s*inject|ssti)|\{\{|\$\{)", re.I)),
    ("path_traversal", re.compile(r"(?:\btraversal\b|\.\./|\bdot\s*dot\b)", re.I)),
    ("arithmetic", re.compile(r"\b(?:arithmetic|numeric\s*(?:equivalence|cast)|concat)\b", re.I)),
    ("quote", re.compile(r"\b(?:quote|quoting|single\s*quote|apostrophe)\b", re.I)),
    ("role_swap", re.compile(r"\b(?:role|permission|privilege)", re.I)),
    ("object_swap", re.compile(
        r"(?:\bcross\s*account\b|\bobject\s*(?:swap|identity|id)\b|\bpeer\b|"
        r"\bother\s*account\b|\bidentifier|\btwo\s*account)", re.I)),
    ("callback", re.compile(r"\b(?:callback|oob|interactsh|canary)\b", re.I)),
    ("hostname_control", re.compile(r"\b(?:hostname\s*control|dns\s*resolution)\b", re.I)),
    ("url_replace", re.compile(
        r"(?:\bredirect\s*uri\b|\burl\s*input\b|\bdestination\b|\bhostname\b|"
        r"\bredirect\b)", re.I)),
    ("markup_reflection", re.compile(
        r"\b(?:reflect|reflection|markup|html\s*inject|dom)\b", re.I)),
)


def _probe_tactic(text: str) -> str:
    """Classify the tactic a hypothesis describes, or '' if none is named.

    Behaviour labels use underscores (``injection_quote``) while prose uses
    spaces, so both are normalized before matching: the label and the plan for
    the same experiment must yield the same class, or a legacy task with an
    empty label would look like a different strategy.
    """
    low = re.sub(r"[_\-]+", " ", str(text or ""))
    for name, pattern in _PROBE_TACTICS:
        if pattern.search(low):
            return name
    return ""


def _strategy_context(item: dict[str, Any]) -> str:
    """Principal identity only: anonymous, or the named accounts involved.

    ``coverage.context_key`` also folds in a free-text ``security_boundary``
    label.  For two anonymous tests that label is bookkeeping ("anonymous input
    processing" vs no label at all) and must not make them look like different
    experiments.  Real principal differences — a different authenticated
    account, or an added comparison account — are preserved.
    """
    accounts = sorted({str(item.get(key) or "").strip().lower() for key in
                       ("auth_account", "authenticated_account", "owner_account")
                       if str(item.get(key) or "").strip()})
    return "+".join(accounts) if accounts else "anonymous"


def strategy_context(item: dict[str, Any]) -> str:
    """Public principal-context identity used by strategy and dedup matching."""
    return _strategy_context(item)


def strategy_tactic(*texts: str) -> str:
    """Public tactic classifier, tolerant of empty/legacy behaviour labels."""
    return _probe_tactic(" ".join(str(text or "") for text in texts))


def strategy_identity(item: dict[str, Any]) -> str:
    """Identity of the *security experiment*, not of the Task or its bookkeeping.

    Two tests share a strategy when all of the following match, and only then:

    * the exact endpoint path and HTTP method,
    * the selected input (name + location),
    * the vulnerability class being evaluated,
    * the authenticated principal context (anonymous vs a named account),
    * the probe tactic.

    This is deliberately coarser than :func:`candidate_id` in the fields that
    churn (the endpoint's full observed-parameter list, timestamps, evidence
    paths, free-text boundary labels) and deliberately finer in the fields that
    matter (vulnerability class, principal, tactic).  A different vulnerability
    class on the same endpoint therefore remains an independent hypothesis.
    """
    endpoint = str(item.get("endpoint") or item.get("path") or "/")
    parsed = urlparse(endpoint if "://" in endpoint else f"https://candidate.invalid{endpoint}")
    path = str(item.get("normalized_path") or
               (item.get("intel") or {}).get("normalized_endpoint") or
               parsed.path or "/").lower().rstrip("/") or "/"
    category = str(item.get("category") or item.get("agent_role") or "").upper()
    method = str(item.get("test_method") or item.get("method") or
                 (item.get("intel") or {}).get("method") or "GET").upper()
    parameter = str(item.get("test_parameter") or item.get("parameter") or "").strip().lower()
    location = str(item.get("test_location") or "").lower()
    if not location and parameter:
        body = [str(name).lower() for name in
                ((item.get("intel") or {}).get("observed_body_parameters") or [])]
        location = "body" if parameter in body else "query"
    context = _strategy_context(item)
    # The tactic is what the hypothesis actually proposes to do.  The recorded
    # ``test_behavior`` default (for example ``injection_quote``) must not hide a
    # genuinely different probe class described in the plan: a template
    # expression and a quoting probe are not the same experiment.
    described = _probe_tactic(" ".join(str(item.get(key) or "") for key in
                                       ("test_behavior", "proposed_safe_test",
                                        "vulnerability_hypothesis",
                                        "validation_criteria")))
    recorded = str(item.get("test_behavior") or "").strip().lower()
    tactic = described or recorded
    if described and recorded and described not in recorded:
        tactic = f"{recorded}:{described}"
    identity = {
        "endpoint": path,
        "method": method,
        "category": category,
        "parameter": parameter,
        "location": location,
        "context": context,
        "tactic": tactic,
    }
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "S-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def strategy_executed(history: list[dict[str, Any]] | None,
                      item: dict[str, Any]) -> dict[str, Any]:
    """Has this exact experiment strategy already been executed?

    ``history`` rows are the scheduler's prior-task index entries (see
    ``scoring._existing_task_index``).  A row counts as the same strategy when
    its recorded parameter/behavior/method/location match and its class matches.
    Returns the matching task ids and whether a repeat needs materially new
    evidence.
    """
    current = strategy_identity(item)
    matches = [row for row in (history or [])
               if str(row.get("strategy_id") or "") == current]
    sufficient = [row for row in matches if row.get("validity_status") in
                  {"VALID_NEGATIVE", "INCONCLUSIVE", "INSUFFICIENT_EVIDENCE"}]
    return {
        "strategy_id": current,
        "executed": bool(matches),
        "matching_task_ids": [row.get("task_id") for row in matches if row.get("task_id")],
        "conclusive_task_ids": [row.get("task_id") for row in sufficient
                                if row.get("task_id")],
    }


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
    result = build(
        category=item.get("category") or item.get("agent_role") or "WATCH_XSS",
        endpoint=item.get("endpoint") or item.get("path") or "/",
        path=item.get("path") or "",
        params=list(item.get("params") or []),
        body_params=list(item.get("body_params") or []),
        requires_auth=bool(item.get("requires_auth") or item.get("auth_required")),
        account=item.get("auth_account") or item.get("authenticated_account") or "",
        owner_account=item.get("owner_account") or "",
    )
    if str(item.get("category") or item.get("agent_role") or "").upper() == "WATCH_SSRF":
        from . import intel
        record = item.get("intel") or item.get("_observed_intel") or {}
        parameter = item.get("test_parameter") or ""
        descriptor = next((row for row in intel.observed_network_inputs(record)
                           if row["input_type"] == "hostname" and
                           (not parameter or row["name"] == parameter)), None)
        if descriptor:
            field = descriptor["name"]
            result.update({
                "vulnerability_hypothesis":
                    f"The observed server-side hostname processor at {item.get('endpoint')} "
                    f"may contact an unintended controlled destination through {field}.",
                "attack_preconditions":
                    "A real application baseline and currently healthy receiver exist, with a "
                    "controlled hostname compatible with the observed protocol and unique "
                    "task correlation. An HTTP URL with an IP and token path cannot simply "
                    "be converted into such a hostname. Stop if these prerequisites are absent.",
                "proposed_safe_test":
                    f"Replay the exact observed {descriptor['method']} request and body shape; "
                    f"change only {field} from the legitimate baseline hostname to one controlled "
                    "hostname. Preserve a hostname value without a scheme or path. Use at most "
                    "one controlled comparison and correlate actual receiver events.",
                "baseline_plan":
                    "Retain the unmodified captured request and real checker response as the "
                    "baseline; compare one controlled hostname through the same request input.",
                "expected_secure_behavior":
                    "The application enforces its documented destination restrictions. DNS "
                    "resolution, TLS connection, HTTP fetch and input rejection are distinct "
                    "observations. An absent HTTP callback does not establish a negative.",
                "validation_criteria":
                    "Require task-correlated network evidence and a demonstrated security "
                    "boundary violation for a vulnerability candidate. Intended public "
                    "hostname checking alone is not a finding. Unavailable protocol telemetry "
                    "or an absent callback is inconclusive; never infer DNS from HTTP events.",
                "quality_checklist": [
                    "Confirm real hostname-processing application behavior from the baseline.",
                    "Preserve HTTP method, body encoding and the exact selected input.",
                    "Check receiver health, protocol compatibility and unique task correlation.",
                    "Stop without a probe when the controlled hostname cannot be correlated.",
                    "Distinguish DNS, TLS, HTTP, rejection and unobserved behavior.",
                ],
            })
    return result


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
