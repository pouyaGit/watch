"""Admission for the one public DigiCert checker baseline, without transport.

Client JavaScript supplies a request template, never evidence of server-side
processing. Missing inputs and active host cooldowns always defer this lane.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl

from . import auth, config, coverage, db

VERSION = "checker-baseline-v1"
TASK_ID = "T-20261105-ccb361"
HOST = "www.digicert.com"
URL = "https://www.digicert.com/api/check-host.php"
PATH = "/api/check-host.php"
METHOD = "POST"
CONTENT_TYPE = "application/x-www-form-urlencoded"
R_EXPRESSION = "Math.floor(Math.random()*1000)"
FIELDS = {"r", "host", "order_id"}


def is_checker_task(task: dict) -> bool:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    return task.get("task_id") == TASK_ID or (
        task.get("endpoint") == URL and isinstance(metadata, dict)
        and isinstance(metadata.get("checker_baseline"), dict))


def _date(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return value.replace(tzinfo=None) if isinstance(value, datetime) else None


def _references(value) -> bool:
    return (isinstance(value, list) and bool(value) and len(value) <= 10
            and all(isinstance(item, str) and Path(item).is_absolute()
                    and Path(item).is_file() for item in value))


def metadata_problems(metadata: dict) -> list[str]:
    """Fail closed on absent provenance or invented/partial form inputs."""
    if not isinstance(metadata, dict) or not metadata:
        return ["checker_baseline_metadata_missing"]
    problems = []
    for key, expected in (("version", VERSION), ("url", URL), ("method", METHOD),
                          ("content_type", CONTENT_TYPE), ("baseline_host", "example.com")):
        if metadata.get(key) != expected:
            problems.append("checker_baseline_" + key + "_invalid")
    fields = metadata.get("observed_body_parameters")
    if (not isinstance(fields, list) or not all(isinstance(name, str) for name in fields)
            or len(fields) != 3 or set(fields) != FIELDS):
        problems.append("checker_baseline_fields_incomplete")
    if metadata.get("missing_inputs"):
        problems.extend("missing_observed_" + str(name) for name in metadata["missing_inputs"])
    provenance = metadata.get("request_provenance") or {}
    if (not isinstance(provenance, dict) or
            provenance.get("source") != "public_checker_client_js" or
            provenance.get("method") != METHOD or provenance.get("url") != URL or
            not _references(provenance.get("request_evidence"))):
        return problems + ["checker_baseline_request_provenance_missing"]
    descriptors = provenance.get("field_sources") or {}
    if not isinstance(descriptors, dict):
        return problems + ["checker_baseline_field_provenance_missing"]
    artifact_hashes = provenance.get("artifact_sha256") or {}
    references = set(provenance["request_evidence"])
    for name in sorted(FIELDS):
        field = descriptors.get(name) or {}
        if not isinstance(field, dict) or not _references(field.get("evidence")):
            problems.append("missing_observed_" + name + "_provenance")
            continue
        references.update(field["evidence"])
        if name == "r":
            if field.get("kind") != "generator" or field.get("expression") != R_EXPRESSION:
                problems.append("checker_baseline_r_generator_unproven")
        elif (field.get("kind") != "literal" or not isinstance(field.get("value"), str)
              or len(field.get("value", "")) > 200
              or any(ord(char) < 32 for char in field.get("value", ""))
              or config.redact(field.get("value", "")) != field.get("value", "")):
            problems.append("missing_observed_" + name)
        elif name == "host" and field.get("value") != "example.com":
            problems.append("checker_baseline_host_invalid")
    template = metadata.get("request_body_template")
    if not isinstance(template, str) or not template or len(template) > 1000:
        problems.append("checker_baseline_request_body_missing")
    else:
        values = parse_qsl(template, keep_blank_values=True)
        order_source = descriptors.get("order_id") or {}
        expected_order_id = order_source.get("value") if isinstance(order_source, dict) else None
        if (len(values) != 3 or set(name for name, _ in values) != FIELDS or
                dict(values).get("r") != "{generated_r}" or
                dict(values).get("host") != "example.com" or
                dict(values).get("order_id") != expected_order_id):
            problems.append("checker_baseline_request_body_invalid")
        if metadata.get("request_body_sha256") != hashlib.sha256(template.encode()).hexdigest():
            problems.append("checker_baseline_request_body_hash_invalid")
    for path in references:
        try:
            # Source excerpts are small. Refuse unbounded or changed artifacts.
            if (Path(path).stat().st_size > 256_000 or not isinstance(artifact_hashes, dict) or
                    artifact_hashes.get(path) != hashlib.sha256(Path(path).read_bytes()).hexdigest()):
                problems.append("checker_baseline_source_hash_invalid")
        except OSError:
            problems.append("checker_baseline_source_unavailable")
    return list(dict.fromkeys(problems))


def request_body(metadata: dict) -> str:
    """Materialize only the source-proven cache-buster; preserve every other byte."""
    if metadata_problems(metadata):
        raise ValueError("checker request metadata is incomplete")
    template = metadata["request_body_template"]
    generated = str(secrets.randbelow(1000))
    # Accept the literal or form-encoded placeholder, but replace only its value.
    import re
    body, replaced = re.subn(r"(^|&)r=(?:\{generated_r\}|%7[Bb]generated_r%7[Dd])(?=&|$)",
                            lambda match: match.group(1) + "r=" + generated, template, count=1)
    if replaced != 1:
        raise ValueError("checker cache-buster template is invalid")
    return body


def readiness(task: dict, *, agent_id: str = "", check_runtime: bool = True) -> dict:
    reasons = []
    task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    metadata = task_metadata.get("checker_baseline") or {}
    if (task.get("task_id") != TASK_ID or task.get("endpoint") != URL or
            task.get("asset") != HOST or task.get("target", HOST) != HOST or
            task.get("method") != METHOD or task.get("category") != "WATCH_ENRICHMENT" or
            task.get("agent_role") != "WATCH_PRIORITIZER" or task.get("auth_required") or
            task.get("auth_account") or task.get("authenticated_account")):
        reasons.append("checker_baseline_task_mismatch")
    if task.get("status") not in {"queued", "assigned", "running"}:
        reasons.append("checker_baseline_task_not_active")
    if agent_id:
        from . import openbot
        entry = openbot.mapping().get(str(task.get("agent_role") or "")) or {}
        if (task.get("status") not in {"assigned", "running"} or
                task.get("agent_id") != agent_id or entry.get("agent_id") != agent_id):
            reasons.append("checker_baseline_actor_mismatch")
    reasons.extend(metadata_problems(metadata))
    if "checker_baseline_attempt" in task:
        reasons.append("checker_baseline_attempt_already_reserved")
    budget = task.get("budget") if isinstance(task.get("budget"), dict) else {}
    try:
        if (int(budget.get("max_requests", 0)) < 1 or
                int(budget.get("timeout_minutes", 0)) <= 0 or
                any(int(value or 0) != 0 for value in (
                    budget.get("requests_used"), task.get("request_count"),
                    task_metadata.get("target_requests_sent")))):
            reasons.append("checker_baseline_request_budget_unavailable")
    except (TypeError, ValueError, OverflowError):
        reasons.append("checker_baseline_request_budget_invalid")
    retry_at = None
    if check_runtime:
        now = db.utcnow().replace(tzinfo=None)
        program = task.get("program_name") or ""
        if not program or not auth.host_in_program_scope(program, HOST):
            reasons.append("checker_baseline_out_of_scope")
        cooldown = coverage.host_blocked(program, HOST)
        if cooldown:
            reasons.append("active_host_cooldown")
            retry_at = cooldown.get("until")
        if db.get_state("paused", False):
            reasons.append("dispatcher_paused")
        guard = db.get_state("resource_guard", {})
        guard_at = _date(guard.get("at")) if isinstance(guard, dict) else None
        ceiling = min(2, config.get_int("BUGHUNT_MAX_RUNNING", 2))
        if guard_at is None or not 0 <= (now - guard_at).total_seconds() < 600:
            reasons.append("resource_guard_not_current")
        else:
            try:
                ceiling = min(ceiling, int(guard.get("dispatch_ceiling", 0)))
            except (ValueError, TypeError):
                ceiling = 0
        if ceiling <= 0:
            reasons.append("resource_guard_no_capacity")
        from . import tasks
        total, _, _, auth_running = tasks._running_counts()
        running_hunts = total - auth_running
        if running_hunts > ceiling or (task.get("status") == "queued" and running_hunts >= ceiling):
            reasons.append("hunting_worker_limit")
        if task.get("status") in {"assigned", "running"}:
            deadline = _date(task.get("deadline"))
            if deadline is None or deadline <= now:
                reasons.append("checker_baseline_time_budget_unavailable")
    reasons = list(dict.fromkeys(reasons))
    return {"ready": not reasons, "reason": reasons[0] if reasons else "ready",
            "blockers": reasons, "retry_at": retry_at, "request_count": 0,
            "checks": {"metadata_complete": not metadata_problems(metadata),
                       "runtime_checked": check_runtime, "actor_checked": bool(agent_id)},
            "capability": "checker_baseline_v1", "version": VERSION}
