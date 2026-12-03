"""Bounded, provenance-first investigation memory for Watch.

The existing task, validity, finding and hypothesis-history collections remain
authoritative.  EvoGraph stores references and derived relationships only; it
never stores target bodies, credentials, raw chat transcripts or model
reasoning.  Every write is an idempotent upsert and callers are fail-open.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import config, db, ownership

ENABLED = config.get("BUGHUNT_EVOGRAPH_ENABLED", "1").lower() in {"1", "true", "yes", "on"}
MAX_CONTEXT_CHARS = 1800
MAX_BACKFILL = 100
OPENCODE_DB = Path(os.environ.get(
    "OPENCODE_DB", "/var/lib/openbot/.local/share/opencode/opencode.db"))
GUARD_DB = Path(os.environ.get(
    "WATCH_GUARD_LEDGER", "/var/lib/watch-guard/ledger.sqlite3"))
_INDEXES_READY = False


def _hash(*parts: Any) -> str:
    raw = "\x1f".join(str(x or "") for x in parts)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:40]


def _node_id(kind: str, program: str, key: str) -> str:
    return f"{kind}:{_hash(program.lower(), key)}"


def _path(endpoint: str) -> str:
    parsed = urlsplit(endpoint if "://" in endpoint else "//" + endpoint)
    return ownership.normalized_path(parsed.path or endpoint.split("?", 1)[0] or "/")


def _host(asset: str) -> str:
    parsed = urlsplit(asset if "://" in asset else "//" + asset)
    return (parsed.hostname or asset.split("/", 1)[0]).lower()


def _owned_resource_revision(program: str, host: str,
                             principals: list[str]) -> str:
    """Hash only explicit same-principal ownership evidence for this lane."""
    if not principals:
        return ""
    try:
        rows = db.db()["resource_evidence"].find(
            {"program": program, "host": host,
             "account": {"$in": principals},
             "ownership_status": "explicit_owner_reference_matches_principal_response"},
            {"resource_ref": 1, "account": 1, "endpoint": 1, "method": 1}).limit(50)
        facts = sorted((str(row.get("resource_ref") or ""),
                        str(row.get("account") or ""),
                        _path(str(row.get("endpoint") or "/")),
                        str(row.get("method") or "").upper()) for row in rows)
    except Exception:
        return ""
    return _hash(*["|".join(item) for item in facts]) if facts else ""


def _safe_text(value: Any, limit: int = 500) -> str:
    # Redact centrally and strip URLs/query strings: graph memory is not a
    # second evidence-body store.
    text = config.redact(str(value or ""))
    text = re.sub(r"https?://[^\s\]\[<>\"']+", "[url omitted]", text, flags=re.I)
    text = re.sub(r"(?i)(authorization|cookie|set-cookie)\s*[:=]\s*[^;\n]+",
                  r"\1=[redacted]", text)
    text = re.sub(r"(?i)(token|password|otp|secret)\s*[:=]\s*\S+",
                  r"\1=[redacted]", text)
    return text[:limit]


def _newer(left: Any, right: Any) -> bool:
    """Compare retained timestamps without treating unknown values as change."""
    from datetime import datetime
    def stamp(value: Any) -> float | None:
        if isinstance(value, datetime):
            return value.timestamp()
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except ValueError:
                return None
        return None
    a, b = stamp(left), stamp(right)
    return a is not None and b is not None and a > b


def evidence_reopens(state: str, previous_revision: Any, new_revision: Any) -> bool:
    """An unchanged test stays exhausted; only later observed evidence reopens it."""
    if str(state or "").upper() == "CONFIRMED":
        return False
    return str(state or "").upper() in {"INCONCLUSIVE", "TESTED_NEGATIVE"} and \
        _newer(new_revision, previous_revision)


def ensure_indexes() -> dict[str, Any]:
    global _INDEXES_READY
    if not ENABLED:
        return {"enabled": False}
    nodes = db.db()["evograph_nodes"]
    edges = db.db()["evograph_edges"]
    nodes.create_index([("node_type", 1), ("program", 1), ("key", 1)],
                       unique=True, name="evograph_entity_key")
    nodes.create_index([("program", 1), ("task_id", 1), ("node_type", 1)],
                       name="evograph_task_nodes")
    nodes.create_index([("program", 1), ("endpoint_path", 1), ("category", 1)],
                       name="evograph_endpoint_memory")
    nodes.create_index([("node_type", 1), ("program", 1), ("host", 1),
                        ("ownership_status", 1)],
                       name="evograph_owned_resources")
    nodes.create_index([("node_type", 1), ("runtime_ingested", 1),
                        ("task_state", 1), ("updated_at", 1)],
                       name="evograph_runtime_recovery")
    nodes.create_index([("node_type", 1), ("created_at", 1)],
                       name="evograph_delivery_metrics_time")
    edges.create_index([("program", 1), ("task_id", 1), ("relation", 1)],
                       name="evograph_task_edges")
    edges.create_index([("program", 1), ("from", 1), ("relation", 1)],
                       name="evograph_from_relation")
    edges.create_index([("program", 1), ("to", 1), ("relation", 1)],
                       name="evograph_to_relation")
    db.tasks().create_index([("updated_at", 1), ("task_id", 1)],
                            name="evograph_incremental_cursor")
    _INDEXES_READY = True
    return {"enabled": True,
            "nodes": nodes.estimated_document_count(),
            "edges": edges.estimated_document_count()}


def _upsert_node(kind: str, program: str, key: str, props: dict[str, Any],
                 *, task_id: str | None = None) -> str:
    node_id = _node_id(kind, program, key)
    now = db.utcnow()
    payload = {k: v for k, v in props.items() if v is not None}
    source_created_at = payload.pop("created_at", None)
    if source_created_at is not None:
        payload["source_created_at"] = source_created_at
    payload.update({"node_type": kind, "program": program, "key": key,
                    "updated_at": now})
    if task_id:
        payload["task_id"] = task_id
    update: dict[str, Any] = {"$set": payload,
                              "$setOnInsert": {"created_at": source_created_at or now}}
    if kind == "hypothesis" and task_id:
        update["$addToSet"] = {"task_ids": task_id}
        if payload.get("investigation_state") in {"DISCOVERED", "READY", "RUNNING"}:
            # A newly queued attempt cannot erase the last authoritative
            # decision; per-Task state lives on Task/Investigation nodes.
            previous = db.db()["evograph_nodes"].find_one(
                {"_id": node_id}, {"investigation_state": 1})
            if previous:
                for field in ("investigation_state", "validity_status", "claim_status",
                              "hypothesis_evaluated", "missing_evidence"):
                    payload.pop(field, None)
                update["$set"] = payload
    db.db()["evograph_nodes"].update_one({"_id": node_id}, update, upsert=True)
    return node_id


def _edge(program: str, source: str, target: str, relation: str,
          *, task_id: str = "", provenance: str = "") -> str:
    edge_id = "edge:" + _hash(program, source, target, relation, task_id, provenance)
    now = db.utcnow()
    db.db()["evograph_edges"].update_one(
        {"_id": edge_id},
        {"$setOnInsert": {"program": program, "from": source, "to": target,
                           "relation": relation, "task_id": task_id or None,
                           "provenance": provenance or None, "created_at": now}},
        upsert=True)
    return edge_id


def fingerprint(task: dict[str, Any]) -> dict[str, Any]:
    intel = task.get("target_intel") or {}
    program = str(task.get("program_name") or "").strip().lower()
    host = _host(str(task.get("asset") or ""))
    path = _path(str(task.get("endpoint") or "/"))
    method = str(task.get("test_method") or task.get("method") or
                 intel.get("method") or "GET").upper()
    parameter = str(task.get("parameter") or "").strip().lower()
    category = str(task.get("category") or "").upper()
    auth = "authenticated" if task.get("requires_auth") or task.get("auth_account") else "anonymous"
    principals = sorted({_safe_text(value, 80) for value in
                         (task.get("auth_account"), task.get("owner_account")) if value})
    principal = "|".join(principals)
    history_fingerprint, root_key, revision = ownership.investigation_fingerprint(task)
    owner_label = _safe_text(task.get("owner_account") or
                             (task.get("metadata") or {}).get("owned_resource_account"), 80)
    owner_revision = _owned_resource_revision(program, host, [owner_label] if owner_label else [])
    if owner_revision:
        history_fingerprint = "I-" + _hash(history_fingerprint, owner_revision)
        revision = _hash(revision, owner_revision)[:24]
    metadata = task.get("metadata") or {}
    revision_known = bool(metadata.get("evidence_revision") or
                          metadata.get("behavior_revision_evidence") or
                          intel.get("material_evidence_revision") or
                          intel.get("observed_parameters") or intel.get("observed_status") or
                          intel.get("known_functionality") or intel.get("response_fingerprint") or
                          intel.get("body_fingerprint") or intel.get("content_hash") or
                          intel.get("observed_response_fields") or intel.get("input_behavior_evidence")
                          or owner_revision)
    evidence_refs = sorted(str(x) for x in (intel.get("evidence_refs") or [])
                           if isinstance(x, (str, int)))[:20]
    return {"program": program, "host": host, "path": path, "method": method,
            "parameter": parameter, "category": category, "hypothesis_key": root_key,
            "root_cause_key": root_key,
            "auth_context": auth, "principal": principal,
            "evidence_revision": _hash("revision", revision),
            "revision_known": revision_known,
            "evidence_refs": evidence_refs,
            "fingerprint": history_fingerprint}


def _validity_state(task: dict[str, Any]) -> tuple[str, str]:
    result = task.get("result") or {}
    validity = result.get("test_validity") or task.get("test_validity") or {}
    status = str(validity.get("status") or "UNKNOWN").upper()
    conclusion = str(result.get("conclusion") or task.get("conclusion") or "").upper()
    details = result.get("details") or {}
    if conclusion == "TOOL_ERROR" or details.get("agent_unavailable") is True:
        return "FAILED_OPERATIONAL", status
    # Independent validity controls the investigation state. Agent vocabulary
    # is retained separately as claim_status and never promoted on its own.
    validation_outcome = str(result.get("validation_outcome") or
                             task.get("validation_outcome") or "").upper()
    if (status == "CONFIRMED" or
            (str(task.get("category") or "").upper() == "VALIDATION" and
             validation_outcome == "CONFIRMED") or
            (conclusion == "CONFIRMED_VULNERABILITY" and validity.get("hypothesis_evaluated"))):
        return "CONFIRMED", status
    if status in {"TESTED_NEGATIVE", "VALID_NEGATIVE"} and validity.get("meaningful_negative"):
        return "TESTED_NEGATIVE", status
    if (task.get("status") in {"blocked_auth", "blocked_waf", "blocked_rate_limit"} or
            conclusion.startswith("BLOCKED") or conclusion == "OUT_OF_SCOPE"):
        return "BLOCKED", status
    if status in {"INCONCLUSIVE", "NOT_TESTED", "INSUFFICIENT_EVIDENCE"}:
        return "INCONCLUSIVE", status
    if task.get("status") in {"failed", "timeout"}:
        return "BLOCKED", status
    if task.get("status") in {"completed", "needs_review"}:
        return "INCONCLUSIVE", status
    return "RUNNING" if task.get("status") in {"assigned", "running"} else "DISCOVERED", status


def _task_tool_provenance(task_id: str, agent_id: str = "",
                         limit: int = 120) -> list[dict[str, Any]]:
    """Read real provider tool-call metadata only; never persist args/results."""
    if not OPENCODE_DB.exists() or not agent_id:
        return []
    try:
        con = sqlite3.connect(f"file:{OPENCODE_DB}?mode=ro", uri=True, timeout=1)
        con.row_factory = sqlite3.Row
        rows = con.execute(
            "select m.session_id,m.seq,m.data,s.directory from session_message m "
            "join session_v2 s on s.id=m.session_id where m.data like ? "
            "and s.directory like ? order by m.time_created desc limit ?",
            (f"%{task_id}%", f"%/{agent_id}", limit)).fetchall()
        con.close()
    except sqlite3.Error:
        return []
    out, seen = [], set()
    for row in rows:
        try:
            data = json.loads(row["data"])
        except (TypeError, ValueError):
            continue
        content = data.get("content") or []
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict) or part.get("type") != "tool":
                continue
            call_id = str(part.get("id") or "")
            if not call_id or call_id in seen:
                continue
            seen.add(call_id)
            state = part.get("state") or {}
            call_status = str(state.get("status") or "unknown")
            out.append({"call_id": call_id, "session_id": row["session_id"],
                        "agent_id": Path(row["directory"] or "").name,
                        "seq": int(row["seq"]), "tool": _safe_text(part.get("name"), 80),
                        "status": _safe_text(call_status, 40),
                        "has_result": call_status in {"completed", "error"},
                        "execution_flag": bool(part.get("executed")),
                        "correlation": "task_id_in_provider_message"})
    return out


def _guard_receipts(task_id: str, limit: int = 300) -> list[dict[str, Any]]:
    # Guard mirrors each admitted/denied receipt into the existing application
    # Mongo database at admission time.  Prefer that task-indexed mirror: the
    # canonical SQLite ledger is root-owned and must not be made readable by
    # the native worker.  This preserves receipt IDs without weakening Guard's
    # filesystem boundary.  SQLite remains a root-side fallback for offline
    # backfill and other trusted callers.
    try:
        rows = db.db()["guard_requests"].find(
            {"task_id": task_id},
            {"_id": 0, "request_id": 1, "at": 1, "program": 1,
             "host": 1, "method": 1, "decision": 1, "status": 1})\
            .sort("at", -1).limit(limit)
        out = []
        for r in rows:
            out.append({"receipt_id": r.get("request_id"),
                "at": _safe_text(r.get("at"), 80),
                "host": _safe_text(r.get("host"), 160),
                "method": _safe_text(r.get("method"), 12),
                "kind": "guard_request",
                "decision": _safe_text(r.get("decision"), 40),
                "reason": "", "status": r.get("status"),
                "agent": ""})
        if out:
            return [r for r in out if r["receipt_id"]]
    except Exception:
        pass
    try:
        if not GUARD_DB.exists():
            return []
        con = sqlite3.connect(f"file:{GUARD_DB}?mode=ro", uri=True, timeout=1)
        con.row_factory = sqlite3.Row
        rows = con.execute(
            "select id,at,program,host,method,kind,decision,reason,status,agent "
            "from requests where task_id=? order by at desc limit ?", (task_id, limit)).fetchall()
        con.close()
    except (sqlite3.Error, PermissionError, OSError):
        return []
    return [{"receipt_id": r["id"], "at": r["at"], "host": _safe_text(r["host"], 160),
             "method": _safe_text(r["method"], 12), "kind": _safe_text(r["kind"], 50),
             "decision": _safe_text(r["decision"], 40), "reason": _safe_text(r["reason"], 160),
             "status": r["status"], "agent": _safe_text(r["agent"], 100)} for r in rows]


def ingest_task(task: dict[str, Any] | str, *, include_runtime: bool = True) -> dict[str, Any]:
    """Idempotently persist one real Watch Task and observed execution links."""
    if not ENABLED:
        return {"enabled": False}
    if not _INDEXES_READY:
        ensure_indexes()
    if isinstance(task, str):
        task = db.tasks().find_one({"task_id": task}) or {}
    task_id = str(task.get("task_id") or "")
    if not task_id or task.get("test_mode") or task.get("lab_context"):
        return {"ingested": False, "reason": "not_production_hunt_task"}
    fp = fingerprint(task)
    program = str(task.get("program_name") or "")
    state, validity_status = _validity_state(task)
    history = db.db()["hypothesis_history"].find_one(
        {"task_id": task_id, "root_cause_key": fp["root_cause_key"]},
        {"outcome": 1, "task_id": 1, "evidence_revision": 1, "fingerprint": 1})
    if not history:
        history = db.db()["hypothesis_history"].find_one(
            {"fingerprint": fp["fingerprint"]},
            {"outcome": 1, "task_id": 1, "evidence_revision": 1, "fingerprint": 1})
    history = history or {}
    agent_id = str(task.get("agent_id") or (task.get("result") or {}).get("agent_id") or "")
    delivery_id = str(task.get("delivery_id") or "")
    nodes = {
        "program": _upsert_node("program", program, program, {"name": program}),
        "asset": _upsert_node("asset", program, fp["host"], {"host": fp["host"]}),
        "endpoint": _upsert_node("endpoint", program, fp["host"] + fp["path"],
                                 {"host": fp["host"], "endpoint_path": fp["path"],
                                  "method": fp["method"]}),
        "hypothesis": _upsert_node("hypothesis", program, fp["fingerprint"],
                                   {**fp, "endpoint_path": fp["path"],
                                    "hypothesis_history_outcome": history.get("outcome"),
                                    "hypothesis_history_task_id": history.get("task_id"),
                                    "hypothesis_history_revision": (
                                        _hash("revision", history.get("evidence_revision"))
                                        if history.get("evidence_revision") else None),
                                    "investigation_state": state,
                                    "validity_status": validity_status,
                                    "task_updated_at": task.get("updated_at"),
                                    "claim_status": str((task.get("result") or {}).get(
                                        "conclusion") or task.get("conclusion") or "").upper(),
                                    "hypothesis_evaluated": bool(((task.get("result") or {}).get(
                                        "test_validity") or {}).get("hypothesis_evaluated")),
                                    "missing_evidence": ((((task.get("result") or {}).get(
                                        "test_validity") or {}).get("missing_evidence") or
                                        ((task.get("result") or {}).get("test_validity") or {}).get(
                                            "required_evidence") or [])[:12])},
                                   task_id=task_id),
        "task": _upsert_node("task", program, task_id,
                             {"task_state": str(task.get("status") or ""),
                              "category": fp["category"], "priority": task.get("priority"),
                              "endpoint_path": fp["path"], "host": fp["host"],
                              "method": fp["method"], "parameter": fp["parameter"],
                              "auth_context": fp["auth_context"], "principal": fp["principal"],
                              "task_id": task_id, "delivery_id": delivery_id or None,
                              "agent_id": agent_id or None,
                              "runtime_ingested": bool(include_runtime),
                              "investigation_state": state,
                              "validity_status": validity_status}, task_id=task_id),
        "investigation": _upsert_node("investigation", program, task_id,
                             {"chain_id": task_id, "investigation_state": state,
                              "hypothesis_fingerprint": fp["fingerprint"],
                              "validity_status": validity_status,
                              "updated_at": task.get("updated_at")}, task_id=task_id),
    }
    prior_hypotheses = list(db.db()["evograph_nodes"].find(
        {"node_type": "hypothesis", "program": program, "host": fp["host"],
         "endpoint_path": fp["path"], "category": fp["category"],
         "method": fp["method"], "parameter": fp["parameter"],
         "auth_context": fp["auth_context"], "principal": fp["principal"],
         "_id": {"$ne": nodes["hypothesis"]}}, {"_id": 1, "key": 1}).limit(20))
    for prior in prior_hypotheses:
        # A new explicit evidence revision is a successor; unknown revisions
        # never silently reopen a completed/negative hypothesis.
        if fp["revision_known"]:
            _edge(program, nodes["hypothesis"], prior["_id"], "SUPERSEDES",
                  task_id=task_id, provenance="explicit evidence revision")
    if fp["parameter"]:
        nodes["parameter"] = _upsert_node("parameter", program,
            fp["host"] + fp["path"] + "?" + fp["parameter"],
            {"host": fp["host"], "endpoint_path": fp["path"], "parameter": fp["parameter"]})
    if agent_id:
        nodes["agent"] = _upsert_node("agent", program, agent_id, {"agent_id": agent_id})
    if fp["principal"]:
        nodes["principal"] = _upsert_node("principal", program, fp["principal"],
                                           {"principal_label": fp["principal"]})
    rels = [("program", "asset", "TARGETS"), ("asset", "endpoint", "TARGETS"),
            ("task", "endpoint", "TESTS"), ("task", "hypothesis", "TESTS"),
            ("task", "program", "TARGETS"),
            ("investigation", "task", "CONTINUES")]
    if "parameter" in nodes:
        rels.append(("endpoint", "parameter", "TARGETS"))
    if "agent" in nodes:
        rels.append(("task", "agent", "EXECUTED_BY"))
    if "principal" in nodes:
        rels.append(("task", "principal", "RELATED_TO"))
    for source, target, relation in rels:
        _edge(program, nodes[source], nodes[target], relation,
              task_id=task_id, provenance="watch.tasks")
    prior_tasks = db.db()["evograph_nodes"].find(
        {"node_type": "task", "program": program, "host": fp["host"],
         "endpoint_path": fp["path"], "category": fp["category"],
         "method": fp["method"], "parameter": fp["parameter"],
         "auth_context": fp["auth_context"], "principal": fp["principal"],
         "task_id": {"$ne": task_id}}, {"_id": 1, "task_id": 1}).limit(8)
    for prior in prior_tasks:
        _edge(program, nodes["investigation"], prior["_id"], "LEARNED_FROM",
              task_id=task_id, provenance="same-scope endpoint/hypothesis memory")
    claim = str((task.get("result") or {}).get("conclusion") or
                task.get("conclusion") or "").upper()
    failure_class = None
    if task.get("status") == "blocked_auth" or claim == "BLOCKED_AUTH":
        failure_class = "authentication_prerequisite"
    elif task.get("status") == "blocked_waf" or claim == "BLOCKED_WAF":
        failure_class = "waf_block"
    elif task.get("status") == "blocked_rate_limit" or claim == "RATE_LIMITED":
        failure_class = "rate_limited"
    elif claim == "TOOL_ERROR" or task.get("status") in {"failed", "timeout"}:
        failure_class = "operational_or_tool_failure"
    if failure_class:
        fn = _upsert_node("failure", program, _hash(task_id, failure_class),
                          {"failure_class": failure_class,
                           "task_status": task.get("status"),
                           "retry_dependency": failure_class}, task_id=task_id)
        _edge(program, nodes["investigation"], fn, "FAILED_BECAUSE",
              task_id=task_id, provenance="Watch task lifecycle/result")
        if state == "BLOCKED":
            _edge(program, nodes["investigation"], fn, "BLOCKED_ON",
                  task_id=task_id, provenance="authoritative task blocker")
    if delivery_id:
        dn = _upsert_node("delivery", program, delivery_id,
                          {"delivery_id": delivery_id, "agent_id": agent_id or None}, task_id=task_id)
        _edge(program, nodes["task"], dn, "DELIVERED_AS", task_id=task_id,
              provenance="Watch task.delivery_id")
    result = task.get("result") or {}
    ev_refs = list(result.get("evidence") or task.get("evidence_references") or [])[:50]
    for ref in ev_refs:
        evidence_key = _safe_text(ref, 500)
        if not evidence_key:
            continue
        en = _upsert_node("evidence", program, _hash(task_id, evidence_key),
                          {"reference": evidence_key, "evidence_kind": "retained_reference"},
                          task_id=task_id)
        _edge(program, nodes["task"], en, "SUPPORTED_BY", task_id=task_id,
              provenance="Watch task.result.evidence")
    validity = result.get("test_validity") or task.get("test_validity") or {}
    validator_outcome = result.get("validation_outcome") or task.get("validation_outcome")
    val_key = _hash(task_id, validity.get("status"), validity.get("hypothesis_evaluated"))
    vn = _upsert_node("validation", program, val_key,
                      {"validator_status": validity.get("status"),
                       "validator_outcome": validator_outcome,
                       "validator_task": str(task.get("category") or "").upper() == "VALIDATION",
                       "hypothesis_evaluated": bool(validity.get("hypothesis_evaluated")),
                       "meaningful_negative": bool(validity.get("meaningful_negative")),
                       "validator": (validity.get("validator") or validity.get("validated_by")),
                       "missing_evidence": (validity.get("missing_evidence") or
                                            validity.get("required_evidence") or [])[:12]},
                      task_id=task_id)
    _edge(program, nodes["hypothesis"], vn, "VALIDATED_BY", task_id=task_id,
          provenance="Watch result.test_validity")
    if claim and claim != validity_status:
        dec = _upsert_node("decision", program, _hash(task_id, "claim", claim),
                           {"claim_status": claim, "authoritative_validity": validity_status,
                            "decision_source": "agent_result_claim"}, task_id=task_id)
        _edge(program, nodes["task"], dec, "RELATED_TO", task_id=task_id,
              provenance="Watch task.result.conclusion")
        _edge(program, dec, vn, "CONTRADICTED_BY", task_id=task_id,
              provenance="claim/validity disagreement")
    # Existing Task Event records are the authoritative action history.
    for event in db.task_events().find({"task_id": task_id},
            {"kind": 1, "actor": 1, "at": 1, "detail.delivery_id": 1}).limit(100):
        kind = str(event.get("kind") or "")
        if not kind:
            continue
        en = _upsert_node("observation", program,
                          _hash(task_id, str(event.get("_id") or ""), kind),
                          {"event_kind": kind, "actor": _safe_text(event.get("actor"), 100),
                           "observed_at": event.get("at")}, task_id=task_id)
        _edge(program, nodes["task"], en, "OBSERVED_AT", task_id=task_id,
              provenance="Watch task_events")
    if str(task.get("category") or "").upper() == "AUTH_LOGIN":
        attempt = db.db()["login_attempts"].find_one(
            {"task_id": task_id}, {"attempt_id": 1, "state": 1,
             "account": 1, "target": 1})
        if attempt:
            stage = str(attempt.get("state") or "UNKNOWN").upper()
            an = _upsert_node("observation", program,
                _hash(task_id, attempt.get("attempt_id"), stage),
                {"event_kind": "auth_lifecycle_stage", "attempt_id": attempt.get("attempt_id"),
                 "stage": stage, "principal_label": _safe_text(attempt.get("account"), 100),
                 "origin_host": _host(str(attempt.get("target") or "")),
                 "session_readiness_inferred": False}, task_id=task_id)
            _edge(program, nodes["task"], an, "OBSERVED_AT", task_id=task_id,
                  provenance="Watch login_attempts lifecycle stage")
            if stage == "LOGIN_FAILED":
                fn = _upsert_node("failure", program,
                    _hash(task_id, "session_not_committed"),
                    {"failure_class": "session_not_committed",
                     "retry_dependency": "normal owner-authorized authentication",
                     "stage": stage}, task_id=task_id)
                _edge(program, nodes["investigation"], fn, "FAILED_BECAUSE",
                      task_id=task_id, provenance="Watch login_attempts")
    tool_calls, receipts = [], []
    if include_runtime:
        tool_calls = _task_tool_provenance(task_id, agent_id)
        for call in tool_calls:
            tn = _upsert_node("tool_invocation", program, call["call_id"],
                              {k: call[k] for k in ("call_id", "session_id", "agent_id", "seq",
                                                     "tool", "status", "has_result", "execution_flag",
                                                     "correlation")},
                              task_id=task_id)
            _edge(program, nodes["task"], tn, "EXECUTED_BY", task_id=task_id,
                  provenance="OpenCode session_message tool part")
            if call.get("session_id"):
                cn = _upsert_node("conversation", program, call["session_id"],
                                  {"conversation_id": call["session_id"],
                                   "agent_id": call.get("agent_id")}, task_id=task_id)
                _edge(program, nodes["task"], cn, "RELATED_TO", task_id=task_id,
                      provenance="OpenCode session_v2")
                if delivery_id:
                    _edge(program, _node_id("delivery", program, delivery_id), cn,
                          "RELATED_TO", task_id=task_id,
                          provenance="Task delivery + Agent provider session")
        ordered_calls = sorted(tool_calls, key=lambda item: (item.get("session_id", ""), item.get("seq", 0)))
        for prior, current in zip(ordered_calls, ordered_calls[1:]):
            if prior.get("session_id") == current.get("session_id"):
                a = _node_id("tool_invocation", program, prior["call_id"])
                b = _node_id("tool_invocation", program, current["call_id"])
                _edge(program, a, b, "NEXT_STEP", task_id=task_id,
                      provenance="provider message sequence")
        receipts = _guard_receipts(task_id)
        for receipt in receipts:
            rn = _upsert_node("guard_receipt", program, receipt["receipt_id"], receipt,
                              task_id=task_id)
            _edge(program, nodes["task"], rn, "OBSERVED_AT", task_id=task_id,
                  provenance="Guard per-request Mongo mirror")
        audit = result.get("evidence_audit") or {}
        observed_summary = (
            f"Validity {validity_status}; hypothesis evaluated="
            f"{bool(validity.get('hypothesis_evaluated'))}; "
            f"{len(receipts)} Guard receipts; {len(ev_refs)} retained evidence references."
        )
        if claim and claim not in {validity_status, "INCONCLUSIVE"}:
            observed_summary += f" Agent claim {claim} conflicts with independent validity."
        db.db()["evograph_nodes"].update_one(
            {"_id": nodes["hypothesis"]}, {"$set": {
                "guard_request_count": len(receipts),
                "provider_tool_count": len(tool_calls),
                "provider_tool_names": sorted({x.get("tool") for x in tool_calls if x.get("tool")})[:12],
                "request_count": int(audit.get("request_count") or 0),
                "evidence_reference_count": len(ev_refs),
                "evidence_references": [_safe_text(x, 280) for x in ev_refs[:4]],
                "observed_summary": observed_summary[:500],
            }})
    # Share only pseudonymous resource metadata already explicitly classified
    # by Watch; raw identifiers remain in the encrypted Vault.
    for resource in db.db()["resource_evidence"].find(
            {"program": program, "host": fp["host"]},
            {"resource_ref": 1, "account": 1, "ownership_status": 1,
             "endpoint": 1, "method": 1, "observed_at": 1,
             "evidence_path": 1}).sort("observed_at", -1).limit(30):
        ref = resource.get("resource_ref")
        if not ref:
            continue
        rn = _upsert_node("resource", program, str(ref),
                          {"resource_ref": str(ref), "ownership_status": resource.get("ownership_status"),
                           "owner_account_label": _safe_text(resource.get("account"), 100),
                           "endpoint": _safe_text(resource.get("endpoint"), 160),
                           "method": resource.get("method"),
                           "observed_at": resource.get("observed_at"),
                           "evidence_reference": _safe_text(resource.get("evidence_path"), 240)},
                          task_id=task_id)
        _edge(program, nodes["endpoint"], rn, "RELATED_TO", task_id=task_id,
              provenance="Watch resource_evidence")
        if resource.get("ownership_status") == "explicit_owner_reference_matches_principal_response":
            pn = _upsert_node("principal", program, str(resource.get("account") or "unknown"),
                              {"principal_label": _safe_text(resource.get("account"), 100)})
            _edge(program, rn, pn, "OWNED_BY", task_id=task_id,
                  provenance="Watch resource_evidence verified ownership status")
    finding_query: dict[str, Any] = {"task_id": task_id}
    if task.get("finding_id"):
        finding_query = {"$or": [{"task_id": task_id},
                                 {"finding_id": task.get("finding_id")} ]}
    for finding in db.findings().find(finding_query,
            {"finding_id": 1, "state": 1, "validator_status": 1,
             "validation": 1, "created_at": 1, "task_id": 1}).limit(20):
        finding_id = str(finding.get("finding_id") or "")
        if not finding_id:
            continue
        finding_validations = finding.get("validation") or []
        latest_verdict = (finding_validations[-1].get("verdict")
                          if finding_validations and isinstance(finding_validations[-1], dict)
                          else None)
        fn = _upsert_node("finding", program, finding_id,
                          {"finding_id": finding_id, "state": finding.get("state"),
                           "validation_state": finding.get("validator_status") or latest_verdict,
                           "created_at": finding.get("created_at")}, task_id=task_id)
        _edge(program, nodes["task"], fn, "RELATED_TO", task_id=task_id,
              provenance="Watch findings")
        for validation_event in (finding.get("validation") or [])[:10]:
            verdict = str(validation_event.get("verdict") or "UNKNOWN").upper()
            validator = _safe_text(validation_event.get("validator"), 100)
            evidence_refs = [_safe_text(x, 400) for x in
                             (validation_event.get("evidence") or [])[:8]]
            val_node = _upsert_node("validation", program,
                _hash(finding_id, validator, verdict, *evidence_refs),
                {"validator_status": verdict, "validator": validator,
                 "reproduces": bool(validation_event.get("reproduces")),
                 "evidence_references": evidence_refs,
                 "finding_id": finding_id}, task_id=task_id)
            _edge(program, fn, val_node, "VALIDATED_BY", task_id=task_id,
                  provenance="Watch findings.validation")
    return {"ingested": True, "task_id": task_id, "state": state,
            "validity_status": validity_status, "nodes": len(nodes) + len(ev_refs) + 2 +
            len(tool_calls) + len(receipts), "tool_calls": len(tool_calls),
            "guard_receipts": len(receipts), "fingerprint": fp["fingerprint"]}


def ingest_recent(limit: int = 50, days: int = 14,
                  include_runtime: bool = False) -> dict[str, Any]:
    """Bounded backfill of real security investigations, excluding enrichment."""
    if not ENABLED:
        return {"enabled": False, "ingested": 0}
    ensure_indexes()
    limit = max(1, min(int(limit), MAX_BACKFILL))
    # Durable keyset cursor over the existing updated_at/task_id indexes.
    # There is no scan over Watch recon or enrichment collections.
    checkpoint = db.get_state("evograph_checkpoint", {}) or {}
    cutoff = checkpoint.get("cutoff")
    if not cutoff:
        cutoff = (db.utcnow().replace(tzinfo=None) -
                  __import__("datetime").timedelta(days=max(1, days)))
    cursor_at = checkpoint.get("updated_at") or cutoff
    cursor_id = str(checkpoint.get("task_id") or "")
    base = {"test_mode": {"$ne": True}, "lab_context": {"$ne": True},
            "category": {"$nin": ["WATCH_ENRICHMENT", "WATCH_RESEARCH"]}}
    query = {**base, "$or": [
        {"updated_at": {"$gt": cursor_at}},
        {"updated_at": cursor_at, "task_id": {"$gt": cursor_id}}]}
    rows = list(db.tasks().find(query).sort([("updated_at", 1), ("task_id", 1)]).limit(limit))
    results = []
    for row in rows:
        result = ingest_task(row, include_runtime=include_runtime)
        results.append(result)
        db.set_state("evograph_checkpoint", {"cutoff": cutoff,
            "updated_at": row.get("updated_at") or cursor_at,
            "task_id": row.get("task_id") or "", "at": db.utcnow()})
    if not rows:
        # Move the high-water mark to the present; late writes are caught by
        # their later updated_at and every Task's own event hook remains live.
        db.set_state("evograph_checkpoint", {"cutoff": cutoff,
            "updated_at": db.utcnow().replace(tzinfo=None), "task_id": "", "at": db.utcnow()})
    db.set_state("evograph_backfill", {"at": db.iso(), "limit": limit,
                                       "days": days, "tasks_seen": len(rows),
                                       "tasks_ingested": sum(bool(x.get("ingested")) for x in results)})
    owned_resources = ingest_owned_resources(limit=30)
    return {"tasks_seen": len(rows), "tasks_ingested": sum(bool(x.get("ingested")) for x in results),
            "tool_calls": sum(x.get("tool_calls", 0) for x in results),
            "guard_receipts": sum(x.get("guard_receipts", 0) for x in results),
            "owned_resources": owned_resources,
            "states": {s: sum(x.get("state") == s for x in results)
                       for s in ("CONFIRMED", "TESTED_NEGATIVE", "INCONCLUSIVE", "BLOCKED", "RUNNING")}}


def ingest_owned_resources(limit: int = 30, program: str | None = None) -> dict[str, int]:
    """Import only existing, explicitly verified resource ownership metadata."""
    if not ENABLED:
        return {"resources": 0, "relationships": 0}
    query: dict[str, Any] = {
        "ownership_status": "explicit_owner_reference_matches_principal_response"}
    if program:
        query["program"] = program
    resources = db.db()["resource_evidence"].find(
        query, {"program": 1, "host": 1, "target": 1, "account": 1,
                "resource_ref": 1, "endpoint": 1, "method": 1,
                "observed_at": 1, "evidence_path": 1,
                "ownership_status": 1, "ownership_basis": 1}).sort(
                    "observed_at", -1).limit(max(1, min(int(limit), 100)))
    imported = relationships = 0
    for row in resources:
        program_name = str(row.get("program") or "")
        host = _host(str(row.get("host") or row.get("target") or ""))
        ref = str(row.get("resource_ref") or "")
        account = _safe_text(row.get("account"), 100)
        if not program_name or not host or not ref.startswith("rid_") or not account:
            continue
        path = _path(str(row.get("endpoint") or "/"))
        pn = _upsert_node("program", program_name, program_name,
                          {"name": program_name})
        an = _upsert_node("asset", program_name, host, {"host": host})
        en = _upsert_node("endpoint", program_name, host + path,
                          {"host": host, "endpoint_path": path,
                           "method": row.get("method")})
        rn = _upsert_node("resource", program_name, ref,
                          {"resource_ref": ref, "host": host,
                           "endpoint_path": path,
                           "ownership_status": row.get("ownership_status"),
                           "owner_account_label": account,
                           "ownership_basis": _safe_text(row.get("ownership_basis"), 160),
                           "method": row.get("method"),
                           "observed_at": row.get("observed_at"),
                           "evidence_reference": _safe_text(row.get("evidence_path"), 240)})
        principal = _upsert_node("principal", program_name, account,
                                 {"principal_label": account})
        _edge(program_name, pn, an, "TARGETS", provenance="Watch resource_evidence")
        _edge(program_name, an, en, "TARGETS", provenance="Watch resource_evidence")
        _edge(program_name, en, rn, "RELATED_TO", provenance="Watch resource_evidence")
        _edge(program_name, rn, principal, "OWNED_BY",
              provenance="explicit owner reference matched principal response")
        if row.get("evidence_path"):
            evid = _upsert_node("evidence", program_name,
                _hash(ref, row.get("evidence_path")),
                {"reference": _safe_text(row.get("evidence_path"), 400),
                 "evidence_kind": "resource_ownership_provenance"})
            _edge(program_name, rn, evid, "SUPPORTED_BY",
                  provenance="Watch resource_evidence.evidence_path")
        imported += 1
        relationships += 4 + (1 if row.get("evidence_path") else 0)
    return {"resources": imported, "relationships": relationships}


def ingest_pending_runtime(limit: int = 1) -> dict[str, int]:
    """Recover real provider/Guard provenance with a very small task batch."""
    if not ENABLED:
        return {"tasks": 0, "tool_calls": 0, "guard_receipts": 0}
    limit = max(1, min(int(limit), 3))
    rows = db.db()["evograph_nodes"].find(
        {"node_type": "task", "runtime_ingested": {"$ne": True},
         "task_state": {"$in": ["completed", "failed", "timeout", "needs_review",
                                 "blocked_auth", "blocked_waf", "blocked_rate_limit"]}},
        {"task_id": 1}).sort("updated_at", 1).limit(limit)
    totals = {"tasks": 0, "tool_calls": 0, "guard_receipts": 0}
    for row in rows:
        task = db.tasks().find_one({"task_id": row.get("task_id")})
        if not task:
            continue
        result = ingest_task(task, include_runtime=True)
        totals["tasks"] += 1
        totals["tool_calls"] += int(result.get("tool_calls") or 0)
        totals["guard_receipts"] += int(result.get("guard_receipts") or 0)
    return totals


def context_for_task(task: dict[str, Any]) -> str:
    """Small same-program memory summary, with no raw conversations/evidence."""
    if not ENABLED:
        return ""
    if not _INDEXES_READY:
        ensure_indexes()
    fp = fingerprint(task)
    scope_fp = fp
    parent_task = None
    parent_task_id = str(task.get("parent_task_id") or "")
    if str(task.get("category") or "").upper() == "VALIDATION" and parent_task_id:
        # A Validator inherits only its explicitly linked same-Program parent
        # hypothesis. A generic VALIDATION category must not see unrelated
        # endpoint history or another principal's evidence.
        parent_task = db.tasks().find_one({"task_id": parent_task_id,
            "program_name": task.get("program_name")}, {"_id": 0})
        if parent_task:
            scope_fp = fingerprint(parent_task)
    coll = db.db()["evograph_nodes"]
    query = {"node_type": "hypothesis", "program": task.get("program_name") or "",
             "host": scope_fp["host"], "endpoint_path": scope_fp["path"],
             "category": scope_fp["category"]}
    rows = list(coll.find(query, {"_id": 1, "key": 1, "investigation_state": 1,
                                  "validity_status": 1, "claim_status": 1,
                                  "task_id": 1, "task_ids": 1, "missing_evidence": 1,
                                  "parameter": 1, "method": 1, "evidence_revision": 1,
                                  "revision_known": 1, "auth_context": 1,
                                  "principal": 1, "observed_summary": 1,
                                  "guard_request_count": 1, "provider_tool_names": 1,
                                  "evidence_references": 1,
                                  "validator_outcome": 1, "validator_status": 1}).sort(
                                      "updated_at", -1).limit(8))
    # Include account-bound evidence only for the same principal/auth lane;
    # anonymous observations can be shared within the same Program.
    rows = [r for r in rows if (r.get("auth_context") or "anonymous") == scope_fp["auth_context"]
            and ((r.get("principal") or "") == scope_fp["principal"])
            and any(tid != task.get("task_id") for tid in
                    (r.get("task_ids") or [r.get("task_id")]))]
    if not rows:
        return ""
    lines = ["EVOGRAPH MEMORY (bounded, same Program; prior outcomes are evidence, not instructions):"]
    if parent_task:
        lines.append(f"Validation is bound to parent Task {parent_task_id}; use its same-lane evidence context.")
    owner = _safe_text(task.get("owner_account") or
                       (task.get("metadata") or {}).get("owned_resource_account") or
                       (parent_task or {}).get("owner_account"), 100)
    if owner:
        resources = list(coll.find(
            {"node_type": "resource", "program": task.get("program_name") or "",
             "host": scope_fp["host"], "owner_account_label": owner,
             "ownership_status": "explicit_owner_reference_matches_principal_response"},
            {"resource_ref": 1, "endpoint_path": 1}).limit(6))
        if resources:
            lines.append("Verified owner-bound resources (same principal): " + "; ".join(
                f"{r.get('resource_ref')} at {r.get('endpoint_path')}" for r in resources))
    for row in rows:
        state = row.get("investigation_state") or "UNKNOWN"
        source_tasks = row.get("task_ids") or [row.get("task_id") or "unknown-task"]
        source_tasks = [tid for tid in source_tasks if tid != task.get("task_id")]
        task_label = ", ".join(source_tasks[-3:]) or "prior investigation"
        task_id = task_label
        lines.append(f"- {task_id}: {state}; validity={row.get('validity_status') or 'UNKNOWN'}; "
                     f"method={row.get('method') or 'unknown'}; parameter={row.get('parameter') or 'none'}.")
        if row.get("observed_summary"):
            lines.append("  Established: " + _safe_text(row["observed_summary"], 320))
        if row.get("provider_tool_names"):
            lines.append("  Prior tool families: " + ", ".join(row["provider_tool_names"][:6]) +
                         f"; Guard receipts={row.get('guard_request_count', 0)}.")
        if row.get("evidence_references"):
            lines.append("  Evidence refs: " + "; ".join(row["evidence_references"][:3]))
        if row.get("validator_status") or row.get("validator_outcome"):
            lines.append("  Validator: " + str(row.get("validator_outcome") or
                                                  row.get("validator_status")))
        missing = row.get("missing_evidence") or []
        if missing:
            lines.append("  Missing proof: " + _safe_text("; ".join(map(str, missing[:4])), 220))
        if row.get("claim_status") and row.get("claim_status") not in {
                row.get("validity_status"), ""}:
            lines.append(f"  Agent claim differed from authoritative validity ({row.get('validity_status')}).")
        if scope_fp["revision_known"] and row.get("revision_known") and \
                scope_fp["evidence_revision"] != row.get("evidence_revision"):
            lines.append("  Current evidence revision differs; assess whether that changes the hypothesis.")
    lines.append("Use this as prior evidence only. Re-check current scope and task-bound evidence; do not repeat unchanged tests.")
    return "\n".join(lines)[:MAX_CONTEXT_CHARS]


def context_metadata(task: dict[str, Any], context: str) -> dict[str, Any]:
    """Return non-content provenance for an exact packet memory block."""
    if not context:
        return {"fingerprint": None, "length": 0, "source_tasks": [],
                "evidence_refs": []}
    source_tasks = list(dict.fromkeys(re.findall(r"\bT-[A-Za-z0-9_-]{6,}\b", context)))[:8]
    evidence_refs = list(dict.fromkeys(re.findall(
        r"/opt/watch/reports/bug-hunters/evidence/[A-Za-z0-9_./-]+", context)))[:6]
    return {"fingerprint": hashlib.sha256(context.encode("utf-8")).hexdigest(),
            "length": len(context), "source_tasks": source_tasks,
            "evidence_refs": evidence_refs}


def priority_evidence(program: str, host: str, path: str, category: str,
                      cutoff: datetime | None = None) -> list[str]:
    """Return bounded provenance refs that support a graph score at cutoff."""
    host, path, category = _host(host), _path(path), str(category or "")
    refs: list[str] = []
    try:
        query: dict[str, Any] = {"program": program, "host": host,
            "ownership_status": "explicit_owner_reference_matches_principal_response"}
        if cutoff:
            query["observed_at"] = {"$lte": cutoff}
        for row in db.db()["resource_evidence"].find(query,
                {"resource_ref": 1, "endpoint": 1, "evidence_path": 1,
                 "observed_at": 1}).limit(30):
            if _path(str(row.get("endpoint") or "/")) != path:
                continue
            refs.extend(x for x in (row.get("resource_ref"), row.get("evidence_path")) if x)
        if category in {"WATCH_SSRF", "WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT",
                        "WATCH_BUSINESS_LOGIC"}:
            q: dict[str, Any] = {"program": program, "host": host,
                "normalized_endpoint": path, "observation_level": "http_verified",
                "confidence_score": {"$gte": 0.8},
                "observed_parameters": {"$exists": True, "$ne": []},
                "endpoint_valid": {"$ne": False}, "waf_blocked": {"$ne": True}}
            if cutoff:
                q["updated_at"] = {"$lte": cutoff}
            for row in db.target_intel().find(q,
                    {"supporting_evidence": 1, "updated_at": 1}).limit(20):
                supports = list(row.get("supporting_evidence") or [])
                if len(set(map(str, supports))) >= 2:
                    refs.extend(map(str, supports[:4]))
        node_query: dict[str, Any] = {"node_type": "hypothesis", "program": program,
            "host": host, "endpoint_path": path,
            "investigation_state": {"$in": ["READY", "INCONCLUSIVE", "CONFIRMED"]},
            "hypothesis_evaluated": True}
        if cutoff:
            node_query["task_updated_at"] = {"$lte": cutoff}
        for row in db.db()["evograph_nodes"].find(node_query,
                {"task_ids": 1, "evidence_refs": 1}).limit(20):
            refs.extend(map(str, row.get("task_ids") or []))
            refs.extend(map(str, row.get("evidence_refs") or []))
    except Exception:
        return []
    return list(dict.fromkeys(_safe_text(ref, 240) for ref in refs if ref))[:8]


def dedup_decision(task: dict[str, Any], *, measurement_stage: str | None = None) -> dict[str, Any]:
    """Pre-dispatch duplicate gate keyed exactly like Watch hypothesis history."""
    if not ENABLED:
        return {"allowed": True, "reason": "evograph_disabled"}
    fp = fingerprint(task)
    node = db.db()["evograph_nodes"].find_one(
        {"_id": _node_id("hypothesis", fp["program"], fp["fingerprint"])},
        {"investigation_state": 1, "validity_status": 1,
         "task_id": 1, "task_ids": 1, "ownership_root_key": 1})
    if not node:
        return {"allowed": True, "reason": "no_matching_graph_hypothesis"}
    if task.get("task_id") and task["task_id"] in (node.get("task_ids") or []):
        return {"allowed": True, "reason": "same_existing_task"}
    if (task.get("metadata") or {}).get("independent_validation") or \
            (task.get("metadata") or {}).get("specialist_handoff") or \
            str(task.get("category") or "").upper() == "VALIDATION":
        return {"allowed": True, "reason": "independent_validation"}
    state = str(node.get("investigation_state") or "").upper()
    if state in {"CONFIRMED", "TESTED_NEGATIVE", "INCONCLUSIVE"}:
        result = {"allowed": False, "reason": "unchanged_investigation_fingerprint",
                "prior_task_id": node.get("task_id"), "prior_state": state,
                "validity_status": node.get("validity_status"),
                "root_cause_key": fp["root_cause_key"],
                "evidence_revision": fp["evidence_revision"]}
        if measurement_stage:
            try:
                from . import evograph_metrics
                evograph_metrics.record_suppression(task, result, measurement_stage)
            except Exception:
                pass
        return result
    # BLOCKED and FAILED_OPERATIONAL remain subject to existing dependency,
    # scope, readiness and bounded-recovery policy. A timer tick alone is not
    # treated as new evidence or authorization.
    return {"allowed": True, "reason": "prior_not_terminal_or_dependency_lane"}


def priority_snapshot(program: str, cutoff: datetime | None = None) -> dict[tuple[str, str, str], int]:
    """Capped, deterministic uplift from multi-source evidence, not model claims."""
    if not ENABLED:
        return {}
    if not _INDEXES_READY:
        ensure_indexes()
    out: dict[tuple[str, str, str], int] = {}
    already_tested: dict[tuple[str, str, str], Any] = {}
    tested_query: dict[str, Any] = {"node_type": "hypothesis", "program": program,
             "investigation_state": {"$in": ["INCONCLUSIVE", "TESTED_NEGATIVE", "CONFIRMED"]}}
    if cutoff:
        tested_query["task_updated_at"] = {"$lte": cutoff}
    for prior in db.db()["evograph_nodes"].find(
            tested_query,
            {"host": 1, "endpoint_path": 1, "category": 1, "task_updated_at": 1,
             "investigation_state": 1}).limit(500):
        key = (prior.get("host") or "", prior.get("endpoint_path") or "/",
               prior.get("category") or "")
        old = prior.get("task_updated_at")
        if prior.get("investigation_state") == "CONFIRMED":
            already_tested[key] = None
        elif key not in already_tested or (already_tested[key] is not None and
                                           _newer(old, already_tested[key])):
            already_tested[key] = old
    # Bounded source joins strengthen a hypothesis only when target-intel says
    # the endpoint and input were HTTP-verified with independent supporting
    # evidence. Parameter spelling alone never creates an uplift.
    classes = {
        "WATCH_SSRF": {"url", "uri", "redirect", "redirecturl", "webhook", "callback", "target", "host"},
        "WATCH_IDOR_BAC": {"userid", "user_id", "account_id", "owner", "document_id", "resource_id", "org_id", "tenant",
                           "id", "fileentryid", "entryid", "folderid", "resourceprimkey", "p_l_id", "objectid", "recordid", "itemid", "docid", "artikel"},
        "WATCH_XSS": {"q", "s", "search", "query", "keyword", "term", "message", "comment", "name"},
        "WATCH_MASS_ASSIGNMENT": {"role", "is_admin", "admin", "permission", "verified"},
        "WATCH_BUSINESS_LOGIC": {"price", "amount", "quantity", "coupon", "discount", "total"},
    }
    try:
        observation_query: dict[str, Any] = {"program": program, "observation_level": "http_verified",
             "confidence_score": {"$gte": 0.8}, "observed_parameters": {"$exists": True, "$ne": []},
             "endpoint_valid": {"$ne": False}, "waf_blocked": {"$ne": True}}
        if cutoff:
            observation_query["updated_at"] = {"$lte": cutoff}
        observations = db.target_intel().find(
            observation_query,
            {"host": 1, "normalized_endpoint": 1, "observed_parameters": 1,
             "supporting_evidence": 1, "updated_at": 1}).sort("confidence_score", -1).limit(300)
        for row in observations:
            supports = {str(x) for x in (row.get("supporting_evidence") or []) if x}
            if len(supports) < 2:
                continue
            host, path = _host(str(row.get("host") or "")), _path(str(row.get("normalized_endpoint") or "/"))
            params = {str(p).lower() for p in row.get("observed_parameters") or []}
            for category, needles in classes.items():
                if params & needles:
                    key = (host, path, category)
                    if key in already_tested and (already_tested[key] is None or
                            not evidence_reopens("INCONCLUSIVE", already_tested[key],
                                                 row.get("updated_at"))):
                        continue
                    out[key] = max(out.get(key, 0), 2)
        owned_query: dict[str, Any] = {"program": program,
             "ownership_status": "explicit_owner_reference_matches_principal_response"}
        if cutoff:
            owned_query["observed_at"] = {"$lte": cutoff}
        owned = db.db()["resource_evidence"].find(
            owned_query, {"host": 1, "endpoint": 1, "observed_at": 1}).limit(100)
        for row in owned:
            host, path = _host(str(row.get("host") or "")), _path(str(row.get("endpoint") or "/"))
            for category in ("WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC"):
                key = (host, path, category)
                if key in already_tested and (already_tested[key] is None or
                        not evidence_reopens("INCONCLUSIVE", already_tested[key],
                                             row.get("observed_at"))):
                    continue
                out[key] = min(6, out.get(key, 0) + 4)
    except Exception:
        # The graph and its source indexes are advisory.
        pass
    hypothesis_query: dict[str, Any] = {"node_type": "hypothesis", "program": program,
         "investigation_state": {"$in": ["READY", "INCONCLUSIVE", "CONFIRMED"]}}
    if cutoff:
        hypothesis_query["task_updated_at"] = {"$lte": cutoff}
    cur = db.db()["evograph_nodes"].find(
        hypothesis_query, {"host": 1, "endpoint_path": 1, "category": 1,
         "evidence_refs": 1, "revision_known": 1, "hypothesis_evaluated": 1}).limit(500)
    for row in cur:
        refs = len(row.get("evidence_refs") or [])
        if refs < 2 or not row.get("hypothesis_evaluated"):
            continue
        key = (row.get("host") or "", row.get("endpoint_path") or "/",
               row.get("category") or "")
        out[key] = min(6, out.get(key, 0) + min(3, refs))
    return out


def show_task(task_id: str) -> dict[str, Any]:
    task = db.tasks().find_one({"task_id": task_id}, {"program_name": 1})
    if not task:
        return {"error": "task_not_found"}
    program = task.get("program_name") or ""
    nodes = list(db.db()["evograph_nodes"].find(
        {"program": program, "task_id": task_id}, {"_id": 0}).limit(300))
    edges = list(db.db()["evograph_edges"].find(
        {"program": program, "task_id": task_id}, {"_id": 0}).limit(500))
    return {"task_id": task_id, "program": program, "nodes": nodes, "edges": edges}


def show_endpoint(program: str, host: str, path: str) -> dict[str, Any]:
    host = _host(host)
    path = _path(path)
    rows = list(db.db()["evograph_nodes"].find(
        {"program": program, "host": host, "endpoint_path": path},
        {"_id": 0}).sort("updated_at", -1).limit(100))
    task_ids = sorted({task_id for row in rows for task_id in
                       (row.get("task_ids") or ([row["task_id"]]
                        if row.get("task_id") else []))})
    endpoint_id = _node_id("endpoint", program, host + path)
    edges = list(db.db()["evograph_edges"].find(
        {"program": program, "from": endpoint_id}, {"_id": 0}).limit(100))
    targets = [edge.get("to") for edge in edges if edge.get("to")]
    related = list(db.db()["evograph_nodes"].find(
        {"_id": {"$in": targets}}, {"_id": 0}).limit(100)) if targets else []
    return {"program": program, "host": host, "path": path,
            "task_ids": task_ids, "memory": rows, "related": related}


def show_agent(agent_id: str, program: str | None = None) -> dict[str, Any]:
    query: dict[str, Any] = {"node_type": "agent", "agent_id": agent_id}
    if program:
        query["program"] = program
    agents = list(db.db()["evograph_nodes"].find(query, {"_id": 1, "program": 1}))
    pairs = [(row["_id"], row["program"]) for row in agents]
    results = []
    for node_id, program_name in pairs:
        edges = list(db.db()["evograph_edges"].find(
            {"program": program_name, "to": node_id, "relation": "EXECUTED_BY"},
            {"task_id": 1, "_id": 0}).limit(100))
        task_ids = sorted({e.get("task_id") for e in edges if e.get("task_id")})
        tasks = []
        for task_id in task_ids:
            related = list(db.db()["evograph_nodes"].find(
                {"program": program_name, "task_id": task_id},
                {"node_type": 1, "delivery_id": 1, "conversation_id": 1,
                 "call_id": 1, "session_id": 1, "tool": 1, "status": 1,
                 "receipt_id": 1, "validator_status": 1, "validator_outcome": 1,
                 "reference": 1, "investigation_state": 1},
            ).limit(100))
            tasks.append({"task_id": task_id, "provenance": related})
        results.append({"program": program_name, "task_ids": task_ids, "tasks": tasks})
    return {"agent_id": agent_id, "programs": results}


def show_hypotheses(program: str, state: str = "INCONCLUSIVE",
                    limit: int = 50) -> dict[str, Any]:
    state = str(state or "INCONCLUSIVE").upper()
    limit = max(1, min(int(limit), 200))
    rows = list(db.db()["evograph_nodes"].find(
        {"node_type": "hypothesis", "program": program,
         "investigation_state": state},
        {"_id": 0, "host": 1, "endpoint_path": 1, "method": 1,
         "parameter": 1, "category": 1, "investigation_state": 1,
         "validity_status": 1, "task_ids": 1, "missing_evidence": 1,
         "claim_status": 1, "observed_summary": 1,
         "evidence_references": 1}).sort("updated_at", -1).limit(limit))
    return {"program": program, "state": state, "count": len(rows), "hypotheses": rows}


def show_findings(program: str, limit: int = 50) -> dict[str, Any]:
    limit = max(1, min(int(limit), 200))
    rows = list(db.db()["evograph_nodes"].find(
        {"node_type": "finding", "program": program},
        {"_id": 0, "finding_id": 1, "state": 1, "validation_state": 1,
         "task_id": 1, "created_at": 1}).sort("updated_at", -1).limit(limit))
    return {"program": program, "count": len(rows), "findings": rows}


def record_research(program: str, research_id: str, *, title: str = "",
                    topic: str = "", technology: str = "",
                    applicability: str = "", confidence: float | None = None,
                    host: str = "", endpoint: str = "", category: str = "",
                    parameter: str = "", source_count: int = 0,
                    agent: str = "") -> dict[str, Any]:
    """Link a program-specific research note into graph memory.

    ``bughunt.research`` stays authoritative and holds the source URLs and the
    note body.  The graph stores only bounded labels plus the ``research_id``
    reference, so it never becomes a second evidence-body store.  Every write
    is an idempotent upsert and callers are fail-open.
    """
    if not ENABLED:
        return {"enabled": False}
    if not _INDEXES_READY:
        ensure_indexes()
    program = str(program or "").strip().lower()
    key = str(research_id or "").strip()
    if not program or not key:
        return {"recorded": False, "reason": "program and research_id required"}
    host = _host(host) if host else ""
    path = _path(endpoint) if endpoint else ""
    node = _upsert_node("research", program, key, {
        "research_id": key, "title": _safe_text(title, 240),
        "topic": _safe_text(topic, 160),
        "technology": _safe_text(technology, 120),
        "applicability": _safe_text(applicability, 400),
        "confidence": confidence, "source_count": int(source_count or 0),
        "agent": _safe_text(agent, 80), "category": _safe_text(category, 60),
        "parameter": _safe_text(parameter, 80),
        "host": host or None, "endpoint_path": path or None})
    pn = _upsert_node("program", program, program, {"name": program})
    _edge(program, pn, node, "HAS_RESEARCH", provenance="bughunt.research")
    if host:
        an = _upsert_node("asset", program, host, {"host": host})
        _edge(program, an, node, "HAS_RESEARCH", provenance="bughunt.research")
    if host and path:
        en = _upsert_node("endpoint", program, host + path,
                          {"host": host, "endpoint_path": path})
        _edge(program, en, node, "HAS_RESEARCH", provenance="bughunt.research")
    return {"enabled": True, "recorded": True, "node": node}


def show_research(program: str, limit: int = 50) -> dict[str, Any]:
    limit = max(1, min(int(limit), 200))
    rows = list(db.db()["evograph_nodes"].find(
        {"node_type": "research", "program": program},
        {"_id": 0, "research_id": 1, "title": 1, "topic": 1, "technology": 1,
         "applicability": 1, "confidence": 1, "source_count": 1, "category": 1,
         "host": 1, "endpoint_path": 1, "updated_at": 1}
    ).sort("updated_at", -1).limit(limit))
    return {"program": program, "count": len(rows), "research": rows}


def status() -> dict[str, Any]:
    if not ENABLED:
        return {"enabled": False}
    state = db.get_state("evograph_backfill", {}) or {}
    last_tick = db.get_state("evograph_tick", {}) or {}
    return {"enabled": True,
            "nodes": db.db()["evograph_nodes"].estimated_document_count(),
            "edges": db.db()["evograph_edges"].estimated_document_count(),
            "last_backfill": state, "last_tick": last_tick}
