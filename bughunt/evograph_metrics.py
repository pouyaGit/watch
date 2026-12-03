"""Low-cost, evidence-linked EvoGraph effectiveness measurements.

All records are derived telemetry. This module does not create Tasks, invoke
Agents, query a target, or alter task/finding outcomes.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Any

from . import config, db, evograph

OPENBOT_DB = evograph.OPENCODE_DB
MAX_PENDING_DELIVERIES = 20
MAX_TRACE_SAMPLES = 20
_FUNNEL_INDEXES_READY = False


def _funnel_collection():
    global _FUNNEL_INDEXES_READY
    coll = db.db()["candidate_funnel"]
    if not _FUNNEL_INDEXES_READY:
        coll.create_index([("expire_at", 1)], expireAfterSeconds=0,
                          name="candidate_funnel_retention")
        coll.create_index([("program", 1), ("candidate_id", 1),
                           ("last_seen_at", -1)], name="candidate_funnel_lookup")
        _FUNNEL_INDEXES_READY = True
    return coll


def _funnel_id(program: str, candidate_id: str,
               evidence_revision: str) -> str:
    raw = "|".join((program, candidate_id, evidence_revision))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_capacity_funnel(snapshot_id: str, candidate_audit: list[dict[str, Any]],
                           candidate_skips: dict[str, str],
                           selected_items: list[dict[str, Any]],
                           created_items: list[dict[str, Any]], at: datetime | None = None
                           ) -> None:
    """Attach actual capacity/selection/task outcomes to gate-passed candidates."""
    coll = _funnel_collection()
    now = at or db.utcnow()
    selected = {str(row.get("candidate_id")): row for row in selected_items}
    created = {str(row.get("candidate_id")): row for row in created_items}
    for row in candidate_audit:
        if not row.get("gate_ok") or row.get("gate_action") != "hunt":
            continue
        cid = str(row.get("candidate_id") or "")
        program = str(row.get("program") or "")
        revision = str(row.get("evidence_fingerprint") or "")
        if not cid or not program or not revision:
            continue
        selection = selected.get(cid)
        task = created.get(cid)
        reason = candidate_skips.get(cid)
        stages = ["SCOPE_POOL", "HYPOTHESIS", "QUALITY_GATE", "CAPACITY_AUDIT"]
        if selection:
            stages.append("SCHEDULER_SELECTED")
        if task:
            stages.append("TASK_CREATED")
        coll.update_one({"_id": _funnel_id(program, cid, revision)}, {
            "$set": {"last_seen_at": now, "snapshot_id": snapshot_id,
                "last_capacity_reason": reason or ("task_created" if task else
                    "selected_without_task" if selection else "not_selected_capacity_or_fairness"),
                "selected": bool(selection), "task_id": (task or {}).get("task_id"),
                "program": program, "candidate_id": cid,
                "evidence_revision": revision, "category": row.get("category"),
                "host": row.get("host"), "path": row.get("path"),
                "gate_missing": row.get("gate_missing") or [],
                "evidence_refs": row.get("evidence_refs") or [],
                "priority": row.get("priority"),
                "expire_at": now + timedelta(days=30)},
            "$setOnInsert": {"first_seen_at": now, "observation_count": 0},
            "$inc": {"capacity_observation_count": 1},
            "$addToSet": {"stages": {"$each": stages}},
        }, upsert=True)


def _day(at: datetime | None = None) -> str:
    stamp = at or db.utcnow()
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc).strftime("%Y-%m-%d")


def _daily_key(at: datetime | None = None) -> str:
    return "evograph_metrics:" + _day(at)


def _merge_daily(at: datetime | None, counters: dict[str, int],
                 *, samples: list[dict[str, Any]] | None = None) -> None:
    key = _daily_key(at)
    inc = {f"value.counters.{name}": int(value) for name, value in counters.items() if value}
    update: dict[str, Any] = {"$set": {"updated_at": db.utcnow(), "date_utc": _day(at)}}
    if inc:
        update["$inc"] = inc
    if samples:
        update["$push"] = {"value.decision_samples": {
            "$each": samples[:MAX_TRACE_SAMPLES], "$slice": -MAX_TRACE_SAMPLES}}
    db.state().update_one({"_id": key}, update, upsert=True)


def record_candidate_trace(program: str, trace: list[dict[str, Any]],
                           at: datetime | None = None,
                           elapsed_ms: int | None = None,
                           snapshot_id: str = "") -> None:
    """Persist capped aggregates from the actual capacity ranking pass."""
    if not trace:
        return
    counts = {"candidate_evaluations": len(trace)}
    funnel_rows = []
    if elapsed_ms is not None:
        counts["candidate_scoring_elapsed_ms"] = max(0, int(elapsed_ms))
    samples = []
    for row in trace:
        ev = row.get("evograph") or {}
        category = str(row.get("category") or "")
        decision = str(row.get("decision") or "")
        decision_key = re.sub(r"[^a-z0-9]+", "_", decision.lower()).strip("_")
        if decision_key:
            counts[f"funnel_decision_{decision_key}"] = counts.get(
                f"funnel_decision_{decision_key}", 0) + 1
        for missing in row.get("gate_missing") or []:
            reason_key = re.sub(r"[^a-z0-9]+", "_", str(missing).lower()).strip("_")
            if reason_key:
                counts[f"gate_missing_{reason_key}"] = counts.get(
                    f"gate_missing_{reason_key}", 0) + 1
        # Count a security hypothesis as qualified only when the explicit
        # quality gate is open. A discovery handoff or a Hunter category by
        # itself is not evidence that a test is executable.
        if category != "WATCH_ENRICHMENT" and bool(row.get("gate_ok")) and \
                str(row.get("gate_action") or "") == "hunt":
            counts["quality_gate_qualified_security_candidates"] = counts.get(
                "quality_gate_qualified_security_candidates", 0) + 1
        # Keep a bounded per-fingerprint record for rejected as well as
        # released hypotheses. This makes the exclusion reason auditable
        # across ticks without retaining full URLs, response bodies, or chats.
        if len(funnel_rows) < 250 and row.get("candidate_id") and \
                row.get("evidence_revision"):
            funnel_rows.append(row)
        if category == "WATCH_ENRICHMENT" or str(row.get("gate_action") or "") == "enrichment":
            counts["enrichment_candidates"] = counts.get("enrichment_candidates", 0) + 1
        delta = int(ev.get("score_with_graph", 0)) - int(ev.get("score_without_graph", 0))
        if delta:
            counts["candidates_with_priority_change"] = counts.get("candidates_with_priority_change", 0) + 1
        if ev and bool(ev.get("eligible_with_graph")) != bool(ev.get("eligibility_without_graph")):
            counts["priority_eligibility_changes"] = counts.get("priority_eligibility_changes", 0) + 1
            if len(samples) < MAX_TRACE_SAMPLES:
                evidence_refs = evograph.priority_evidence(
                    program, str(row.get("host") or ""),
                    str(row.get("path") or "/"), category, cutoff=at)
                samples.append({"program": program,
                    "candidate_fingerprint": row.get("candidate_fingerprint"),
                    "host": row.get("host"), "path": row.get("path"),
                    "category": category,
                    "score_without_graph": ev.get("score_without_graph"),
                    "score_with_graph": ev.get("score_with_graph"),
                    "decision": decision,
                    "eligibility_without_graph": ev.get("eligibility_without_graph"),
                    "eligible_with_graph": ev.get("eligible_with_graph"),
                    "evidence_refs": evidence_refs,
                    "impact": "UNPROVEN_SCORE_CHANGE"})
    fingerprinted = sum(1 for row in trace if row.get("candidate_id") and
                        row.get("evidence_revision"))
    counts["candidate_trace_rows_with_fingerprint"] = fingerprinted
    counts["candidate_trace_rows_capped_out"] = max(
        0, fingerprinted - len(funnel_rows))
    counts["candidate_trace_rows_without_fingerprint"] = max(
        0, len(trace) - fingerprinted)
    _merge_daily(at, counts, samples=samples)
    persisted = 0
    try:
        if funnel_rows:
            coll = _funnel_collection()
            now = at or db.utcnow()
            for row in funnel_rows:
                cid = str(row.get("candidate_id") or "")
                revision = str(row.get("evidence_revision") or
                               row.get("candidate_fingerprint") or "")
                if not cid or not revision:
                    continue
                stages = ["RECON_OBSERVATION", "CANDIDATE_CONSTRUCTED",
                          "HYPOTHESIS_ESTABLISHED", "QUALITY_GATE_EVALUATED"]
                if row.get("gate_ok") and row.get("gate_action") == "hunt":
                    stages.append("QUALITY_GATE_PASSED")
                else:
                    stages.append("QUALITY_GATE_EXCLUDED")
                if row.get("decision") == "gate_released":
                    stages.append("SCORING_RELEASED")
                execution = row.get("execution") if isinstance(row.get("execution"), dict) else {}
                exclusion_reason = (
                    None if row.get("decision") == "gate_released" else
                    execution.get("reason") or row.get("decision"))
                coll.update_one({"_id": _funnel_id(program, cid, revision)}, {
                    "$set": {"program": program, "candidate_id": cid,
                        "evidence_revision": revision, "last_seen_at": now,
                        "last_decision": row.get("decision"),
                        "last_exclusion_reason": exclusion_reason,
                        "execution_reason": execution.get("reason"),
                        "prior_task_ids": (execution.get("task_ids") or [])[:8],
                        "prior_tested_task_ids": (execution.get("tested_task_ids") or [])[:8],
                        "prior_insufficient_attempts": int(
                            execution.get("insufficient_attempts") or 0),
                        "execution_validity_statuses": (execution.get("validity_statuses") or [])[:8],
                        "execution_missing_evidence": (execution.get("missing_evidence") or [])[:12],
                        "new_evidence_vs_history": bool(execution.get("new_evidence")),
                        "re_evaluation": execution.get("re_evaluation"),
                        "last_priority": row.get("priority"),
                        "last_min_priority": row.get("min_priority"),
                        "category": row.get("category"), "host": row.get("host"),
                        "path": row.get("path"), "method": row.get("method"),
                        "parameter": row.get("parameter"),
                        "evidence_refs": (row.get("evidence_refs") or [])[:8],
                        "requires_auth": bool(row.get("requires_auth")),
                        "session_ready": bool(row.get("session_ready")),
                        "owned_resource_ready": bool(row.get("owned_resource_ready")),
                        "gate_ok": bool(row.get("gate_ok")),
                        "gate_action": row.get("gate_action"),
                        "gate_missing": row.get("gate_missing") or [],
                        "snapshot_id": snapshot_id,
                        "expire_at": now + timedelta(days=30)},
                    # `$inc` creates observation_count at 1 on first insert;
                    # setting the same path in `$setOnInsert` is rejected by MongoDB.
                    "$setOnInsert": {"first_seen_at": now},
                    "$inc": {"observation_count": 1},
                    "$addToSet": {"stages": {"$each": stages}},
                }, upsert=True)
                persisted += 1
        _merge_daily(at, {"candidate_funnel_rows_persisted": persisted})
    except Exception as exc:
        # Candidate observability is optional; keep the Scheduler fail-open,
        # but make instrumentation failures visible instead of swallowing them.
        _merge_daily(at, {"candidate_funnel_write_failures": 1,
            "candidate_funnel_write_failure_" + type(exc).__name__: 1})


def record_suppression(task: dict[str, Any], decision: dict[str, Any], stage: str) -> None:
    at = db.utcnow()
    fp = evograph.fingerprint(task)
    sample = {"program": fp.get("program"), "candidate_fingerprint": fp.get("fingerprint"),
        "stage": stage, "prior_task_id": decision.get("prior_task_id"),
        "prior_state": decision.get("prior_state"),
        "validity_status": decision.get("validity_status"),
        "evidence_revision": decision.get("evidence_revision"),
        "assessment": "UNPROVEN_UNCHANGED_HYPOTHESIS_SUPPRESSION"}
    _merge_daily(at, {"unchanged_hypothesis_suppressions": 1,
        f"unchanged_hypothesis_suppressions_{stage}": 1}, samples=[sample])


def record_delivery(task: dict[str, Any], agent_id: str, delivery_id: str,
                    packet: str, at: datetime | None = None) -> None:
    """Persist metadata only after OpenBot returns a real native Delivery ID."""
    marker = re.search(r"EVOGRAPH_CONTEXT_BEGIN sha256=([a-f0-9]{64}) chars=(\d+) retrieval_ms=(\d+)", packet)
    context = ""
    source_tasks: list[str] = []
    evidence_refs: list[str] = []
    if marker:
        end = packet.find("EVOGRAPH_CONTEXT_END", marker.end())
        if end >= 0:
            start = packet.find("\n", marker.end())
            context = packet[start + 1:end].rstrip("\n") if start >= 0 else ""
            meta = evograph.context_metadata(task, context)
            source_tasks, evidence_refs = meta["source_tasks"], meta["evidence_refs"]
    prompt_hash = hashlib.sha256(packet.encode("utf-8")).hexdigest()
    program = str(task.get("program_name") or "")
    node_id = evograph._node_id("delivery_measurement", program, delivery_id)
    now = at or db.utcnow()
    db.db()["evograph_nodes"].update_one({"_id": node_id}, {"$set": {
        "node_type": "delivery_measurement", "program": program,
        # The unique evograph_entity_key index is (node_type, program, key).
        # Delivery measurements must supply their own key; without it every
        # node after the first one in a program collided as (…, null) and the
        # swallowed DuplicateKeyError made delivery/prompt measurement look
        # like zero provider-visible memory.
        "key": delivery_id,
        "task_id": task.get("task_id"), "agent_id": agent_id,
        "delivery_id": delivery_id, "prompt_sha256": prompt_hash,
        "memory_fingerprint": marker.group(1) if marker else None,
        "memory_length": int(marker.group(2)) if marker else 0,
        "memory_retrieval_ms": int(marker.group(3)) if marker else 0,
        "packet_length": len(packet),
        "memory_source_tasks": source_tasks[:8],
        "memory_evidence_refs": evidence_refs[:6],
        "memory_present": bool(marker), "provider_visible": False,
        "created_at": now, "updated_at": now,
    }, "$setOnInsert": {"provider_check_attempts": 0}}, upsert=True)
    _merge_daily(now, {"native_deliveries": 1,
                       "deliveries_with_memory": int(bool(marker))})
    try:
        candidate_id = str((task.get("metadata") or {}).get("candidate_id") or "")
        if candidate_id:
            _funnel_collection().update_many(
                {"program": program, "candidate_id": candidate_id,
                 "expire_at": {"$gt": now}},
                {"$set": {"task_id": task.get("task_id"),
                           "delivery_id": delivery_id,
                           "agent_id": agent_id, "delivery_at": now},
                 "$addToSet": {"stages": "NATIVE_DELIVERY_SENT"}})
    except Exception:
        pass


def _text_parts(message: dict[str, Any]) -> list[str]:
    out = []
    text = message.get("text")
    if isinstance(text, str):
        out.append(text)
    for part in message.get("content") or []:
        if isinstance(part, dict):
            value = part.get("text")
            if isinstance(value, str):
                out.append(value)
    return out


def reconcile_provider_prompts(limit: int = MAX_PENDING_DELIVERIES) -> dict[str, int]:
    """Verify queued packet metadata against the actual OpenCode user message."""
    coll = db.db()["evograph_nodes"]
    rows = list(coll.find({"node_type": "delivery_measurement",
        "$or": [{"provider_visible": {"$ne": True}},
                {"execution_audited": {"$ne": True}}]},
        {"_id": 1, "program": 1, "task_id": 1, "agent_id": 1, "delivery_id": 1,
         "memory_fingerprint": 1, "memory_present": 1, "provider_check_attempts": 1,
         "provider_visible": 1, "provider_session_id": 1, "provider_message_seq": 1,
         "created_at": 1})
        .sort("created_at", 1).limit(max(1, min(int(limit), MAX_PENDING_DELIVERIES))))
    found = 0
    if not rows or not OPENBOT_DB.exists():
        return {"checked": 0, "provider_visible": 0}
    try:
        con = sqlite3.connect(f"file:{OPENBOT_DB}?mode=ro", uri=True, timeout=1)
        con.row_factory = sqlite3.Row
    except (sqlite3.Error, PermissionError, OSError):
        return {"checked": 0, "provider_visible": 0}
    for row in rows:
        task_id, agent_id = str(row.get("task_id") or ""), str(row.get("agent_id") or "")
        if not task_id or not agent_id:
            continue
        sent_at = row.get("created_at") or db.utcnow()
        if sent_at.tzinfo is None:
            sent_at = sent_at.replace(tzinfo=timezone.utc)
        sent_ms = int(sent_at.timestamp() * 1000)
        try:
            messages = con.execute(
                "select m.session_id,m.seq,m.data,m.time_created from session_message m "
                "join session_v2 s on s.id=m.session_id where m.data like ? "
                "and s.directory like ? and m.time_created between ? and ? "
                "order by m.seq asc limit 100",
                (f"%{task_id}%", f"%/{agent_id}", sent_ms - 60000,
                 sent_ms + 300000)).fetchall()
        except (sqlite3.Error, PermissionError, OSError):
            break
        match = None
        if row.get("provider_visible"):
            for message in messages:
                if message["session_id"] == row.get("provider_session_id") and \
                        int(message["seq"]) == int(row.get("provider_message_seq") or -1):
                    match = message
                    break
        for message in messages if match is None else []:
            try:
                data = json.loads(message["data"])
            except (ValueError, TypeError):
                continue
            # OpenBot user inputs are stored in the `text` field. Do not match
            # Agent output or tool results as proof of prompt delivery.
            text = data.get("text") if isinstance(data.get("text"), str) else ""
            if f"TASK {task_id} " not in text:
                continue
            if row.get("memory_present"):
                fprint = row.get("memory_fingerprint") or ""
                marker = f"EVOGRAPH_CONTEXT_BEGIN sha256={fprint}"
                start = text.find(marker)
                end = text.find("EVOGRAPH_CONTEXT_END", start + len(marker)) if start >= 0 else -1
                if start < 0 or end < 0:
                    continue
                block_start = text.find("\n", start)
                block = text[block_start + 1:end].rstrip("\n") if block_start >= 0 else ""
                header_end = text.find("\n", start)
                header = text[start:header_end] if header_end >= 0 else text[start:]
                length_match = re.search(r"\bchars=(\d+)\b", header)
                chars_match = bool(length_match and int(length_match.group(1)) == len(block))
                if not chars_match or hashlib.sha256(block.encode("utf-8")).hexdigest() != fprint:
                    continue
            match = message
            break
        update: dict[str, Any] = {"$inc": {"provider_check_attempts": 1},
            "$set": {"last_provider_check_at": db.utcnow()}}
        if match and not row.get("provider_visible"):
            update["$set"].update({"provider_visible": True,
                "provider_session_id": match["session_id"],
                "provider_message_seq": int(match["seq"]),
                "provider_message_time": int(match["time_created"] or 0),
                "provider_verified_at": db.utcnow(),
                "memory_use_assessment": "UNPROVEN" if row.get("memory_present")
                else "NO_MEMORY_CONTEXT"})
        task = db.tasks().find_one({"task_id": task_id},
            {"status": 1, "result.test_validity": 1, "result.coverage_eligible": 1}) or {}
        terminal = task.get("status") in {"completed", "failed", "timeout", "needs_review",
                                           "blocked_auth", "blocked_waf", "blocked_rate_limit"}
        if match and terminal:
            try:
                later = con.execute(
                    "select m.data from session_message m where m.session_id=? and m.seq>? "
                    "order by m.seq asc limit 400",
                    (match["session_id"], int(match["seq"]))).fetchall()
                tool_calls, tool_names, token_total = 0, set(), 0
                provider_cost, cost_known = 0.0, False
                for item in later:
                    try:
                        data = json.loads(item["data"])
                    except (ValueError, TypeError):
                        continue
                    user_text = data.get("text")
                    if isinstance(user_text, str) and user_text.startswith("TASK "):
                        break
                    for part in data.get("content") or []:
                        if isinstance(part, dict) and part.get("type") == "tool":
                            tool_calls += 1
                            if part.get("name"):
                                tool_names.add(str(part["name"])[:80])
                    tokens = data.get("tokens")
                    if isinstance(tokens, dict):
                        token_total += sum(int(v) for v in tokens.values()
                            if isinstance(v, (int, float)) and not isinstance(v, bool))
                    cost = data.get("cost")
                    if isinstance(cost, (int, float)) and not isinstance(cost, bool):
                        provider_cost += float(cost)
                        cost_known = True
                validity = ((task.get("result") or {}).get("test_validity") or {})
                update["$set"].update({"execution_audited": True,
                    "provider_tool_calls": tool_calls,
                    "provider_tool_names": sorted(tool_names)[:12],
                    "provider_token_count": token_total,
                    "provider_reported_cost": provider_cost if cost_known else None,
                    "task_terminal_status": task.get("status"),
                    "validity_status": validity.get("status"),
                    "hypothesis_evaluated": validity.get("hypothesis_evaluated"),
                    "coverage_eligible": (task.get("result") or {}).get("coverage_eligible"),
                    "memory_use_assessment": "UNPROVEN" if row.get("memory_present")
                    else "NO_MEMORY_CONTEXT"})
                _merge_daily(db.utcnow(), {"audited_provider_deliveries": 1,
                    "post_prompt_tool_calls": tool_calls, "provider_tokens": token_total,
                    "provider_cost_records": int(cost_known)})
            except sqlite3.Error:
                pass
        if match:
            try:
                funnel = _funnel_collection()
                validity = ((task.get("result") or {}).get("test_validity") or {})
                stages = ["PROVIDER_PROMPT_VERIFIED"]
                if task.get("status") in {"completed", "failed", "timeout", "needs_review"}:
                    stages.append("SPECIALIST_TERMINAL")
                if validity.get("hypothesis_evaluated"):
                    stages.append("INTENDED_BEHAVIOR_REACHED")
                if (task.get("result") or {}).get("coverage_eligible") is True:
                    stages.append("EVIDENCE_COVERAGE_ELIGIBLE")
                funnel.update_many({"task_id": task_id}, {
                    "$set": {"provider_session_id": match["session_id"],
                        "provider_message_seq": int(match["seq"]),
                        "provider_prompt_verified_at": db.utcnow(),
                        "task_status": task.get("status"),
                        "validity_status": validity.get("status"),
                        "hypothesis_evaluated": validity.get("hypothesis_evaluated"),
                        "coverage_eligible": (task.get("result") or {}).get(
                            "coverage_eligible")},
                    "$addToSet": {"stages": {"$each": stages}}})
            except Exception:
                pass
        coll.update_one({"_id": row["_id"]}, update)
        if match:
            found += 1
            if not row.get("provider_visible"):
                _merge_daily(db.utcnow(), {"provider_visible_prompts": 1,
                    "provider_visible_memory_contexts": int(bool(row.get("memory_present")))})
    con.close()
    return {"checked": len(rows), "provider_visible": found}


def refresh_rolling_metrics(force: bool = False) -> dict[str, Any]:
    """Read a bounded indexed 72h Task window and persist daily aggregates."""
    now = db.utcnow()
    last = db.get_state("evograph_metrics_poll", {}) or {}
    prev = last.get("at")
    # Mongo's configured tz_aware=False returns persisted UTC timestamps as
    # naive values. Normalize before comparing with db.utcnow()'s aware value.
    if isinstance(prev, datetime) and prev.tzinfo is None:
        prev = prev.replace(tzinfo=timezone.utc)
    if not force and prev and (now - prev).total_seconds() < 900:
        return {"skipped": "poll_interval"}
    cutoff72, cutoff24 = now - timedelta(hours=72), now - timedelta(hours=24)
    projection = {"_id": 0, "task_id": 1, "program_name": 1, "category": 1,
        "created_at": 1, "updated_at": 1, "status": 1, "requires_auth": 1,
        "auth_account": 1, "authenticated_account": 1, "auth_target": 1,
        "started_at": 1, "finished_at": 1, "result": 1, "test_mode": 1,
        "metadata": 1, "target_intel": 1}
    rows = list(db.tasks().find({"$or": [{"updated_at": {"$gte": cutoff72}},
                                         {"created_at": {"$gte": cutoff72}}]},
                                projection).sort("updated_at", -1).limit(2000))
    recent_task_ids = [r.get("task_id") for r in rows if r.get("task_id")]
    guard_receipts = list(db.db()["guard_requests"].find(
        {"task_id": {"$in": recent_task_ids}},
        {"_id": 0, "task_id": 1, "decision": 1}).limit(5000)) if recent_task_ids else []
    guard_by_task: dict[str, dict[str, int]] = {}
    for receipt in guard_receipts:
        entry = guard_by_task.setdefault(str(receipt.get("task_id") or ""),
                                         {"receipts": 0, "admitted": 0, "denied": 0})
        entry["receipts"] += 1
        decision = str(receipt.get("decision") or "").upper()
        if decision == "ADMITTED":
            entry["admitted"] += 1
        elif decision == "DENIED":
            entry["denied"] += 1
    def eligible(row: dict[str, Any]) -> bool:
        return not row.get("test_mode") and row.get("category") not in {
            "WATCH_ENRICHMENT", "WATCH_RESEARCH", "WATCH_SECURITY_RESEARCH",
            "WATCH_COORDINATOR", "WATCH_PRIORITIZER"}
    def in_window(value: Any, since: datetime) -> bool:
        if not isinstance(value, datetime):
            return False
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        return value >= since
    def counts(since: datetime) -> dict[str, Any]:
        recent = [r for r in rows if eligible(r) and in_window(r.get("created_at"), since)]
        enriched = [r for r in rows if not r.get("test_mode") and
                    r.get("category") == "WATCH_ENRICHMENT" and
                    in_window(r.get("created_at"), since)]
        status = {}
        for r in recent:
            status[r.get("status") or "unknown"] = status.get(r.get("status") or "unknown", 0) + 1
        guard_counts = {"guard_receipts": 0, "guard_admitted": 0,
                        "guard_denied": 0}
        for task in recent:
            sample = guard_by_task.get(str(task.get("task_id") or ""), {})
            guard_counts["guard_receipts"] += sample.get("receipts", 0)
            guard_counts["guard_admitted"] += sample.get("admitted", 0)
            guard_counts["guard_denied"] += sample.get("denied", 0)
        out = {"non_enrichment_tasks_created": len(recent),
            "enrichment_tasks_created": len(enriched),
            "hunt_and_enrichment_task_records_created": len(recent) + len(enriched),
            "security_hypothesis_tasks": sum(
            1 for r in recent if str(r.get("category") or "").startswith("WATCH_") and
            r.get("category") != "WATCH_ENRICHMENT"),
            "enrichment_tasks": len(enriched), "validator_tasks": sum(
                1 for r in recent if r.get("category") == "VALIDATION"),
            "authenticated_tasks": sum(
                1 for r in recent if r.get("requires_auth") or r.get("auth_account") or
                r.get("authenticated_account")),
            "anonymous_tasks": sum(1 for r in recent if not (r.get("requires_auth") or
                r.get("auth_account") or r.get("authenticated_account"))),
            "status_counts": status}
        outcome = {"reached_intended_behavior": 0, "sufficient_evidence": 0,
                   "coverage_eligible_negative": 0, "inconclusive": 0,
                   "blocked_auth": 0, "blocked_waf": 0, "failed_or_scope_blocked": 0,
                   "target_requests_from_audit": 0, "worker_seconds": 0}
        for r in recent:
            result = r.get("result") or {}
            validity = result.get("test_validity") or {}
            if validity.get("hypothesis_evaluated"):
                outcome["reached_intended_behavior"] += 1
            if result.get("coverage_eligible") is True:
                outcome["sufficient_evidence"] += 1
            if validity.get("status") in {"VALID_NEGATIVE", "TESTED_NEGATIVE"} and result.get("coverage_eligible") is True:
                outcome["coverage_eligible_negative"] += 1
            if validity.get("status") in {"INCONCLUSIVE", "INSUFFICIENT_EVIDENCE"}:
                outcome["inconclusive"] += 1
            status_text = str(r.get("status") or "").lower()
            validity_text = str(validity.get("status") or "").upper()
            if "auth" in status_text or validity_text == "BLOCKED_AUTH":
                outcome["blocked_auth"] += 1
            if "waf" in status_text or validity_text == "BLOCKED_WAF":
                outcome["blocked_waf"] += 1
            if validity_text in {"OUT_OF_SCOPE", "BLOCKED_BY_POLICY"}:
                outcome["failed_or_scope_blocked"] += 1
            audit = result.get("evidence_audit") or {}
            outcome["target_requests_from_audit"] += int(audit.get("request_count") or 0)
            start, end = r.get("started_at"), r.get("finished_at")
            if isinstance(start, datetime) and isinstance(end, datetime):
                if start.tzinfo is None:
                    start = start.replace(tzinfo=timezone.utc)
                if end.tzinfo is None:
                    end = end.replace(tzinfo=timezone.utc)
                outcome["worker_seconds"] += max(0, int((end - start).total_seconds()))
        finding_rows = list(db.findings().find(
            {"updated_at": {"$gte": since}},
            {"state": 1, "validation": 1, "validator_status": 1}).limit(500))
        outcome["confirmed_findings"] = sum(
            1 for r in finding_rows if str(r.get("state") or "").upper() == "CONFIRMED")
        outcome["independently_validated_findings"] = sum(
            1 for r in finding_rows if str(r.get("state") or "").upper() == "CONFIRMED" and
            (str(r.get("validator_status") or "").upper() == "CONFIRMED" or
             any(str((v or {}).get("verdict") or "").upper() == "CONFIRMED"
                 for v in (r.get("validation") or []) if isinstance(v, dict))))
        return {**out, **outcome, **guard_counts}
    payload = {"at": now, "window_24h": counts(cutoff24), "window_72h": counts(cutoff72),
               "sample_tasks_scanned": len(rows), "sample_complete": len(rows) < 2000,
               "guard_receipt_sample_complete": len(guard_receipts) < 5000,
               "provider_cost": "UNKNOWN unless provider ledger is reconciled"}
    deliveries = list(db.db()["evograph_nodes"].find(
        {"node_type": "delivery_measurement", "created_at": {"$gte": cutoff72}},
        {"created_at": 1, "memory_present": 1, "provider_visible": 1, "execution_audited": 1,
         "provider_tool_calls": 1, "provider_token_count": 1,
         "provider_reported_cost": 1, "memory_use_assessment": 1}).limit(1000))
    def delivery_summary(sample: list[dict[str, Any]]) -> dict[str, Any]:
        return {
        "deliveries": len(sample), "sample_complete": len(deliveries) < 1000,
        "with_memory": sum(bool(r.get("memory_present")) for r in sample),
        "provider_visible": sum(bool(r.get("provider_visible")) for r in sample),
        "execution_audited": sum(bool(r.get("execution_audited")) for r in sample),
        "memory_use_proven": 0,
        "memory_use_unproven": sum(r.get("memory_use_assessment") == "UNPROVEN"
                                    for r in sample),
        "provider_tool_calls": sum(int(r.get("provider_tool_calls") or 0) for r in sample),
        "provider_tokens": sum(int(r.get("provider_token_count") or 0) for r in sample),
        "provider_cost_total": (sum(float(r.get("provider_reported_cost") or 0)
                                     for r in sample)
                                if any(isinstance(r.get("provider_reported_cost"), (int,float))
                                       for r in sample) else None),
        "cost_semantics": "provider-reported only; not independently reconciled",
        }
    payload["memory_delivery_24h"] = delivery_summary(
        [r for r in deliveries if in_window(r.get("created_at"), cutoff24)])
    payload["memory_delivery_72h"] = delivery_summary(deliveries)
    db.state().update_one({"_id": _daily_key(now)},
        {"$set": {"updated_at": now, "date_utc": _day(now), "value.rolling": payload}},
        upsert=True)
    # The first instrumentation revision counted discovery handoffs as
    # "qualified" even when the explicit quality gate was closed. Preserve
    # that diagnostic count under an honest legacy name; do not publish it as
    # qualified hunting candidates.
    daily_doc = db.state().find_one({"_id": _daily_key(now)}, {"value.counters": 1}) or {}
    legacy_count = ((daily_doc.get("value") or {}).get("counters") or {}).get(
        "qualified_security_hypotheses")
    if legacy_count is not None:
        db.state().update_one({"_id": _daily_key(now)}, {
            "$set": {"value.counters.legacy_ambiguous_discovery_or_gate_count": int(legacy_count)},
            "$unset": {"value.counters.qualified_security_hypotheses": ""}})
    db.set_state("evograph_metrics_poll", {"at": now, "rows": len(rows)})
    try:
        doc = db.state().find_one({"_id": _daily_key(now)}, {"_id": 0}) or {}
        dest_dir = config.REPORTS / "evograph-effectiveness"
        dest_dir.mkdir(parents=True, exist_ok=True)
        destination = dest_dir / f"{_day(now)}.json"
        temporary = dest_dir / f".{_day(now)}.json.tmp"
        temporary.write_text(json.dumps(doc, default=str, sort_keys=True,
                                        ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
        os.chmod(temporary, 0o640)
        os.replace(temporary, destination)
    except OSError:
        # Metrics persistence in Mongo remains authoritative for the daily
        # summary; filesystem export is a best-effort existing report surface.
        pass
    return payload


def paired_candidate_replay(programs: list[str] | None = None,
                            cutoff: datetime | None = None,
                            limit: int = 24) -> dict[str, Any]:
    """Read-only paired priority replay over one materialized scoring pass.

    The production scorer calculates both scores from the same candidate
    object, base learning snapshot, and graph snapshot. Task creation,
    deferred persistence, cursor advance, and index creation are disabled.
    """
    from unittest.mock import patch
    from . import openbot, scoring

    cutoff = cutoff or db.utcnow()
    programs = programs or db.program_names()
    live_ids = {row.get("id") for row in openbot.live_agents()}
    roles = set()
    for role in ("WATCH_IDOR_BAC", "WATCH_XSS", "WATCH_SSRF", "WATCH_FILE_UPLOAD",
                 "WATCH_BUSINESS_LOGIC", "WATCH_INJECTION", "WATCH_MASS_ASSIGNMENT"):
        resolved = openbot.resolve(role) or {}
        if resolved.get("agent_id") in live_ids:
            roles.add(role)
    per_program: dict[str, Any] = {}
    all_candidates = []
    # Prevent the production scoring path from attempting even idempotent index
    # creation during this audit. Existing indexes are read-only requirements.
    with patch.object(evograph, "_INDEXES_READY", True):
        for program in programs:
            trace: list[dict[str, Any]] = []
            offset = int(db.get_state(f"scan_offset:{program}", 0) or 0)
            result = scoring.prioritise(program=program, limit=limit,
                create_tasks=False, min_priority=39, exclude_covered=True,
                roles=roles, scan_offset=offset, advance_url_cursor=False,
                persist_deferred=False, decision_trace=trace,
                knowledge_cutoff=cutoff)
            candidates: dict[str, dict[str, Any]] = {}
            for row in trace:
                ev = row.get("evograph")
                if not ev:
                    continue
                fp = str(row.get("candidate_fingerprint") or row.get("candidate_id") or "")
                if not fp:
                    continue
                row = dict(row)
                row["selected_without_graph"] = bool(
                    row.get("gate_ok") and int(ev.get("score_without_graph") or 0) >= 45)
                row["selected_with_graph"] = bool(
                    row.get("gate_ok") and int(ev.get("score_with_graph") or 0) >= 45)
                row["impact"] = "NEUTRAL"
                delta = int(ev.get("score_with_graph") or 0) - int(ev.get("score_without_graph") or 0)
                refs = evograph.priority_evidence(program, str(row.get("host") or ""),
                    str(row.get("path") or "/"), str(row.get("category") or ""),
                    cutoff=cutoff) if delta else []
                row["graph_evidence"] = refs
                row["authoritative_evidence"] = bool(refs)
                if row["selected_without_graph"] != row["selected_with_graph"]:
                    row["impact"] = "UNPROVEN_SELECTION_CHANGE"
                elif delta:
                    row["impact"] = "UNPROVEN_RANK_CHANGE"
                old = candidates.get(fp)
                if old is None or int(row.get("priority") or 0) > int(old.get("priority") or 0):
                    candidates[fp] = row
            rows = list(candidates.values())
            base = sorted(rows, key=lambda r: (-int((r.get("evograph") or {}).get("score_without_graph") or 0),
                                                str(r.get("host") or ""),
                                                str(r.get("path") or "")))
            graph = sorted(rows, key=lambda r: (-int((r.get("evograph") or {}).get("score_with_graph") or 0),
                                                 str(r.get("host") or ""),
                                                 str(r.get("path") or "")))
            selected_base = [r for r in base if r["selected_without_graph"]][:limit]
            selected_graph = [r for r in graph if r["selected_with_graph"]][:limit]
            def compact(row: dict[str, Any], rank: int, mode: str) -> dict[str, Any]:
                ev = row.get("evograph") or {}
                selected = row["selected_without_graph"] if mode == "without" else row["selected_with_graph"]
                return {"candidate_fingerprint": row["candidate_fingerprint"],
                    "candidate_id": row["candidate_id"], "program": program,
                    "host": row.get("host"), "path": row.get("path"),
                    "category": row.get("category"), "rank": rank,
                    "score": ev.get("score_without_graph" if mode == "without" else "score_with_graph"),
                    "selected": bool(selected), "decision": row.get("decision"),
                    "gate_ok": row.get("gate_ok"), "gate_action": row.get("gate_action"),
                    "graph_delta": ev.get("graph_adjustment"),
                    "graph_evidence": row.get("graph_evidence") or [],
                    "evidence_authoritative": row.get("authoritative_evidence"),
                    "impact": row.get("impact")}
            paired = []
            base_ranks = {x["candidate_fingerprint"]: i + 1 for i, x in enumerate(base)}
            graph_ranks = {x["candidate_fingerprint"]: i + 1 for i, x in enumerate(graph)}
            for row in rows:
                paired.append({
                    "candidate_fingerprint": row["candidate_fingerprint"],
                    "candidate_id": row["candidate_id"], "program": program,
                    "host": row.get("host"), "path": row.get("path"),
                    "category": row.get("category"),
                    "without_graph": compact(row, base_ranks[row["candidate_fingerprint"]], "without"),
                    "with_graph": compact(row, graph_ranks[row["candidate_fingerprint"]], "with"),
                    "same_candidate_snapshot": True})
            per_program[program] = {"candidate_evaluations": len(rows),
                "paired_ranking": paired,
                "top_ranked_without_graph": [compact(r, base_ranks[r["candidate_fingerprint"]], "without")
                                      for r in base[:limit]],
                "top_ranked_with_graph": [compact(r, graph_ranks[r["candidate_fingerprint"]], "with")
                                   for r in graph[:limit]],
                "priority_selected_without_graph": [compact(r, base_ranks[r["candidate_fingerprint"]], "without")
                                      for r in selected_base],
                "priority_selected_with_graph": [compact(r, graph_ranks[r["candidate_fingerprint"]], "with")
                                   for r in selected_graph],
                "selection_changes": [r for r in paired if
                    r["without_graph"]["selected"] != r["with_graph"]["selected"]],
                "ranking_changes": sum(1 for r in paired if
                    r["without_graph"]["rank"] != r["with_graph"]["rank"]),
                "filter_counts": result.get("filter_counts", {}).get(program, {})}
            all_candidates.extend(paired)
    return {"mode": "offline_paired_same_candidate_pass", "cutoff_utc": cutoff.isoformat(),
        "read_only": True, "task_creation": False, "target_requests": 0,
        "programs": per_program,
        "totals": {"candidate_pairs": len(all_candidates),
            "selection_changes": sum(len(p["selection_changes"]) for p in per_program.values()),
            "ranking_changes": sum(p["ranking_changes"] for p in per_program.values())}}
