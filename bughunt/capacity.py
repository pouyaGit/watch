"""Always-on hunt scheduling with per-program fairness.

Artificial daily task budgets are disabled: the ledger is kept for auditing
and optional owner-configured limits, but an empty queue is refilled whenever
a valid, deduplicated hypothesis exists.  The real limits are the two-worker
concurrency bound, per-task request/time budgets, authentication admission and
scope/coverage checks.  Scheduling is driven by free capacity, not by a daily
reset.
"""
from __future__ import annotations

import secrets
from time import perf_counter
from datetime import timedelta
from typing import Any

from . import auth, config, coverage, db, hypotheses, intel, openbot, readiness, scoring, testmode

def _now():
    return db.utcnow()


def _naive(value):
    return value.replace(tzinfo=None) if value and value.tzinfo else value


def _limit_enabled(value: int) -> bool:
    """0 (or a negative value) means the artificial cap is disabled."""
    return int(value or 0) > 0


def global_cap() -> int:
    return max(0, config.get_int("BUGHUNT_MAX_TASKS_PER_DAY", 0))


def work_cap_minutes() -> int:
    return max(0, config.get_int("BUGHUNT_MAX_WORK_MINUTES_PER_DAY", 0))


def reserve_minutes() -> int:
    return max(5, config.get_int("BUGHUNT_TASK_RESERVE_MINUTES", 20))


def _actual_minutes(task: dict[str, Any]) -> int:
    started = task.get("started_at") or task.get("assigned_at")
    finished = task.get("finished_at")
    if started and finished:
        try:
            minutes = int((finished.replace(tzinfo=None)
                           - started.replace(tzinfo=None)).total_seconds() // 60) + 1
            return max(1, min(int((task.get("budget") or {}).get("timeout_minutes") or 45),
                              minutes))
        except (TypeError, ValueError):
            pass
    return reserve_minutes()


def host_cap() -> int:
    return max(0, config.get_int("BUGHUNT_MAX_TASKS_PER_HOST_PER_DAY", 0))


def ready_target() -> int:
    return max(1, config.get_int("BUGHUNT_READY_TARGET", 8))


def batch_max() -> int:
    return max(1, config.get_int("BUGHUNT_BATCH_MAX", 8))


def program_caps() -> dict[str, int]:
    """Optional per-program caps.

    Empty by default.  A positive entry is an explicit owner override; the
    default deployment has no per-program daily task budget.
    """
    default = max(0, config.get_int("BUGHUNT_PROGRAM_DAILY_CAP_DEFAULT", 0))
    raw = config.get("BUGHUNT_PROGRAM_DAILY_CAPS", "")
    out: dict[str, int] = {}
    for part in raw.split(","):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        try:
            cap = int(value.strip())
        except ValueError:
            continue
        if cap > 0:
            out[name.strip()] = cap
    if default > 0:
        for name in db.program_names():
            out.setdefault(name, default)
    return out


def _events(program: str | None = None, at=None) -> list[dict[str, Any]]:
    cutoff = (at or _now()) - timedelta(hours=24)
    query: dict[str, Any] = {"at": {"$gte": cutoff}}
    if program:
        query["program"] = program
    rows = list(db.capacity_events().find(query, {"_id": 0}))
    # A target waiting for authentication has not consumed execution capacity.
    # Keep its ledger row for audit, but do not let it block unrelated work.
    active = []
    for row in rows:
        task_id = row.get("task_id") or row.get("event_id")
        task = db.tasks().find_one({"task_id": task_id}, {"status": 1}) if task_id else None
        if task and task.get("status") == "blocked_auth":
            continue
        active.append(row)
    return active


def usage(program: str | None = None, at=None) -> dict[str, Any]:
    rows = _events(program, at)
    hosts: dict[str, int] = {}
    for row in rows:
        host = row.get("host") or ""
        hosts[host] = hosts.get(host, 0) + 1
    release = None
    if rows:
        release = min(row["at"] for row in rows) + timedelta(hours=24)
    return {
        "tasks": len(rows),
        "minutes": sum(int(row.get("work_minutes") or 0) for row in rows),
        "hosts": hosts,
        "next_release_at": db.iso(release) if release else None,
    }


def _host_usage(host: str, at=None) -> int:
    cutoff = (at or _now()) - timedelta(hours=24)
    count = 0
    for row in db.capacity_events().find({"host": host, "at": {"$gte": cutoff}},
                                         {"_id": 0, "task_id": 1, "event_id": 1}):
        task_id = row.get("task_id") or row.get("event_id")
        task = db.tasks().find_one({"task_id": task_id}, {"status": 1}) if task_id else None
        if not task or task.get("status") != "blocked_auth":
            count += 1
    return count


def can_create(program: str, host: str, work_minutes: int) -> dict[str, Any]:
    """Admission for a new hunt task.

    No daily task budget is applied by default.  The optional global, program,
    work-minute and host limits only participate when an owner explicitly sets
    a positive value.  Rate limits, authentication admission, scope and
    evidence/coverage checks live in their own modules and are unaffected.
    """
    at = _now()
    total = usage(None, at)
    per = usage(program, at)
    checks: list[tuple[str, bool, Any]] = []

    cap = global_cap()
    if _limit_enabled(cap):
        checks.append(("global_daily_cap", total["tasks"] + 1 <= cap,
                       total["next_release_at"]))
    program_cap = program_caps().get(program, 0)
    if _limit_enabled(program_cap):
        checks.append((f"{program}_daily_cap", per["tasks"] + 1 <= program_cap,
                       per["next_release_at"]))
    minutes = work_cap_minutes()
    if _limit_enabled(minutes):
        checks.append(("daily_work_cap", total["minutes"] + work_minutes <= minutes,
                       total["next_release_at"]))
    host_limit = host_cap()
    if _limit_enabled(host_limit):
        checks.append(("host_daily_cap", _host_usage(host, at) + 1 <= host_limit,
                       at + timedelta(hours=24)))

    for reason, ok, release in checks:
        if not ok:
            return {"ok": False, "reason": reason,
                    "retry_at": release if isinstance(release, str) else db.iso(release)}
    return {"ok": True, "reason": "ok", "retry_at": None,
            "cap_mode": "owner_limited" if checks else "unlimited"}


def _record(task: dict[str, Any], program: str, host: str,
            work_minutes: int, at=None) -> None:
    stamp = at or _now()
    db.capacity_events().update_one(
        {"event_id": task["task_id"]},
        {"$setOnInsert": {
            "event_id": task["task_id"], "at": stamp, "program": program,
            "host": host, "kind": "hunt", "work_minutes": work_minutes,
            "task_id": task["task_id"],
            "day": stamp.strftime("%Y-%m-%d")}},
        upsert=True)


def specialist_task_gap(item: dict[str, Any], *, is_test: bool = False) -> dict[str, Any] | None:
    """Reject a specialist Task that cannot name the input it will mutate.

    The endpoint lane has always required a selected observed input; the
    research and workflow lanes did not.  A candidate built from a research
    note therefore reached dispatch with ``test_parameter=''`` and the brief
    read "Test parameter: endpoint-level", so the specialist had no input to
    change and the discrimination contract could not be satisfied.  Express the
    requirement once, at the shared release path, so every lane is covered.
    """
    category = str(item.get("category") or item.get("agent_role") or "").upper()
    if is_test or category not in intel.SECURITY_CATEGORIES:
        return None
    if category not in hypotheses.CONTROL_REQUIRED_CATEGORIES:
        # Authorization/workflow/upload classes are identified by their object
        # or state transition, not by a single named input.
        return None
    parameter = str(item.get("test_parameter") or item.get("parameter") or "").strip()
    if parameter:
        return None
    return {"reason": "observed_test_parameter_not_selected",
            "action": "enrichment",
            "missing": ["observed_test_parameter_not_selected"]}


def create_item(item: dict[str, Any], *, actor: str = "WATCH_PRIORITIZER",
                verify_session: bool = True) -> dict[str, Any]:
    """Create one task if quota, coverage and real session checks allow it."""
    program = item.get("program_name") or ""
    host = item.get("subdomain") or ""
    path = item.get("path") or "/"
    category = item.get("category") or ""
    if coverage.covered(program, host, coverage.normalize_path(path), category,
                        parameter=item.get("test_parameter") or item.get("parameter") or "",
                        behavior=item.get("test_behavior") or "",
                        method=str(item.get("test_method") or
                                   (item.get("intel") or {}).get("method") or ""),
                        location=item.get("test_location") or ""):
        return {"ok": False, "reason": "covered_recently"}
    if category in intel.SECURITY_CATEGORIES and not testmode.is_test_target(host, program=program):
        try:
            from . import evograph
            candidate = {**item, "program_name": program, "asset": host,
                         "parameter": item.get("test_parameter") or item.get("parameter") or "",
                         "method": item.get("test_method") or (item.get("intel") or {}).get("method") or "GET",
                         "target_intel": item.get("intel") or {},
                         "auth_account": item.get("auth_account") or "",
                         "authenticated_account": item.get("auth_account") or "",
                         "owner_account": item.get("owner_account") or "",
                         "requires_auth": bool(item.get("requires_auth")),
                         "metadata": item.get("metadata") or {}}
            memory_gate = evograph.dedup_decision(candidate,
                                                   measurement_stage="candidate_admission")
            if not memory_gate.get("allowed"):
                return {"ok": False, "reason": "evograph_" +
                        str(memory_gate.get("reason") or "duplicate"),
                        "prior_task_id": memory_gate.get("prior_task_id"),
                        "prior_state": memory_gate.get("prior_state"),
                        "validity_status": memory_gate.get("validity_status")}
        except Exception:
            # A derived-memory outage must not block the established queue.
            pass
    if (coverage.host_blocked(program, host)
            and not intel.verified_path_survives_host_cooldown(
                program, host, item.get("endpoint") or path)):
        return {"ok": False, "reason": "host_waf_blocked"}
    if coverage.host_transport_blocked(program, host):
        return {"ok": False, "reason": "host_transport_blocked"}
    gate = item.get("quality_gate") or {}
    is_test = testmode.is_test_target(host, program=program)
    resource_ready = bool(item.get("resource_ready"))
    if not resource_ready:
        resource_ready = bool(readiness.resource_summary(program).get("owned_count"))
    if category in intel.SECURITY_CATEGORIES and not gate and not is_test:
        record = intel.from_endpoint(
            item, program=program,
            prior_tasks=(item.get("intel") or {}).get("previously_tested_hypotheses") or [])
        scored = intel.score(record, category,
                             session_ready=bool(item.get("session_ready")),
                             two_accounts=bool(item.get("owner_account")),
                             resource_ready=resource_ready)
        gate = intel.quality_gate(record, item,
                                  session_ready=bool(item.get("session_ready")),
                                  two_accounts=bool(item.get("owner_account")),
                                  resource_ready=resource_ready)
        item = {**item, "intel": record, "intel_confidence": record["confidence_score"],
                "priority": scored["score"], "priority_components": scored["components"],
                "quality_gate": gate, "auth_level": gate.get("auth_level"),
                "resource_ready": resource_ready}
    if category in intel.SECURITY_CATEGORIES and gate and not gate.get("ok") and not is_test:
        action = gate.get("action") or "enrichment"
        if action == "single_principal_discovery":
            snapshot = readiness.session_snapshot(program)
            account = str(item.get("auth_account") or "")
            if not account and snapshot.get("usable"):
                account = str(snapshot["usable"][0].get("account") or "")
            origin = str(item.get("auth_origin") or "")
            if not origin:
                identity = auth.resolve_identity(host, account or None)
                origin = str((identity or {}).get("origin") or "")
            task_id = intel.ensure_single_principal_discovery_task(
                item, session_ready=bool(snapshot.get("single_principal_ready")),
                auth_account=account, auth_origin=origin,
                resource_ready=resource_ready)
            return {
                "ok": bool(task_id),
                "reason": ("single_principal_discovery_created" if task_id
                           else "single_principal_discovery_not_started"),
                "action": action, "task_id": task_id,
                "missing": list(gate.get("missing") or []),
            }
        if action == "defer_auth":
            identity = auth.resolve_identity(host, item.get("auth_account") or None)
            if identity and not is_test:
                auth.create_request(
                    task_id="", target=host, account=identity["account"],
                    reason=("no usable authenticated session for a Level-1/2 "
                            "candidate; anonymous lanes continue"),
                    requested_by="readiness")
            return {"ok": False,
                    "reason": "auth_required:" + ",".join(gate.get("missing") or []),
                    "action": action}
        discovery_id = None
        if action == "enrichment":
            discovery_id = intel.ensure_enrichment_task(item, action=action)
        return {"ok": False,
                "reason": f"quality_gate:{','.join(gate.get('missing') or [])}",
                "action": action, "discovery_task_id": discovery_id}
    timeout = int(item.get("timeout_minutes") or
                  config.get_int("BUGHUNT_TASK_TIMEOUT_MINUTES", 45))
    incomplete = specialist_task_gap(item, is_test=is_test)
    if incomplete:
        # A specialist security Task that cannot name the observed input it
        # mutates, or carries no explicit request bound, cannot satisfy its own
        # discrimination contract.  Reject it here — one chokepoint shared by
        # the endpoint, research and workflow lanes — instead of dispatching a
        # probe against "the observed input" with the 200-request fallback.
        discovery_id = None
        if incomplete["action"] == "enrichment":
            discovery_id = intel.ensure_enrichment_task(item, action="enrichment")
        return {"ok": False,
                "reason": incomplete["reason"],
                "action": incomplete["action"],
                "missing": incomplete["missing"],
                "discovery_task_id": discovery_id}
    # Ranking and release are separate decisions.  A surface can rank highly and
    # still lack the one measured fact that makes a security test meaningful:
    # an observed control/differential for the selected input.  The historical
    # failure is a generic quote/encoding probe released because the endpoint
    # returned HTTP 200.  Keep it as bounded discovery instead.
    if (category in intel.SECURITY_CATEGORIES and not is_test
            and gate.get("action") == "hunt"
            and hypotheses.needs_processing_control(item)):
        discovery_id = intel.ensure_enrichment_task(item, action="enrichment")
        return {"ok": False,
                "reason": "input_processing_not_measured",
                "action": "enrichment",
                "missing": list(hypotheses.control_missing(item)),
                "discovery_task_id": discovery_id}
    quota = can_create(program, host, reserve_minutes())
    if not quota["ok"]:
        return quota
    auth_target = ""
    auth_account = ""
    if item.get("requires_auth"):
        check = auth.verify_host(host, account=item.get("auth_account") or None,
                                 url=item.get("endpoint"), program=program,
                                 timeout=60) if verify_session else {
            "usable": bool(item.get("session_ready")),
            "origin": item.get("auth_origin"), "account": item.get("auth_account")}
        if not check.get("usable"):
            access_class = str(check.get("access_class") or "AUTH_STATE_UNKNOWN")
            reason = ("target_waf_block" if access_class == "TARGET_WAF_BLOCK"
                      else "rate_limited" if access_class == "RATE_LIMITED"
                      else "session_not_usable")
            return {"ok": False, "reason": reason,
                    "detail": check.get("reason") or "unverified",
                    "access_class": access_class, "retry_at": None}
        auth_target = check.get("origin") or item.get("auth_origin") or ""
        auth_account = check.get("account") or item.get("auth_account") or ""
    task, made = scoring.create_task(item, actor=actor,
                                     auth_target=auth_target,
                                     auth_account=auth_account)
    if not made:
        return {"ok": False, "reason": "duplicate_task", "task_id": task["task_id"]}
    intel.mark_candidate_task(item, task["task_id"])
    _record(task, program, host, reserve_minutes())
    return {"ok": True, "task_id": task["task_id"]}


def seed_from_tasks(hours: int = 24) -> dict[str, Any]:
    """Backfill the ledger from existing hunt tasks so a deploy cannot reset quota."""
    cutoff = _now() - timedelta(hours=hours)
    seeded = 0
    for task in db.tasks().find({
            "created_at": {"$gte": cutoff.replace(tzinfo=None)},
            "category": {"$ne": "AUTH_LOGIN"},
            "test_mode": {"$ne": True}}, {"_id": 0}):
        _record(task, task.get("program_name") or "", task.get("asset") or "",
                _actual_minutes(task), at=task.get("created_at"))
        seeded += 1
    return {"seeded": seeded, "usage": usage(None)}


def settle(task: dict[str, Any]) -> None:
    """Replace the reserve with the task's real duration when it closes."""
    if not task.get("task_id"):
        return
    db.capacity_events().update_one(
        {"event_id": task["task_id"]},
        {"$set": {"work_minutes": _actual_minutes(task)}})


def settle_all() -> int:
    updated = 0
    for event in db.capacity_events().find({}, {"_id": 0, "task_id": 1}):
        task = db.tasks().find_one({"task_id": event.get("task_id")}, {"_id": 0})
        if not task:
            continue
        db.capacity_events().update_one(
            {"event_id": event["task_id"]},
            {"$set": {"work_minutes": _actual_minutes(task)}})
        updated += 1
    return updated


def create_from_items(items: list[dict[str, Any]], *,
                      actor: str = "WATCH_PRIORITIZER") -> dict[str, Any]:
    created: list[str] = []
    reasons: list[str] = []
    for item in items:
        result = create_item(item, actor=actor)
        if result.get("ok"):
            created.append(result["task_id"])
        else:
            reasons.append(f"{item.get('subdomain')}: {result.get('reason')}")
    return {"created": created, "reasons": reasons}


def _ready_count() -> int:
    # This is the specialist security queue target. Enrichment, discovery,
    # research and validation retain their own existing paths and must not
    # consume the refill target reserved for gate-passed security Tasks.
    return db.tasks().count_documents({
        "status": "queued", "category": {"$in": sorted(intel.SECURITY_CATEGORIES)},
        "quality_gate_passed": True, "test_mode": {"$ne": True},
        "contract.ready": True})


def _running_count() -> int:
    return db.tasks().count_documents({
        "status": {"$in": ["assigned", "running"]},
        "category": {"$ne": "AUTH_LOGIN"},
        "test_mode": {"$ne": True}})


def _active_hosts() -> set[str]:
    # A queued Task that never received a native Delivery and is older than a
    # normal dispatch window is stale, not active.  Counting it blocks its
    # whole host forever (the Nov 9 outlet.us.dell.com Task did exactly that),
    # hiding fresh, eligible candidates behind a dead queue row.
    from datetime import timedelta
    cutoff = db.utcnow().replace(tzinfo=None) - timedelta(minutes=30)
    query = {"category": {"$ne": "AUTH_LOGIN"}, "$or": [
        {"status": {"$in": ["assigned", "running"]}},
        {"status": "queued", "delivery_id": {"$exists": True, "$ne": None}},
        {"status": "queued", "created_at": {"$gte": cutoff}},
    ]}
    return {row.get("asset") for row in db.tasks().find(
        query, {"_id": 0, "asset": 1}) if row.get("asset")}


def status() -> dict[str, Any]:
    caps = program_caps()
    programs = {}
    for name in db.program_names():
        used = usage(name)
        programs[name] = {
            "used_tasks": used["tasks"],
            "cap_tasks": caps.get(name) if _limit_enabled(caps.get(name, 0)) else None,
            "cap_mode": "owner_limited" if _limit_enabled(caps.get(name, 0)) else "unlimited",
            "used_minutes": used["minutes"],
            "next_release_at": used["next_release_at"] if _limit_enabled(caps.get(name, 0)) else None,
        }
    total = usage(None)
    running = db.tasks().count_documents({
        "status": "running", "category": {"$ne": "AUTH_LOGIN"},
        "test_mode": {"$ne": True}})
    assigned = db.tasks().count_documents({
        "status": "assigned", "category": {"$ne": "AUTH_LOGIN"},
        "test_mode": {"$ne": True}})
    global_limited = _limit_enabled(global_cap())
    minutes_limited = _limit_enabled(work_cap_minutes())
    return {
        "ready": _ready_count(), "running": running, "assigned": assigned,
        "in_flight": _running_count(),
        "ready_target": ready_target(),
        "max_running": config.get_int("BUGHUNT_MAX_RUNNING", 2),
        "global": {"used_tasks": total["tasks"],
                   "cap_tasks": global_cap() if global_limited else None,
                   "used_minutes": total["minutes"],
                   "cap_minutes": work_cap_minutes() if minutes_limited else None,
                   "cap_mode": "owner_limited" if (global_limited or minutes_limited)
                   else "unlimited",
                   "next_release_at": total["next_release_at"] if global_limited
                   else None},
        "next_eligible_at": total["next_release_at"] if global_limited else None,
        "programs": programs,
        "openbot_memory": openbot.memory_level(),
        "last": db.get_state("capacity_last"),
    }


def replenish(*, programs_list: list[str] | None = None,
              dry_run: bool = False) -> dict[str, Any]:
    """Fill the ready queue to its target with high-value, uncovered tasks."""
    snapshot_at = _now()
    snapshot_id = f"S-{snapshot_at:%Y%m%dT%H%M%S}-{secrets.token_hex(3)}"
    if db.get_state("paused", False):
        return {"skipped": "paused", "created": [], "snapshot_id": snapshot_id,
                "snapshot_at": db.iso(snapshot_at)}
    level = openbot.memory_level()
    resource=db.get_state('resource_guard',{})
    ceiling=2
    if isinstance(resource,dict) and resource.get('at') and (_now().replace(tzinfo=None)-resource['at'].replace(tzinfo=None)).total_seconds()<600:
        ceiling=int(resource.get('dispatch_ceiling',2))
    if ceiling == 0:
        result = {'skipped':'resource_guard_danger','created':[],
                  'resource_at':resource.get('at'),'dispatch_ceiling':0,
                  'snapshot_id':snapshot_id,'snapshot_at':db.iso(snapshot_at)}
        if not dry_run:
            db.set_state('capacity_last',{**result,'at':db.iso()})
        return result
    if level == "critical":
        return {"skipped": f"openbot_memory_{level}", "created": [],
                "retry_at": db.iso(_now() + timedelta(minutes=10)),
                "snapshot_id": snapshot_id, "snapshot_at": db.iso(snapshot_at)}
    lock = db.acquire_lock("capacity", 240)
    if not lock:
        return {"skipped": "busy", "created": []}
    try:
        ready = _ready_count()
        target = ready_target()
        if ready >= target:
            result = {"skipped": "ready_queue_full", "ready": ready,
                      "target": target, "created": [], "cap_mode": "unlimited",
                      "memory_level": level, "next_eligible_at": None,
                      "snapshot_id": snapshot_id, "snapshot_at": db.iso(snapshot_at)}
            if not dry_run:
                db.set_state("capacity_last", {**result, "at": db.iso()})
            return result
        slots = min(target - ready, batch_max())
        if ceiling == 1:slots=min(slots,1)
        if level == "low":
            # Resource-aware throttle, not a task budget: keep the always-on
            # loop alive with at most the worker count of new tasks.
            slots = min(slots, max(1, config.get_int("BUGHUNT_MAX_RUNNING", 2)))
        active_names = db.program_names()
        names = ([p for p in active_names if p in programs_list]
                 if programs_list is not None else list(active_names))
        # Fair scheduling: the program with the least recent execution goes
        # first.  There is no per-program daily quota; this only prevents one
        # program from monopolising a refill.
        program_usage = {name: usage(name)["tasks"] for name in names}
        order = {name: index for index, name in enumerate(names)}
        names.sort(key=lambda name: (program_usage.get(name, 0), order[name]))
        candidates: dict[str, list[dict[str, Any]]] = {}
        filter_counts = {}
        skipped: dict[str, str] = {}
        live_ids = {row.get("id") for row in openbot.live_agents()}
        available_roles = set()
        for role in ("WATCH_IDOR_BAC", "WATCH_XSS", "WATCH_SSRF",
                     "WATCH_FILE_UPLOAD", "WATCH_BUSINESS_LOGIC",
                     "WATCH_INJECTION", "WATCH_MASS_ASSIGNMENT",
                     "WATCH_SECURITY_RESEARCH"):
            resolved = openbot.resolve(role) or {}
            if resolved.get("agent_id") in live_ids:
                available_roles.add(role)
        scan_window = max(1000, config.get_int("BUGHUNT_SCAN_WINDOW", 20000))
        scan_offsets: dict[str, int] = {}
        for name in names:
            total_endpoints = db.watch()["endpoints"].count_documents(
                scoring.endpoint_pool_query(name))
            offset = int(db.get_state(f"scan_offset:{name}", 0) or 0)
            if total_endpoints and offset >= total_endpoints:
                offset = 0
            scan_offsets[name] = offset
            if not dry_run:
                db.set_state(f"scan_offset:{name}",
                             (offset + scan_window) % max(1, total_endpoints))
        traces: dict[str, list[dict[str, Any]]] = {}
        for name in names:
            trace: list[dict[str, Any]] = []
            score_started = perf_counter()
            ranked_result = scoring.prioritise(program=name, limit=24,
                                        min_priority=45,
                                        exclude_covered=True,
                                        roles=available_roles,
                                        scan_offset=scan_offsets.get(name, 0),
                                        advance_url_cursor=not dry_run,
                                        persist_deferred=not dry_run,
                                        decision_trace=trace,
                                        knowledge_cutoff=snapshot_at,
                                        hunt_only=True)
            if not dry_run:
                try:
                    from . import evograph_metrics
                    evograph_metrics.record_candidate_trace(name, trace, at=snapshot_at,
                        elapsed_ms=int((perf_counter() - score_started) * 1000),
                        snapshot_id=snapshot_id)
                except Exception:
                    pass
            traces[name] = trace
            ranked = ranked_result["ranked"]
            filter_counts[name] = {"normal_priority":ranked_result.get("filter_counts",{}).get(name,{})}
            if len(ranked) < 3:
                # Empty/low queue: consider plausible targets for the
                # specialists that actually exist, never junk.
                extra_trace: list[dict[str, Any]] = []
                score_started = perf_counter()
                extra_result = scoring.prioritise(program=name, limit=24,
                                           min_priority=10,
                                           exclude_covered=True,
                                           roles=available_roles,
                                           scan_offset=scan_offsets.get(name, 0),
                                           advance_url_cursor=not dry_run,
                                           persist_deferred=not dry_run,
                                           decision_trace=extra_trace,
                                           knowledge_cutoff=snapshot_at,
                                           hunt_only=True)
                if not dry_run:
                    try:
                        from . import evograph_metrics
                        evograph_metrics.record_candidate_trace(name, extra_trace,
                            at=snapshot_at,
                            elapsed_ms=int((perf_counter() - score_started) * 1000),
                            snapshot_id=snapshot_id)
                    except Exception:
                        pass
                extra = extra_result["ranked"]
                filter_counts[name]["lower_priority"] = extra_result.get("filter_counts",{}).get(name,{})
                seen = {(i["subdomain"], i["normalized_path"], i["category"])
                        for i in ranked}
                ranked += [i for i in extra
                           if (i["subdomain"], i["normalized_path"],
                               i["category"]) not in seen]
            for item in ranked:
                item.setdefault("candidate_id", hypotheses.candidate_id(item))
            if ranked:
                candidates[name] = ranked
            else:
                skipped[name] = "no_eligible_target"
        # Hunt-ready candidates outrank enrichment for the same capacity slot.
        for rows in candidates.values():
            rows.sort(key=lambda item: (
                0 if (item.get("quality_gate") or {}).get("action") == "hunt" else 1,
                -int(item.get("priority") or 0)))
        candidate_audit = [{
            "candidate_id": item["candidate_id"],
            "program": item.get("program_name"),
            "host": item.get("subdomain"),
            "path": item.get("normalized_path") or item.get("path"),
            "category": item.get("category"),
            "gate_ok": bool((item.get("quality_gate") or {}).get("ok")),
            "gate_action": (item.get("quality_gate") or {}).get("action"),
            "gate_missing": list((item.get("quality_gate") or {}).get("missing") or []),
            "evidence_fingerprint": item.get("evidence_fingerprint") or
                                    hypotheses.evidence_fingerprint(item),
            "priority": item.get("priority"),
        } for rows in candidates.values() for item in rows]
        queues = [name for name in names if candidates.get(name)]
        selected: list[dict[str, Any]] = []
        candidate_skips: dict[str, str] = {}
        selected_hosts: set[str] = set()
        denied_paths: set[tuple[str, str]] = set()
        denied_principals: set[tuple[str, str]] = set()
        active_hosts = _active_hosts()
        checks = 0
        check_budget = max(1, config.get_int("BUGHUNT_SESSION_VERIFY_BUDGET", 12))
        # Scan more candidates than the current slots: a durable duplicate or
        # a covered path must not stop the refill at an empty result.
        scan_limit = max(slots * 4, slots + 4)
        while len(selected) < scan_limit and queues:
            progressed = False
            for name in list(queues):
                if len(selected) >= scan_limit:
                    break
                rows = candidates[name]
                while rows:
                    item = rows.pop(0)
                    candidate_id = item["candidate_id"]
                    gate = item.get("quality_gate") or {}
                    if not (gate.get("ok") and gate.get("action") == "hunt"):
                        candidate_skips[candidate_id] = "not_security_ready_quality_gate"
                        continue
                    if item.get("category") not in available_roles:
                        skipped[f"role:{item.get('category')}"] = "agent_unavailable"
                        candidate_skips[candidate_id] = "agent_unavailable"
                        continue
                    host = item.get("subdomain") or ""
                    if testmode.is_test_target(host, program=name):
                        candidate_skips[candidate_id] = "test_target"
                        continue
                    if host in active_hosts or host in selected_hosts:
                        candidate_skips[candidate_id] = ("host_active" if host in active_hosts
                                                         else "host_already_selected")
                        continue
                    quota = can_create(name, host, 45)
                    if not quota["ok"]:
                        skipped[f"{name}:{host}"] = quota["reason"]
                        candidate_skips[candidate_id] = quota["reason"]
                        continue
                    if item.get("requires_auth") and (
                            (item.get("quality_gate") or {}).get("action") != "enrichment"):
                        item_path = coverage.normalize_path(item.get("endpoint") or "/")
                        if (host, item_path) in denied_paths:
                            candidate_skips[candidate_id] = "target_path_denied"
                            continue
                        selected_identity = auth.resolve_identity(
                            host, item.get("auth_account") or None)
                        selected_account = str((selected_identity or {}).get("account") or "")
                        if selected_account and (host, selected_account) in denied_principals:
                            candidate_skips[candidate_id] = "session_principal_unusable"
                            continue
                        if checks >= check_budget:
                            skipped[f"{name}:{host}"] = "session_verification_budget"
                            candidate_skips[candidate_id] = "session_verification_budget"
                            continue
                        if dry_run:
                            if not item.get("session_ready"):
                                candidate_skips[candidate_id] = "session_not_ready_snapshot"
                                continue
                        else:
                            checks += 1
                            check = auth.verify_host(host, account=item.get("auth_account"),
                                                     url=item.get("endpoint"),
                                                     program=name, timeout=60)
                            if not check.get("usable"):
                                reason = str(check.get("reason") or "unverified")
                                access_class = str(check.get("access_class") or "")
                                if not access_class and reason.startswith("http_403"):
                                    # Older cached checks predate access_class.
                                    # A path 403 is not proof that the whole host
                                    # or every principal is unusable.
                                    access_class = "ACCESS_DENIED_UNCLASSIFIED"
                                if access_class in {"TARGET_WAF_BLOCK", "RATE_LIMITED"}:
                                    denied_paths.add((host, item_path))
                                    skipped[f"{name}:{host}"] = (
                                        f"{access_class.lower()}:{reason}")
                                    candidate_skips[candidate_id] = access_class.lower()
                                else:
                                    actual_account = str(check.get("account") or selected_account)
                                    if access_class in {
                                            "SESSION_EXPIRED", "SESSION_STATE_MISSING",
                                            "SESSION_SCOPE_MISMATCH"} and actual_account:
                                        denied_principals.add((host, actual_account))
                                    skipped[f"{name}:{host}"] = (
                                        f"endpoint_or_principal_unusable:{reason}")
                                    candidate_skips[candidate_id] = (
                                        f"endpoint_or_principal_unusable:{reason}")
                                # A path-specific 401/403 does not invalidate the
                                # principal or suppress other endpoints on this host.
                                continue
                            item["auth_target"] = check.get("origin")
                            item["auth_account"] = check.get("account")
                    selected.append(item)
                    selected_hosts.add(host)
                    progressed = True
                    break
                if not rows:
                    queues.remove(name)
            if not progressed:
                break
        created: list[str] = []
        created_items: list[dict[str, str]] = []
        enrichment_items: list[dict[str, Any]] = []
        # Evidence acquisition is not a hunt.  When no fresh testable evidence
        # exists, use the bounded trace of gate-closed candidates to create at
        # most two authenticated/read-only observations for the highest-value
        # evidence gaps.  This breaks the deadlock where the hunt-only ranking
        # never sees the gate-closed candidates that need one more observation.
        if not dry_run and len(created) < slots:
            discovery_created: list[str] = []
            discovery_reused: list[dict[str, Any]] = []
            checked_hosts: set[str] = set()
            evidence_markers = {
                "recent_application_evidence_missing", "endpoint_not_verified",
                "low_existence_confidence", "observed_test_parameter_not_selected",
                "url_fetch_parameter_not_observed", "semantic_signal_not_observed",
                "application_prerequisite_not_met",
            }
            hard_blockers = {"fresh_access_denial", "endpoint_not_found",
                             "waf_blocked_observation",
                             "active_host_access_denial_cooldown",
                             "test_target"}
            for name in names:
                active, _auth_origin = intel.live_accounts(name)
                default_account = str((active[0] if active else {}).get("account") or "")
                program_rows = traces.get(name, [])
                record_cache: dict[tuple[str, str], dict[str, Any]] = {}

                def _row_record(row: dict[str, Any]) -> dict[str, Any]:
                    key = (str(row.get("host") or ""),
                           str(row.get("path") or "/"))
                    if key not in record_cache:
                        record_cache[key] = intel.get(
                            name, key[0], key[1],
                            str(row.get("method") or "") or None) or {}
                    return record_cache[key]

                def _row_rank(row: dict[str, Any]) -> tuple[int, int]:
                    # Prefer surfaces whose newest observation is a real
                    # application response over never-verified identifier
                    # guesses.  Real observed behavior is the scarce input;
                    # a record without any observed response is the weakest
                    # possible evidence-acquisition target.
                    record = _row_record(row)
                    status = record.get("observed_status")
                    try:
                        status = int(status)  # type: ignore[arg-type]
                    except (TypeError, ValueError):
                        status = None
                    real_application = bool(
                        status is not None and record.get("evidence_path")
                        and record.get("endpoint_valid") is not False
                        and record.get("waf_blocked") is not True
                        and not intel._sso_identity_surface(
                            str(record.get("endpoint") or ""), record))
                    return (0 if real_application else 1,
                            -int(row.get("priority") or 0))

                for row in sorted(program_rows, key=_row_rank):
                    if len(discovery_created) >= 2:
                        break
                    if row.get("gate_ok"):
                        continue
                    if row.get("gate_action") not in {"enrichment",
                                                      "single_principal_discovery"}:
                        continue
                    missing = set(row.get("gate_missing") or [])
                    if not (missing & evidence_markers) or (missing & hard_blockers):
                        continue
                    if int(row.get("priority") or 0) < 45:
                        continue
                    host = str(row.get("host") or "")
                    path = str(row.get("path") or "/")
                    if (not host or host in active_hosts or host in selected_hosts
                            or host in checked_hosts):
                        continue
                    record = intel.get(name, host, path) or {}
                    endpoint = (record.get("endpoint") or
                                f"https://{host}{path}")
                    gate = {"ok": False,
                            "action": row.get("gate_action") or "enrichment",
                            "missing": sorted(missing),
                            "category": row.get("category")}
                    item = {"program_name": name, "subdomain": host,
                            "path": path, "endpoint": endpoint,
                            "category": row.get("category"),
                            "method": row.get("method") or "GET",
                            "quality_gate": gate,
                            "session_ready": bool(active),
                            "auth_account": str(row.get("auth_account") or
                                                default_account),
                            "intel": record, "target_intel": record}
                    tid = intel.ensure_enrichment_task(item, action="enrichment")
                    if tid:
                        discovery = db.tasks().find_one(
                            {"task_id": tid},
                            {"created_at": 1, "status": 1}) or {}
                        stamp = discovery.get("created_at")
                        is_new = bool(
                            stamp and _naive(stamp) >= _naive(snapshot_at))
                        # A reused terminal task (needs_review/completed) is
                        # not evidence acquisition in progress: report it, but
                        # do not let it consume the two discovery slots.
                        if is_new or str(discovery.get("status") or "") in {
                                "queued", "assigned", "running"}:
                            discovery_created.append(tid)
                            selected_hosts.add(host)
                        else:
                            discovery_reused.append({
                                "candidate_id": "", "task_id": tid,
                                "status": discovery.get("status"),
                                "created": False})
                        checked_hosts.add(host)
                if len(discovery_created) >= 2:
                    break
            for tid in discovery_created:
                discovery = db.tasks().find_one(
                    {"task_id": tid}, {"created_at": 1, "status": 1}) or {}
                stamp = discovery.get("created_at")
                enrichment_items.append({
                    "candidate_id": "", "task_id": tid,
                    "status": discovery.get("status"),
                    "created": bool(stamp and _naive(stamp) >= _naive(snapshot_at))})
            enrichment_items.extend(discovery_reused)
        reasons: list[str] = []
        if not dry_run:
            for item in selected:
                if len(created) + sum(row["created"] for row in enrichment_items) >= slots:
                    break
                result = create_item(item, verify_session=False)
                if result.get("ok"):
                    created.append(result["task_id"])
                    created_items.append({"candidate_id": item["candidate_id"],
                                          "task_id": result["task_id"]})
                else:
                    if result.get("discovery_task_id"):
                        discovery = db.tasks().find_one(
                            {"task_id": result["discovery_task_id"]},
                            {"created_at": 1, "status": 1}) or {}
                        stamp = discovery.get("created_at")
                        enrichment_items.append({
                            "candidate_id": item["candidate_id"],
                            "task_id": result["discovery_task_id"],
                            "status": discovery.get("status"),
                            "created": bool(stamp and _naive(stamp) >= _naive(snapshot_at))})
                    reasons.append(f"{item.get('subdomain')}: {result.get('reason')}")
                    candidate_skips[item["candidate_id"]] = str(result.get("reason"))
        selected_ids = {item["candidate_id"] for item in selected}
        for item in candidate_audit:
            if item["candidate_id"] not in selected_ids and item["candidate_id"] not in candidate_skips:
                candidate_skips[item["candidate_id"]] = "not_selected_capacity_or_fairness"
        parity_discrepancies = [
            {"candidate_id": item["candidate_id"],
             "reason": "scheduler_hunt_selected_without_gate_release"}
            for item in selected
            if not (item.get("quality_gate") or {}).get("ok") and
               (item.get("quality_gate") or {}).get("action") == "hunt"
        ]
        result = {
            "snapshot_id": snapshot_id, "snapshot_at": db.iso(snapshot_at),
            "available_roles": sorted(available_roles),
            "filter_counts": filter_counts,
            "scan_offsets": scan_offsets,
            "ready_before": ready, "ready_target": target, "slots": slots,
            "selected": len(selected), "created": created,
            "created_items": created_items,
            "enrichment_items": enrichment_items,
            "enrichment_created": sorted({row["task_id"] for row in enrichment_items
                                           if row["created"]}),
            "enrichment_reused": sorted({row["task_id"] for row in enrichment_items
                                          if not row["created"]}),
            "selected_items": [{"program": item.get("program_name"),
                                "candidate_id": item.get("candidate_id"),
                                "host": item.get("subdomain"),
                                "path": item.get("path"),
                                "category": item.get("category"),
                                "requires_auth": item.get("requires_auth"),
                                "priority": item.get("priority")}
                               for item in selected],
            "candidate_audit": candidate_audit,
            "candidate_skips": candidate_skips,
            "parity": {"consistent": not parity_discrepancies,
                       "discrepancies": parity_discrepancies,
                       "gate_released_ids": [item["candidate_id"] for item in candidate_audit
                                             if item["gate_ok"]],
                       "scheduler_selected_ids": sorted(selected_ids)},
            "reasons": reasons, "skipped": skipped, "dry_run": dry_run,
            "usage": usage(None), "memory_level": level,
            "cap_mode": "unlimited" if not program_caps() and not _limit_enabled(global_cap())
            else "owner_limited",
            "next_eligible_at": None,
            "at": db.iso(),
        }
        if not dry_run:
            try:
                from . import evograph_metrics
                evograph_metrics.record_capacity_funnel(
                    snapshot_id, candidate_audit, candidate_skips,
                    result["selected_items"], created_items, at=snapshot_at)
            except Exception:
                pass
        if not dry_run:
            db.set_state("capacity_last", result)
        return result
    finally:
        db.release_lock("capacity", lock)
