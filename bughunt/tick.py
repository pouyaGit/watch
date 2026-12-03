"""One deterministic tick of the bug-hunter operation.

A tick is cheap: MongoDB queries and, optionally, OpenBot message calls.  The
Coordinator's native routine runs it, so the operation continues without the
owner sending anything.  An external systemd timer may run the same function
as a fallback; a Mongo lock makes the two safe together.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from datetime import timedelta
from typing import Any

from . import auth, capacity, config, db, findings, login, notify, openbot, readiness, scoring, tasks


def delivery_id_from(sent: dict[str, Any]) -> str | None:
    """OpenBot's local-scripts API returns deliveries[], not a top-level id."""
    deliveries = sent.get("deliveries") or []
    if deliveries and isinstance(deliveries[0], dict):
        return deliveries[0].get("id") or deliveries[0].get("deliveryId")
    return sent.get("deliveryId") or sent.get("id")


def deliver_plan(plan: list[dict[str, Any]], *, auto_send: bool = True) -> list[dict[str, Any]]:
    """Send the leased plan through OpenBot and record the real delivery.

    This is the existing Scheduler -> Coordinator -> native Agent path. The
    Task's ``agent_id`` and ``delivery_id`` are written only after OpenBot
    returns a real delivery; a failed send leaves no fabricated ownership.
    """
    dispatch: list[dict[str, Any]] = []
    for task in plan:
        role = task["agent_role"]
        resolved = openbot.resolve(role)
        agent_id = task.get("agent_id") or (resolved or {}).get("agent_id")
        entry = {
            "task_id": task["task_id"],
            "role": role,
            "agent_id": agent_id,
            "agent_name": (resolved or {}).get("name"),
            "priority": task["priority"],
            "message": tasks.agent_packet(task, agent_id),
            "delivery_id": None,
            "delivered_by": None,
        }
        if auto_send and agent_id and (resolved or {}).get("allow_automation"):
            # A recovered task is dispatched again; the idempotency key must
            # differ per assignment or OpenBot returns the old delivery.
            stamp = str(task.get("assigned_at") or task.get("updated_at") or "")
            sent = openbot.send_message(
                agent_id, entry["message"],
                client_message_id=f"dispatch:{task['task_id']}:{stamp}")
            delivery_id = delivery_id_from(sent)
            if delivery_id:
                entry["delivery_id"] = delivery_id
                entry["delivered_by"] = "scheduler"
                db.tasks().update_one(
                    {"task_id": task["task_id"]},
                    {"$set": {"delivery_id": entry["delivery_id"],
                              "agent_id": agent_id}})
                db.event(task["task_id"], "delegated",
                         {"delivery_id": delivery_id,
                          "agent_id": agent_id, "source": "scheduler"},
                         actor="scheduler")
                try:
                    from . import evograph_metrics
                    evograph_metrics.record_delivery(
                        task, agent_id, delivery_id, entry["message"])
                except Exception:
                    # Measurement is advisory and cannot fail a real Delivery.
                    pass
            else:
                entry["send_error"] = sent.get("error", "unknown")
        dispatch.append(entry)
    return dispatch


def _since_last_tick() -> Any:
    return db.get_state("last_tick_at") or (db.utcnow() - timedelta(hours=2))


def tick(*, auto_send: bool = True, limit: int | None = None,
         fallback: bool = False) -> dict[str, Any]:
    lock = db.acquire_lock("tick", 180)
    if not lock:
        return {"busy": True, "message": "another tick is running"}
    try:
        started = db.utcnow()
        graph_memory: dict[str, Any] = {"status": "disabled"}
        try:
            from . import evograph
            if evograph.ENABLED:
                graph_memory = evograph.ingest_recent(limit=8, days=30)
                graph_memory["runtime_provenance"] = evograph.ingest_pending_runtime(limit=1)
        except Exception as exc:
            # Graph memory is non-critical to Scheduler and dispatch.
            graph_memory = {"status": "unavailable", "error": type(exc).__name__}
        try:
            db.set_state("evograph_tick", {**graph_memory, "at": db.utcnow()})
        except Exception:
            pass
        try:
            from . import auth as _auth
            _auth.refresh_scope_conflicts()
        except Exception:
            pass
        from . import resource_guard
        try:
            resource_guard.sample()
        except Exception as exc:
            db.set_state('resource_guard_error',{'at':started,'error':type(exc).__name__})
        last = _since_last_tick()
        recon = tasks.reconcile()
        from . import ownership as _ownership
        try:
            _ownership.ensure_indexes()
            recon["hypothesis_claims_reaped"] = _ownership.reap()
        except Exception as exc:
            recon["hypothesis_claims_error"] = f"{type(exc).__name__}: {exc}"
        validation_tasks = findings.ensure_validation_tasks()
        logins_started = _ensure_login_tasks()
        paused = bool(db.get_state("paused", False))
        research_task = None
        if not paused:
            try:
                from . import lab_scope
                research_task = ({"skipped": "blind lab uses its existing benchmark Task"}
                                 if lab_scope.enabled() else ensure_research_task())
            except Exception as exc:
                research_task = {"error": f"{type(exc).__name__}: {exc}"}
        # Dispatch first: a long capacity/discovery scan must never leave the
        # already-queued work waiting for a free worker.  The refill then runs
        # while the dispatched Agents work, so the next tick finds a ready
        # queue instead of an idle team.
        roles = None
        if fallback:
            # mapping() stores identity only; the live flag comes from the roster.
            roles = {role for role in openbot.mapping()
                     if (openbot.resolve(role) or {}).get("allow_automation")}
        plan = [] if (paused or not auto_send) else tasks.dispatch_plan(
            limit, roles, include_test=fallback)
        dispatch = deliver_plan(plan, auto_send=auto_send)
        capacity_state = None
        if not paused and (auto_send or fallback):
            try:
                capacity_state = capacity.replenish()
            except Exception as exc:
                capacity_state = {"error": f"{type(exc).__name__}: {exc}",
                                  "created": []}
        # Bounded API/resource discovery from existing recon.  It creates at
        # most two open read-only tasks and does not run when hunting has no
        # free worker capacity.
        discovery_state: dict[str, Any] = {}
        if not paused and auto_send:
            try:
                from . import discovery as _discovery
                open_workers = tasks.stats()
                in_flight = (int(open_workers.get("running") or 0) +
                             int(open_workers.get("assigned") or 0))
                if in_flight < config.get_int("BUGHUNT_MAX_RUNNING", 2):
                    discovery_state["created"] = _discovery.ensure_discovery_tasks(
                        limit=1)
                    discovery_state["investigations"] = (
                        _discovery.ensure_investigation_tasks(limit=1))
                    # Exact authenticated application surfaces are the
                    # evidence source that host-level discovery cannot reach:
                    # Guard pins an authenticated Task to one method/path.
                    from . import intel as _intel
                    discovery_state["authenticated_surfaces"] = (
                        _intel.ensure_authenticated_surface_tasks(limit=1))
                    # Retained browser captures are complete application
                    # workflows, not just endpoints.  Record the real
                    # request/response/principal relationships and park a
                    # workflow whose external dependency is not met; the next
                    # tick re-considers it only after that dependency changes.
                    from . import workflows as _workflows
                    discovery_state["workflows"] = _workflows.tick()
                else:
                    discovery_state["skipped"] = "no_free_worker"
            except Exception as exc:
                discovery_state["error"] = f"{type(exc).__name__}: {exc}"
        # Evidence feed: the strict hunt gates need fresh application
        # exchanges.  Rotate one short-lived browser capture when that lane is
        # empty; it creates no finding and uses the same task-bound Guard.
        browser_state: dict[str, Any] = {}
        auth_state: dict[str, Any] = {}
        if not paused and auto_send:
            try:
                from . import browser_rotation
                browser_state = browser_rotation.ensure_task() or {}
                auth_state = browser_rotation.ensure_auth_task() or {}
            except Exception as exc:
                browser_state = {"error": f"{type(exc).__name__}: {exc}"}
        # Tool route: consume real tool output first, and only when the
        # queue has no dispatchable hunt work close one evidence gap through
        # the existing bounded observation path.  No new daemon or queue.
        tool_state: dict[str, Any] = {}
        if not paused:
            try:
                from . import tooling
                tool_state["handoffs"] = tooling.ensure_handoffs(limit=2)
                stats_now = tasks.stats()
                if (not (capacity_state or {}).get("created")
                        and not stats_now.get("running")
                        and not stats_now.get("assigned")):
                    tool_state["observation"] = tooling.observation_pass(limit=1)
                    tool_state["plans"] = tooling.ensure_tool_plan_tasks(limit=1)
            except Exception as exc:
                tool_state["error"] = f"{type(exc).__name__}: {exc}"
        finished = list(db.tasks().find(
            {"finished_at": {"$gte": last},
             "test_mode": {"$ne": True},
             "status": {"$in": ["completed", "needs_review", "failed", "timeout",
                                 "blocked_waf", "blocked_rate_limit", "not_sent"]}},
            {"_id": 0}).sort("finished_at", -1).limit(30))
        reviewable = [t for t in finished if not t.get('review_notice_at')]
        # This records notification, not approval: the durable review status
        # remains visible in bb tasks. Fallback ticks do not consume notices.
        if not fallback and reviewable:
            db.tasks().update_many({'task_id':{'$in':[t['task_id'] for t in reviewable]}},
                                   {'$set':{'review_notice_at':started}})
        confirmed = list(db.findings().find(
            {"state": "CONFIRMED", "published": {"$ne": True},
             "test_mode": {"$ne": True}}, {"_id": 0}).limit(20))
        awaiting = auth.pending_requests()
        notices = notify.pending()
        notice_ids = notify.pending_ids()
        stats = tasks.stats()
        health = health_summary()

        if paused:
            pause_meta = db.get_state("paused_meta", {})
            detail = ""
            if isinstance(pause_meta, dict):
                reason = str(pause_meta.get("reason") or "").strip()
                actor = str(pause_meta.get("actor") or "").strip()
                at = str(pause_meta.get("at") or "").strip()
                fields = [value for value in (reason, actor, at) if value]
                detail = f" Pause audit: {' | '.join(fields)}." if fields else ""
            actions = ["The team is paused. Do not dispatch or create new hunting tasks. "
                       "Only recovery, authentication monitoring and reporting continue."
                       + detail]
        elif not auto_send:
            actions = coordinator_actions([], reviewable, confirmed, awaiting, notices)
            actions.insert(0, "Maintenance tick only: no task was leased or dispatched.")
        else:
            actions = coordinator_actions(dispatch, reviewable, confirmed, awaiting, notices)
        # The Coordinator's reply is the delivery: only a real owner-facing
        # Coordinator turn may consume the notices. The systemd --fallback
        # scheduler runs the same tick but cannot reply to the owner, so if it
        # marked notices delivered they would be silently dropped before the
        # Coordinator's 10-minute routine ever relays them. Leave them pending
        # in fallback mode so the Coordinator turn delivers and clears them.
        if notice_ids and not paused and not fallback:
            notify.mark_delivered(notice_ids)
        # Only a full Coordinator tick consumes the result window. Maintenance and
        # fallback ticks must not hide results from the next Coordinator review.
        if capacity_state:
            made = capacity_state.get("created") or []
            if made:
                actions.insert(0, f"Capacity scheduler created {len(made)} queued "
                                  f"task(s): {', '.join(made[:6])}.")
            elif capacity_state.get("enrichment_items"):
                actions.insert(0, "No new qualified security task; Discovery handoff: "
                               f"{len(capacity_state.get('enrichment_created') or [])} created, "
                               f"{len(capacity_state.get('enrichment_reused') or [])} reused. "
                               "Read enrichment_items for task/evidence dependencies.")
            elif capacity_state.get("skipped") == "ready_queue_full":
                actions.insert(0, "Ready queue is at target; no new task was created.")
            elif capacity_state.get("skipped"):
                next_at = capacity_state.get("next_eligible_at")
                actions.insert(
                    0, f"Capacity scheduler: {capacity_state['skipped']}"
                    + (f"; next eligible at {next_at}." if next_at else "."))
            else:
                reasons = capacity_state.get("skipped") or {}
                detail = "; ".join(f"{k}={v}" for k, v in list(reasons.items())[:6])
                next_at = capacity_state.get("next_eligible_at")
                actions.insert(0, "Capacity scheduler found no eligible target"
                                  + (f" ({detail})" if detail else "")
                                  + (f"; next eligible at {next_at}" if next_at else "")
                                  + ".")
        if discovery_state.get("created"):
            actions.insert(0, "API discovery created "
                          + ", ".join(f"{row['task_id']} ({row['host']} {row['family']})"
                                      for row in discovery_state["created"][:3])
                          + "; read-only candidate list is in the task brief.")
        if browser_state.get("task_id"):
            actions.insert(0, f"Browser capture rotation queued {browser_state['task_id']} "
                              f"for {browser_state.get('host')} "
                              f"({browser_state.get('account') or 'anonymous'}).")
        elif browser_state.get("error"):
            actions.insert(0, f"Browser capture rotation error: {browser_state['error']}")
        if auth_state.get("task_id"):
            actions.insert(0, f"Authenticated observation rotation queued "
                              f"{auth_state['task_id']} for {auth_state.get('host')} "
                              f"({auth_state.get('account')}).")
        elif auth_state.get("error"):
            actions.insert(0, f"Auth observation rotation error: {auth_state['error']}")
        if logins_started:
            actions = [f"Login task {item['task_id']} queued for {item['target']} "
                       f"({item['account']}); delegate it to WATCH_AUTH_SESSION."
                       for item in logins_started] + actions
        if isinstance(research_task, dict) and research_task.get("task_id"):
            actions.insert(0, f"Research task {research_task['task_id']} queued for "
                              "WATCH_SECURITY_RESEARCH (continuous research feed).")
        elif isinstance(research_task, dict) and research_task.get("error"):
            actions.insert(0, f"Research feed error: {research_task['error']}")
        if auto_send and not fallback:
            db.set_state("last_tick_at", started)
        else:
            db.set_state("last_maintenance_at", started)
        db.set_state("last_tick_summary", {
            "at": db.iso(started), "dispatched": len(dispatch),
            "tools": tool_state, "browser": browser_state,
            "auth_surface": auth_state,
            "finished": len(finished), "notifications": len(notices),
        })
        effectiveness_metrics = {}
        try:
            from . import evograph_metrics
            effectiveness_metrics = {
                "provider_prompt_checks": evograph_metrics.reconcile_provider_prompts(limit=20),
                "rolling": evograph_metrics.refresh_rolling_metrics(),
            }
            db.set_state("evograph_effectiveness_tick", {
                "at": db.utcnow(), "status": "ok",
                "provider_prompt_checks": effectiveness_metrics.get("provider_prompt_checks"),
                "rolling_status": ("skipped" if isinstance(
                    effectiveness_metrics.get("rolling"), dict) and
                    effectiveness_metrics["rolling"].get("skipped") else "refreshed"),
            })
        except Exception as exc:
            effectiveness_metrics = {"status": "unavailable",
                                     "error": type(exc).__name__}
            try:
                db.set_state("evograph_effectiveness_tick", {
                    "at": db.utcnow(), "status": "unavailable",
                    "error": type(exc).__name__,
                })
            except Exception:
                pass
        result = {
            "at": db.iso(started),
            "evograph": graph_memory,
            "evograph_effectiveness": effectiveness_metrics,
            "reconcile": recon,
            "validation_tasks_created": validation_tasks,
            "logins_started": logins_started,
            "research_task": research_task,
            "dispatch": dispatch,
            "finished": finished,
            "reviewable": reviewable,
            "confirmed_to_publish": confirmed,
            "capacity": capacity_state,
            "api_discovery": discovery_state,
            "auth_pending": awaiting,
            "notifications": notices,
            "stats": stats,
            "health": health,
            "paused": paused,
            "actions": actions,
        }
        if fallback:
            invocation_id = os.environ.get("INVOCATION_ID", "")
            capacity_audit = capacity_state if isinstance(capacity_state, dict) else {}
            parity = capacity_audit.get("parity") if isinstance(
                capacity_audit.get("parity"), dict) else {}
            resource = db.get_state("resource_guard", {})
            candidate_gate_differences = _candidate_gate_differences(capacity_audit)
            event = {
                "tick_id": f"NT-{started:%Y%m%dT%H%M%S}-{invocation_id[:12] or 'no-systemd'}",
                "at": started,
                "source": "systemd_fallback" if invocation_id else "fallback_without_systemd",
                "systemd_invocation_id": invocation_id or None,
                "snapshot_id": capacity_audit.get("snapshot_id"),
                "capacity_skip": capacity_audit.get("skipped"),
                "gate_released_ids": list(parity.get("gate_released_ids") or []),
                "scheduler_selected_ids": list(parity.get("scheduler_selected_ids") or []),
                "parity_discrepancies": list(parity.get("discrepancies") or []),
                "candidate_gate_differences": candidate_gate_differences,
                "created_task_ids": list(capacity_audit.get("created") or []),
                "enrichment_created_ids": list(capacity_audit.get("enrichment_created") or []),
                "enrichment_reused_ids": list(capacity_audit.get("enrichment_reused") or []),
                "dispatch_task_ids": [row.get("task_id") for row in dispatch
                                      if row.get("task_id")],
                "queue_counts": stats.get("counts") if isinstance(stats, dict) else {},
                "running": stats.get("running") if isinstance(stats, dict) else None,
                "assigned": stats.get("assigned") if isinstance(stats, dict) else None,
                "memory_level": capacity_audit.get("memory_level"),
                "dispatch_ceiling": (resource.get("dispatch_ceiling")
                                     if isinstance(resource, dict) else None),
            }
            db.state().update_one(
                {"_id": "systemd_tick_audit"},
                {"$set": {"updated_at": db.utcnow()},
                 "$push": {"value": {"$each": [event], "$slice": -80}}},
                upsert=True)
        return result
    finally:
        db.release_lock("tick", lock)


def _candidate_gate_differences(capacity_audit: dict[str, Any]) -> list[dict[str, Any]]:
    """Persist Candidate-level explanations for funnel/Scheduler set differences."""
    parity = capacity_audit.get("parity") or {}
    released = set(parity.get("gate_released_ids") or [])
    selected = set(parity.get("scheduler_selected_ids") or [])
    differences = released.symmetric_difference(selected)
    if not differences:
        return []
    audit_by_id = {
        row.get("candidate_id"): row
        for row in capacity_audit.get("candidate_audit") or []
        if row.get("candidate_id")
    }
    skipped = capacity_audit.get("candidate_skips") or {}
    output = []
    for candidate_id in sorted(differences):
        row = audit_by_id.get(candidate_id) or {}
        gate_action = row.get("gate_action")
        if candidate_id in selected and candidate_id not in released:
            classification = ("scheduler_selected_without_gate_release"
                              if gate_action == "hunt" else
                              f"selected_for_{gate_action}" if gate_action else
                              "selected_without_gate_classification")
        else:
            classification = "gate_released_not_selected"
        output.append({
            "candidate_id": candidate_id,
            "classification": classification,
            "gate_released": candidate_id in released,
            "scheduler_selected": candidate_id in selected,
            "gate_ok": row.get("gate_ok"),
            "gate_action": gate_action,
            "gate_missing": list(row.get("gate_missing") or []),
            "scheduler_skip_reason": skipped.get(candidate_id),
            "program": row.get("program"),
            "host": row.get("host"),
            "path": row.get("path"),
            "category": row.get("category"),
            "evidence_fingerprint": row.get("evidence_fingerprint"),
        })
    return output


def ensure_research_task(*, force: bool = False) -> dict[str, Any] | None:
    """Keep a continuous research feed without manufacturing busy-work.

    One research task is queued at most every ``BUGHUNT_RESEARCH_TASK_INTERVAL_HOURS``
    when no research task is already open.  It targets no live host; the
    research agent reads Watch and public advisories, records structured notes
    in ``bughunt.research`` and optionally creates concrete hunt tasks.
    """
    if db.get_state("paused", False):
        return None
    now = db.utcnow()
    open_task = db.tasks().find_one({
        "category": "WATCH_SECURITY_RESEARCH",
        "test_mode": {"$ne": True},
        "status": {"$in": ["queued", "assigned", "running"]},
    }, {"_id": 0, "task_id": 1, "status": 1})
    if open_task and not force:
        return None
    interval = max(1, config.get_int("BUGHUNT_RESEARCH_TASK_INTERVAL_HOURS", 6))
    last = db.tasks().find_one(
        {"category": "WATCH_SECURITY_RESEARCH", "test_mode": {"$ne": True}},
        {"_id": 0, "task_id": 1, "created_at": 1},
        sort=[("created_at", -1)],
    )
    if last and not force:
        stamp = last.get("created_at")
        if stamp and (now.replace(tzinfo=None)
                      - stamp.replace(tzinfo=None)) < timedelta(hours=interval):
            return None
    programs = db.program_names()
    if not programs:
        return None
    bucket = f"{now:%Y-%m-%dT%H}"
    try:
        recent = list(db.tasks().find(
            {"finished_at": {"$gte": now - timedelta(days=7)},
             "category": {"$ne": "WATCH_SECURITY_RESEARCH"}},
            {"_id": 0, "category": 1, "result.test_validity": 1,
             "result.conclusion": 1}))
    except Exception:
        recent = []
    statuses = Counter()
    reasons = Counter()
    for task in recent:
        validity = ((task.get("result") or {}).get("test_validity") or {})
        status = str(validity.get("status") or "UNKNOWN")
        statuses[status] += 1
        for reason in validity.get("reasons") or []:
            reasons[str(reason)] += 1
    gap_lines = ", ".join(f"{name}={count}" for name, count in statuses.most_common(6))
    reason_lines = "; ".join(f"{text[:100]} (x{count})"
                             for text, count in reasons.most_common(4))
    try:
        open_counts = Counter(
            f"{row.get('category')}:{row.get('status')}" for row in
            db.tasks().find({"status": {"$in": ["queued", "assigned", "running"]}},
                            {"_id": 0, "category": 1, "status": 1}))
    except Exception:
        open_counts = Counter()
    brief = (
        "Read agents/WATCH_SECURITY_RESEARCH.md. Do not repeat WAF/client-compatibility research. "
        "Read the recent research feed first and choose a previously unaddressed, evidence-backed "
        "technology/input-surface question from fresh Watch data. Explain what is new compared to prior notes. "
        "Research artifact paths are outputs, never target endpoints.\n\n"
        f"REAL EVIDENCE GAPS (last 7 days): {gap_lines or 'none'}.\n"
        f"TOP VALIDITY REASONS: {reason_lines or 'none'}.\n"
        f"CURRENT OPEN QUEUE: {dict(open_counts) if open_counts else 'empty'}.\n"
        "Choose one recurring Hunter gap and produce an applicable, source-backed note; "
        "if no new applicable question exists, say exactly which gap remains and create no task.\n\n"
        "Continuous security research for the live Watch programs. This task "
        "does not authorize traffic to a target; use Watch reads and public "
        "advisory sources only.\n\n"
        f"Programs: {', '.join(programs)}\n"
        f"Research window: {bucket}:00Z\n\n"
        "1. Read `bb db stats`, `bb db http --program <p>` and recent "
        "`bb db urls`/`bb db endpoint` samples for the technologies actually "
        "observed.\n"
        "2. Review current CVEs, vendor advisories, security bulletins and "
        "public bug-bounty writeups that match those technologies.\n"
        "3. Translate only applicable techniques into a concrete in-scope "
        "endpoint/parameter workflow. Do not create a generic 'test CVE-X' "
        "task and do not run exploit code or scanners.\n"
        "4. Record each note with structured fields so the Prioritizer can "
        "consume it:\n"
        "   bb research add --title '...' --topic '...' --program <p> "
        "--host <host> --endpoint <url-or-path> --category <WATCH_*> "
        "--confidence 0.0-1.0 --technology '...' --applicability '...' "
        "--note 'why and exact safe first test'\n"
        "5. Create at most five concrete tasks with `bb task create`, each "
        "with a hypothesis, preconditions, safe test and expected secure "
        "behavior. Match the specialist's actual security behavior: an open redirect "
        "is not interpreter injection, and a redirect input alone is not server-side fetch. "
        "When no existing specialist workflow fits, retain a research dependency instead "
        "of relabeling the test. Tasks that do not meet the contract will not dispatch.\n"
        "6. Finish with `bb task result <this-task> --status completed "
        "--summary \"<Persian summary>\" --evidence <research-note-path> --details "
        "'{\"observed_behavior\":\"<actual result>\","
        "\"test_coverage\":\"<sources read; zero target requests>\","
        "\"output_reference\":\"<research-note-path or note ID>\","
        "\"confidence\":0.5,\"conclusion\":\"INCONCLUSIVE\"}'`.\n"
    )
    task, made = tasks.create(
        # Internal research identifier, not a .local fixture or target host.
        program="watch", asset="watch-research",
        endpoint=f"research://watch/{bucket}",
        category="WATCH_SECURITY_RESEARCH",
        agent_role="WATCH_SECURITY_RESEARCH",
        title=f"Continuous research {bucket}",
        brief=brief, priority=30, created_by="scheduler",
        max_requests=0, timeout_minutes=60,
    )
    if not made:
        return None
    return {"task_id": task["task_id"], "status": task["status"],
            "bucket": bucket}


def _ensure_login_tasks() -> list[dict[str, Any]]:
    """Admit at most one safe login per account; never retry a refusal per tick."""
    started = []
    now = db.utcnow()
    for req in auth.pending_requests(limit=20):
        if req.get("status") not in ("pending", "in_progress"):
            continue
        if req.get("login_eligible") is False:
            # The host uses a different authentication origin; a login at the
            # configured origin would not create a usable session there.
            continue
        detail = req.get("detail") or {}
        if req.get("auto_login") is False or detail.get("auto_login") is False:
            continue
        next_at = req.get("next_login_at") or detail.get("next_login_at")
        if next_at and next_at.replace(tzinfo=None) > now.replace(tzinfo=None):
            continue
        target = (req.get("target") or "").strip()
        account = (req.get("account") or "").strip()
        if not target or not account:
            continue
        if login.get_for_account(target, account):
            continue
        try:
            admission = login.admission(target, account, now=now)
            if not admission.get("allowed"):
                reason = admission.get("reason") or admission.get("code") or "login refused"
                if admission.get("code") == "session_already_active":
                    auth.update_request(req["request_id"], "completed",
                                        {"source": "session_reuse", "reason": reason})
                else:
                    auth.defer_login(
                        req["request_id"], reason=reason,
                        next_login_at=admission.get("next_attempt_at"),
                        permanent=bool(admission.get("permanent")),
                        detail={"login_code": admission.get("code"),
                                "origin": admission.get("origin"),
                                "program": admission.get("program")})
                continue
            attempt = login.start(target=target, account=account,
                                  requested_by="scheduler")
            started.append({"target": target, "account": account,
                            "attempt_id": attempt["attempt_id"],
                            "task_id": attempt.get("task_id")})
        except login.LoginRefused as exc:
            auth.defer_login(
                req["request_id"], reason=str(exc),
                next_login_at=exc.next_attempt_at,
                permanent=bool(exc.permanent),
                detail={"login_code": exc.code})
            continue
    return started


def coordinator_actions(dispatch: list[dict[str, Any]], reviewable: list[dict[str, Any]],
                        confirmed: list[dict[str, Any]], awaiting: list[dict[str, Any]],
                        notices: list[dict[str, Any]]) -> list[str]:
    actions: list[str] = []
    for item in dispatch:
        if item.get("delivery_id"):
            actions.append(f"Task {item['task_id']} was dispatched by the scheduler "
                           f"to {item['role']} (delivery {item['delivery_id']}).")
        elif item.get("agent_id"):
            actions.append(
                f"Delegate {item['task_id']} to {item['role']} with "
                f"openbot.send_message recipientAgentIds=[\"{item['agent_id']}\"], "
                f"expectsReply=true, text=<the packet below>. Then record: "
                f"bb task dispatched {item['task_id']} <deliveryId>")
        else:
            actions.append(f"Task {item['task_id']} has no agent mapping; run bb agents sync.")
    for task in reviewable[:10]:
        result = task.get("result") or {}
        actions.append(
            f"Review {task['task_id']} ({task['agent_role']}): "
            f"{result.get('status')} confidence={result.get('confidence')} "
            f"- {str(result.get('summary'))[:300]}")
    for finding in confirmed:
        actions.append(f"Publish confirmed finding {finding['finding_id']} with: "
                       f"bb finding publish {finding['finding_id']}")
    if awaiting:
        actions.append(f"{len(awaiting)} authentication request(s) are pending; "
                       "tell the owner only what is needed.")
    try:
        from . import blockers
        tracked = blockers.compact()
        if tracked:
            actions.append("Blocker register (use these stable ids; do not restate "
                           "the same issue as a new one): " + " | ".join(tracked))
    except Exception as exc:
        actions.append(f"Blocker register unavailable: {type(exc).__name__}")
    if notices:
        actions.append("Include the pending owner notifications in your reply, briefly.")
    try:
        ready = readiness.compact()
    except Exception:
        ready = {}
    if isinstance(ready, dict) and ready:
        programs = ready.get("programs") or {}
        detailed = "; ".join(
            f"{name}: level={row.get('level')} sessions={row.get('usable_sessions')} "
            f"single={row.get('single_ready')} two={row.get('two_ready')} "
            f"owned_resources={row.get('owned_resources')} "
            f"anonymous={row.get('anonymous_ready')}"
            for name, row in programs.items())
        if not dispatch or any(row.get("blocked_lanes") for row in programs.values()):
            actions.append(
                "Readiness (live, not historical): "
                f"anonymous_hunting={ready.get('anonymous_hunting_available')}; "
                f"usable_sessions={ready.get('usable_authenticated_sessions')}; "
                f"single_ready={ready.get('single_account_discovery_ready')}; "
                f"two_ready={ready.get('two_account_comparison_ready')}; "
                f"owned_resources={ready.get('observed_owned_resources')}. "
                f"{detailed}. Report only the exact blocked dependency and continue "
                "every other eligible lane.")
    if not actions:
        actions.append("Nothing needs action. Call openbot.routine_no_update and end.")
    return actions


def mark_dispatched(task_id: str, delivery_id: str) -> None:
    db.tasks().update_one({"task_id": task_id},
                          {"$set": {"delivery_id": delivery_id, "updated_at": db.utcnow()}})
    db.event(task_id, "delegated", {"delivery_id": delivery_id}, actor="WATCH_COORDINATOR")
    try:
        from . import evograph
        evograph.ingest_task(task_id, include_runtime=False)
    except Exception:
        # Memory write failure must never roll back native delivery.
        pass


def health_summary() -> dict[str, Any]:
    import shutil
    import subprocess

    out: dict[str, Any] = {}
    resource=db.get_state('resource_guard',{})
    if isinstance(resource,dict):
        out['resource_guard']={k:v for k,v in resource.items() if k in {
            'at','renderers','tabs','browser_contexts_including_default','mem_available_kib',
            'swap_used_kib','swap_in_pages_delta','swap_out_pages_delta','memory_psi',
            'openbot_memory_current','openbot_oom_kill','global_oom_kill','dispatch_ceiling'}}
    try:
        out["mongo"] = "ok" if db.client().admin.command("ping").get("ok") else "error"
    except Exception as exc:
        out["mongo"] = f"error: {exc}"
    try:
        stats = tasks.stats()
        out["queue"] = stats
    except Exception as exc:
        out["queue"] = f"error: {exc}"
    broker = auth.broker_call("/health", timeout=5)
    out["broker"] = broker.get("status", broker.get("error", "unknown"))
    for unit in ("openbot.service", "watch-api.service", "watch-heavy.service"):
        try:
            state = subprocess.run(["systemctl", "is-active", unit], capture_output=True,
                                   text=True, timeout=5).stdout.strip()
        except Exception:
            state = "unknown"
        out[unit] = state
    try:
        usage = shutil.disk_usage("/")
        out["disk_free_gb"] = round(usage.free / 1e9, 1)
    except Exception:
        pass
    try:
        with open("/proc/loadavg") as fh:
            out["loadavg"] = fh.read().split()[:3]
    except OSError:
        pass
    try:
        operational = operational_metrics()
        out["hunting"] = operational
        out["hunting_status"] = operational["status"]
    except Exception as exc:
        out["hunting"] = f"error: {type(exc).__name__}: {exc}"
        out["hunting_status"] = "unknown"
    try:
        out["readiness"] = readiness.compact()
    except Exception as exc:
        out["readiness"] = {"error": f"{type(exc).__name__}: {exc}"}
    return out


def operational_metrics(hours: int = 24) -> dict[str, Any]:
    """Return production-hunt KPIs without counting ops/auth/research/test work.

    A task is *started* only after the specialist claims it (``started_at``),
    not when the Coordinator merely leases or dispatches it.  A task is
    *completed* only when request/response evidence passed the evidence gate.
    This deliberately prevents heartbeats, tool-version checks, enrichment and
    untested completions from making Hunting look healthy.
    """
    now = db.utcnow()
    cutoff = now - timedelta(hours=max(1, hours))
    hunt = {
        "test_mode": {"$ne": True},
        "category": {"$nin": sorted(tasks.NON_HUNT_CATEGORIES)},
    }
    started = db.tasks().count_documents({**hunt, "started_at": {"$gte": cutoff}})
    completed = db.tasks().count_documents({
        **hunt,
        "status": "completed",
        "finished_at": {"$gte": cutoff},
        "evidence_criterion": "TESTED_WITH_EVIDENCE",
    })
    evaluated = db.tasks().count_documents({
        **hunt, "finished_at": {"$gte": cutoff},
        "test_validity.hypothesis_evaluated": True})
    validity_counts = {
        label: db.tasks().count_documents({
            **hunt, "finished_at": {"$gte": cutoff}, "test_validity.status": label})
        for label in ("VALID_NEGATIVE", "INCONCLUSIVE", "INSUFFICIENT_EVIDENCE",
                      "BLOCKED_BEFORE_EVALUATION", "CANDIDATE")}
    meaningful_last = db.tasks().find_one(
        {**hunt, "test_validity.hypothesis_evaluated": True,
         "evidence_criterion": "TESTED_WITH_EVIDENCE", "finished_at": {"$ne": None}},
        {"_id": 0, "task_id": 1, "finished_at": 1}, sort=[("finished_at", -1)]) or {}
    running_rows = list(db.tasks().find(
        {**hunt, "status": "running"},
        {"_id": 0, "task_id": 1, "agent_role": 1, "started_at": 1},
    ))
    blocked = db.tasks().count_documents({
        **hunt, "status": {"$in": ["blocked_auth", "blocked_waf", "blocked_rate_limit", "waiting_for_human"]},
    })
    candidates = db.findings().count_documents({
        "test_mode": {"$ne": True}, "state": "CANDIDATE",
    })
    confirmed = db.findings().count_documents({
        "test_mode": {"$ne": True}, "state": "CONFIRMED",
    })

    last_rows = list(db.tasks().find(
        {
            **hunt,
            "$or": [
                {"status": "running", "started_at": {"$ne": None}},
                {"evidence_criterion": "TESTED_WITH_EVIDENCE",
                 "finished_at": {"$ne": None}},
            ],
        },
        {"_id": 0, "task_id": 1, "started_at": 1, "finished_at": 1},
    ))
    last_at = None
    last_task_id = None
    for row in last_rows:
        stamp = row.get("finished_at") or row.get("started_at")
        if stamp is not None and (last_at is None or stamp > last_at):
            last_at = stamp
            last_task_id = row.get("task_id")

    paused = bool(db.get_state("paused", False))
    if paused:
        status = "paused"
    else:
        recent_evidence = db.tasks().count_documents({**hunt, 'status':'completed','finished_at':{'$gte':now-timedelta(minutes=30)},
            'evidence_criterion':'TESTED_WITH_EVIDENCE', 'test_validity.hypothesis_evaluated':True,
            'conclusion':{'$in':['TESTED_NEGATIVE','CANDIDATE','CONFIRMED_VULNERABILITY']}})
        native_memory = openbot.memory_level()
        status = ('hunting_active' if recent_evidence and native_memory not in ('low','critical')
                  else 'DEGRADED')
    try:
        ready = readiness.compact()
    except Exception as exc:
        ready = {"error": f"{type(exc).__name__}: {exc}"}
    qualified = {"idor": 0, "business_logic": 0, "two_principal": 0,
                 "single_principal": 0, "total": 0}
    if isinstance(ready, dict):
        for row in (ready.get("programs") or {}).values():
            counts = row.get("qualified_hypotheses") or {}
            for key in qualified:
                qualified[key] += int(counts.get(key) or 0)
    review_backlog = db.tasks().count_documents(
        {"status": "needs_review", "test_mode": {"$ne": True}})
    oldest_review = db.tasks().find_one(
        {"status": "needs_review", "test_mode": {"$ne": True}},
        {"updated_at": 1}, sort=[("updated_at", 1)]) or {}
    review_age_hours = None
    if oldest_review.get("updated_at"):
        review_age_hours = round(
            (now.replace(tzinfo=None) -
             oldest_review["updated_at"].replace(tzinfo=None)).total_seconds() / 3600, 1)
    all_validity = {
        label: db.tasks().count_documents(
            {"test_mode": {"$ne": True}, "test_validity.status": label})
        for label in ("VALID_NEGATIVE", "INCONCLUSIVE", "INSUFFICIENT_EVIDENCE",
                      "BLOCKED_BEFORE_EVALUATION", "CREDIBLE_CANDIDATE", "UNKNOWN")
    }
    tool_quality: dict[str, Any] = {}
    try:
        from . import tooling
        tool_quality = tooling.tool_quality()
    except Exception as exc:
        tool_quality = {"error": type(exc).__name__}
    quality = {
        "review_backlog": review_backlog,
        "review_backlog_oldest_hours": review_age_hours,
        "valid_negative_total": all_validity.get("VALID_NEGATIVE", 0),
        "insufficient_evidence_total": all_validity.get("INSUFFICIENT_EVIDENCE", 0),
        "candidate_total": all_validity.get("CREDIBLE_CANDIDATE", 0),
        "hypothesis_evaluated_total": db.tasks().count_documents(
            {"test_mode": {"$ne": True},
             "test_validity.hypothesis_evaluated": True}),
        "tool_bound_rate": tool_quality.get("bound_tool_run_rate"),
        "active_tool_bound_rate": tool_quality.get("active_bound_tool_run_rate"),
        "invalid_marker_rate": tool_quality.get("invalid_marker_rate"),
    }
    return {
        "at": db.iso(now),
        "window_hours": max(1, hours),
        "status": status,
        "paused": paused,
        "pause": db.get_state("paused_meta", {}),
        "tasks_started": started,
        "tasks_completed_with_evidence": completed,
        "tasks_hypothesis_evaluated": evaluated,
        "test_validity_counts": validity_counts,
        "last_meaningful_hunting_task": meaningful_last.get("task_id"),
        "last_meaningful_hunting_activity": db.iso(meaningful_last["finished_at"])
        if meaningful_last.get("finished_at") else None,
        "running_hunters": len({row.get("agent_role") for row in running_rows
                                if row.get("agent_role")}),
        "running_tasks": [row.get("task_id") for row in running_rows],
        "blocked_tasks": blocked,
        "candidate_findings": candidates,
        "confirmed_findings": confirmed,
        "last_real_hunting_activity": db.iso(last_at) if last_at else None,
        "last_real_hunting_task": last_task_id,
        "anonymous_hunting_available": (ready.get("anonymous_hunting_available")
                                        if isinstance(ready, dict) else None),
        "usable_authenticated_sessions": (ready.get("usable_authenticated_sessions")
                                          if isinstance(ready, dict) else None),
        "single_account_discovery_ready": (ready.get("single_account_discovery_ready")
                                           if isinstance(ready, dict) else []),
        "two_account_comparison_ready": (ready.get("two_account_comparison_ready")
                                         if isinstance(ready, dict) else []),
        "observed_owned_resources": (ready.get("observed_owned_resources")
                                     if isinstance(ready, dict) else None),
        "qualified_hypotheses": qualified,
        "readiness": ready,
        "quality": quality,
        "tool_quality": tool_quality,
    }


def daily_summary() -> dict[str, Any]:
    from datetime import datetime, timedelta, timezone

    now = db.utcnow()
    day_ago = now - timedelta(hours=24)
    completed = list(db.tasks().find({"finished_at": {"$gte": day_ago}}, {"_id": 0}))
    new_findings = list(db.findings().find({"created_at": {"$gte": day_ago}}, {"_id": 0}))
    confirmed = [f for f in new_findings if f["state"] == "CONFIRMED"]
    by_agent: dict[str, int] = {}
    for task in completed:
        by_agent[task["agent_role"]] = by_agent.get(task["agent_role"], 0) + 1
    stats = tasks.stats()
    auth_pending = len(auth.pending_requests())
    health = health_summary()
    lines = [
        f"# Daily bug-hunter summary - {now:%Y-%m-%d}",
        "",
        f"- Tasks finished in 24h: **{len(completed)}**",
        f"- New findings: **{len(new_findings)}** (confirmed: **{len(confirmed)}**)",
        f"- Queue: {stats['running']} running, {stats['open']} open, "
        f"{stats['blocked_auth']} waiting for authentication",
        f"- Pending auth requests: {auth_pending}",
        f"- Health: MongoDB {health.get('mongo')}, broker {health.get('broker')}, "
        f"OpenBot {health.get('openbot.service')}, Watch API {health.get('watch-api.service')}",
        "",
        "## Tasks by agent",
    ]
    for role, count in sorted(by_agent.items(), key=lambda kv: -kv[1]):
        lines.append(f"- {role}: {count}")
    by_status: dict[str, int] = {}
    for task in completed:
        key = task.get("status") or "(unspecified)"
        by_status[key] = by_status.get(key, 0) + 1
    lines += ["", "## Outcome funnel"]
    for status, count in sorted(by_status.items(), key=lambda kv: -kv[1]):
        lines.append(f"- {status}: {count}")
    by_tested: dict[str, int] = {}
    for task in completed:
        if task.get("tested") is True:
            key = task.get("conclusion") or "(unspecified)"
            by_tested[key] = by_tested.get(key, 0) + 1
    lines += ["", "## Test outcomes (security tests)"]
    if by_tested:
        for conclusion, count in sorted(by_tested.items(), key=lambda kv: -kv[1]):
            lines.append(f"- {conclusion}: {count}")
    else:
        lines.append("- (no security tests ran)")
    failure_statuses = {"failed", "blocked_waf", "blocked_rate_limit", "blocked_auth"}
    by_failure: dict[str, int] = {}
    for task in completed:
        if task.get("status") in failure_statuses:
            key = task.get("conclusion") or "(unspecified)"
            by_failure[key] = by_failure.get(key, 0) + 1
    lines += ["", "## Failure & block reasons"]
    if by_failure:
        for conclusion, count in sorted(by_failure.items(), key=lambda kv: -kv[1]):
            lines.append(f"- {conclusion}: {count}")
    else:
        lines.append("- (no failures or blocks)")
    if confirmed:
        lines += ["", "## Confirmed findings"]
        for finding in confirmed:
            lines.append(f"- **{finding['title']}** ({finding['severity']}) - "
                         f"{finding['program_name']} - `{finding['finding_id']}`")
    path = config.REPORTS / "daily" / f"{now:%Y-%m-%d}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    notify.queue(kind="daily_summary", title="Daily bug-hunter summary",
                 body="\n".join(lines[2:9]), ref={"date": f"{now:%Y-%m-%d}"},
                 dedupe_minutes=600)
    return {"path": str(path), "markdown": "\n".join(lines), "stats": stats,
            "completed": len(completed), "findings": len(new_findings),
            "confirmed": len(confirmed)}
