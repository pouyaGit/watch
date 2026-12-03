"""``bb`` - the CLI every agent uses to read Watch, claim tasks and file results.

The CLI contains no investigation logic and no credentials.  It is safe for an
agent with full filesystem access to read: the database user it uses has
``read`` on ``watch`` and ``readWrite`` on the agent-owned ``bughunt`` database.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import (auth, authorization, browser_capture, config, db, findings, guard,
               evograph, intel, jsflow, notify, openbot, pilot, readiness,
               resource_evidence, run_budget, scoring, tasks, tick, tooling,
               validity)


def _print(obj: Any) -> None:
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def _load_json(value: str | None) -> dict[str, Any]:
    if not value:
        return {}
    if value == "-":
        return json.load(sys.stdin)
    path = Path(value)
    # An inline JSON object can exceed the filesystem name limit; avoid calling
    # stat() on it (the old code raised OSError: File name too long).
    try:
        looks_like_path = len(value) < 4096 and "\n" not in value and path.exists()
    except OSError:
        looks_like_path = False
    if looks_like_path:
        return json.loads(path.read_text())
    return json.loads(value)


def _task_or_die(task_id: str) -> dict[str, Any]:
    doc = tasks.get(task_id)
    if not doc:
        sys.exit(f"unknown task: {task_id}")
    return doc


# --- commands --------------------------------------------------------------

def cmd_tick(args) -> None:
    result = tick.tick(auto_send=not args.no_auto_send, limit=args.limit,
                       fallback=args.fallback)
    if args.daily:
        result["daily"] = tick.daily_summary()
    if args.json:
        _print(result)
        return
    if result.get("busy"):
        print("A tick is already running.")
        return
    print(f"# Bug-hunter tick {result['at']}")
    print(f"Queue: {result['stats']}")
    if result.get("reconcile"):
        print(f"Recovery: {result['reconcile']}")
    if result.get("logins_started"):
        print(f"Login tasks started: {result['logins_started']}")
    print("\n## Actions for the Coordinator")
    for line in result["actions"]:
        print(f"- {line}")
    if result.get("dispatch"):
        print("\n## Task packets")
        for item in result["dispatch"]:
            print(f"\n### {item['task_id']} -> {item['role']} (agent_id: {item['agent_id']})")
            print(item["message"])
    if result.get("notifications"):
        print("\n## Owner notifications pending")
        print(notify.format_lines(result["notifications"]))
    if result.get("auth_pending"):
        print("\n## Authentication requests")
        for req in result["auth_pending"]:
            print(f"- {req['request_id']} {req['target']}/{req['account']} "
                  f"task={req.get('task_id')} status={req['status']} reason={req['reason']}")
    if result.get("confirmed_to_publish"):
        print("\n## Confirmed findings to publish")
        for f in result["confirmed_to_publish"]:
            print(f"- {f['finding_id']} {f['title']}")
    if args.daily and result.get("daily"):
        print("\n## Daily summary")
        print(result["daily"]["markdown"])


def cmd_task_show(args) -> None:
    task = _task_or_die(args.task_id)
    task.pop("_id", None)
    if args.json:
        _print(task)
        return
    print(f"TASK {task['task_id']}  [{task['status']}]  role={task['agent_role']} "
          f"priority={task['priority']}")
    print(f"Program: {task['program_name']}  Asset: {task['asset']}")
    print(f"Category: {task['category']}  Endpoint: {task.get('endpoint')}")
    print(f"Created: {task['created_at']}  Deadline: {task.get('deadline')}")
    print("\nBRIEF\n" + (task.get("brief") or ""))
    if task.get("result"):
        print("\nRESULT\n" + json.dumps(task["result"], ensure_ascii=False, indent=2,
                                        default=str))


def _executing_agent(args, task: dict) -> str:
    explicit = args.agent or os.environ.get("OPENBOT_AGENT_ID")
    if explicit:
        return explicit
    from . import interactive
    try:
        return interactive.actor()["agent_id"]
    except interactive.Refused:
        return task.get("agent_id") or "agent"


def cmd_task_claim(args) -> None:
    from . import lab_scope
    held = lab_scope.hold_problem("Task claim") if lab_scope.enabled() else None
    if held:
        sys.exit(held)
    agent = _executing_agent(args, _task_or_die(args.task_id))
    doc = tasks.claim(args.task_id, agent)
    if not doc:
        _task_or_die(args.task_id)
        sys.exit("task cannot be claimed in its current state (already running or closed)")
    started = None
    if doc.get("category") == "AUTH_LOGIN":
        started = auth.broker_call(f"/v1/login/by-task/{doc['task_id']}/start",
                                   "POST", {}, timeout=20)
    _print({"ok": True, "task_id": doc["task_id"], "status": doc["status"],
            "deadline": doc.get("deadline"), "login_started": started})


def cmd_task_note(args) -> None:
    _task_or_die(args.task_id)
    tasks.note(args.task_id, args.text, actor=args.agent or "agent")
    _print({"ok": True})


def cmd_task_result(args) -> None:
    task = _task_or_die(args.task_id)
    if task["status"] in ("completed", "failed"):
        _print({"ok": True, "already": True, "status": task["status"]})
        return
    details = _load_json(args.details) if args.details else {}
    doc = tasks.complete(args.task_id, status=args.status, summary=args.summary,
                         confidence=args.confidence, evidence=args.evidence or [],
                         details=details, agent_id=_executing_agent(args, task))
    _print({"ok": bool(doc), "task_id": args.task_id, "status": doc.get('status') if doc else None,
            "result_contract": (doc.get('result') or {}).get('result_contract') if doc else None,
            "test_validity": (doc.get('result') or {}).get('test_validity') if doc else None,
            "coverage_eligible": (doc.get('result') or {}).get('coverage_eligible') if doc else None})


def cmd_task_need_auth(args) -> None:
    task = _task_or_die(args.task_id)
    req = tasks.need_auth(args.task_id, target=args.target, account=args.account,
                          reason=args.reason, agent_id=args.agent or "agent")
    _print({"ok": True, "task_id": task["task_id"], "status": "blocked_auth",
            "request_id": req["request_id"],
            "note": "Other tasks continue. Do not contact the owner directly."})


def cmd_task_dispatched(args) -> None:
    tick.mark_dispatched(args.task_id, args.delivery_id)
    _print({"ok": True})


def cmd_task_create(args) -> None:
    try:
        doc, created = tasks.create(
            program=args.program, asset=args.asset, endpoint=args.endpoint,
            category=args.category, agent_role=args.role, title=args.title,
            brief=args.brief, priority=args.priority, parameter=args.parameter or "",
            auth_required=args.auth_required, auth_target=args.auth_target or "",
            auth_account=args.auth_account or "", created_by=args.created_by,
            timeout_minutes=args.timeout, max_requests=args.max_requests,
            force=args.force,
            vulnerability_hypothesis=args.hypothesis or "",
            attack_preconditions=args.preconditions or "",
            proposed_safe_test=args.safe_test or "",
            expected_secure_behavior=args.expected or "",
            baseline_plan=getattr(args, "baseline", "") or "",
            validation_criteria=getattr(args, "validation", "") or "",
            finding_id=getattr(args, "finding_id", None),
            metadata=_load_json(getattr(args, "metadata", None)),
            quality_gate_passed=bool(getattr(args, "quality_gate_passed", False)),
            authenticated_account=args.auth_account or "",
            pilot_id=args.pilot_id or "")
    except ValueError as exc:
        sys.exit(str(exc))
    _print({"ok": True, "created": created, "task_id": doc["task_id"],
            "status": doc["status"], "duplicate_of": None if created else doc["task_id"]})


def cmd_research(args) -> None:
    if args.action == "add":
        doc = {
            "title": args.title, "topic": args.topic, "sources": args.source or [],
            "technology": args.technology or "", "applicability": args.applicability,
            "confidence": args.confidence, "note": config.redact(args.note or ""),
            "created_by": args.agent or "WATCH_SECURITY_RESEARCH",
            "created_at": db.utcnow()}
        # Structured fields turn a research note into a consumable hypothesis.
        for field in ("program", "host", "endpoint", "path", "category",
                      "parameter", "account"):
            value = getattr(args, field, None)
            if value:
                doc[field] = value.strip() if isinstance(value, str) else value
        if args.technology_list:
            doc["technology_list"] = args.technology_list
        inserted = db.research().insert_one(doc)
        research_id = str(inserted.inserted_id)
        if doc.get("program"):
            try:
                evograph.record_research(
                    doc["program"], research_id, title=doc["title"],
                    topic=doc["topic"], technology=doc.get("technology", ""),
                    applicability=doc["applicability"],
                    confidence=doc.get("confidence"),
                    host=doc.get("host", ""), endpoint=doc.get("endpoint", ""),
                    category=doc.get("category", ""),
                    parameter=doc.get("parameter", ""),
                    source_count=len(doc.get("sources") or []),
                    agent=doc.get("created_by", ""))
            except Exception:
                pass  # research remains authoritative; graph memory is fail-open
        _print({"ok": True, "research_id": research_id,
                "structured": bool(doc.get("program") and
                                   doc.get("host") and
                                   doc.get("endpoint") and
                                   doc.get("category"))})
    else:
        _print(list(db.research().find({}, {"_id": 0}).sort("created_at", -1).limit(args.limit)))


def cmd_xss(args) -> None:
    """Bounded source-to-sink trace over one observed JavaScript asset."""
    if args.action != "js-trace":
        raise SystemExit(f"unknown xss action: {args.action}")
    source_kinds = sum(bool(value) for value in
                       (args.file, args.from_evidence, args.fetch))
    if source_kinds != 1:
        raise SystemExit("exactly one of --file, --from-evidence or --fetch is required")
    meta: dict[str, Any] = {"content_type": args.content_type or "",
                            "analysis_complete": True, "url": args.url or ""}
    raw_bytes: bytes | None = None
    text = ""
    if args.file:
        path = Path(args.file)
        if not path.exists():
            raise SystemExit(f"file not found: {args.file}")
        raw_bytes = path.read_bytes()[:args.max_bytes]
        text = raw_bytes.decode("utf-8", "replace")
        meta["artifact"] = str(path)
    elif args.from_evidence:
        text, meta = jsflow.text_from_artifact(args.from_evidence)
        if not text:
            raise SystemExit("no response body found in the evidence artifact")
        meta.setdefault("content_type", args.content_type or "")
        if args.url:
            meta["url"] = args.url
    else:
        if not args.program or not args.host or not args.url:
            raise SystemExit("--fetch requires --program, --host, --url and --task-id")
        fetched = jsflow.fetch_asset(args.program, args.host, args.url,
                                     task_id=args.task_id or "",
                                     max_bytes=args.max_bytes)
        text = fetched.pop("text", "")
        meta = {**meta, **fetched}
        if not fetched.get("ok") or fetched.get("status") != 200:
            _print(fetched)
            return
    content_type = (args.content_type or meta.get("content_type") or "")
    result = jsflow.analyze(
        text, asset_url=args.url or meta.get("url") or "",
        content_type=content_type, csp=args.csp or "",
        trusted_types=args.trusted_types or "",
        reachable_workflow=args.workflow or "",
        evidence_path=meta.get("artifact") or args.from_evidence or "",
        analysis_complete=bool(meta.get("analysis_complete", True)))
    result["source"] = {key: meta.get(key) for key in
                        ("artifact", "url", "status", "content_type", "bytes",
                         "truncated", "complete", "analysis_complete")}
    if not args.no_write:
        result["analysis_evidence_path"] = jsflow.write_evidence(
            result, task_id=args.task_id or "", asset_text=text,
            raw_bytes=raw_bytes)
    _print(result)


def cmd_tasks(args) -> None:
    rows = tasks.list_tasks(status=args.status, program=args.program, role=args.role,
                            limit=args.limit)
    if args.json:
        _print(rows)
        return
    for t in rows:
        print(f"{t['task_id']}  {t['status']:<13} {t['priority']:>3}  "
              f"{t['agent_role']:<26} {t['program_name']:<16} {t.get('endpoint') or ''}")


def cmd_db(args) -> None:
    w = db.watch()
    if args.what == "stats":
        _print({"watch": db.watch_counts(), "bughunt": tasks.stats(),
                "programs": db.program_names()})
    elif args.what == "programs":
        rows = []
        for p in db.programs():
            rows.append({"program_name": p.get("program_name"),
                         "scopes": p.get("scopes") or [],
                         "ooscopes": p.get("ooscopes") or [],
                         "config": p.get("config") or {}})
        _print(rows)
    elif args.what == "endpoint":
        query: dict[str, Any] = {}
        if args.program:
            query["program_name"] = args.program
        if args.path:
            query["path"] = args.path
        if args.q:
            query["$or"] = [{"path": {"$regex": args.q, "$options": "i"}},
                            {"params": {"$regex": args.q, "$options": "i"}}]
        rows = list(w["endpoints"].find(query, {"_id": 0}).sort("hit_count", -1).limit(args.limit))
        _print(rows)
    elif args.what == "http":
        query = {}
        if args.program:
            query["program_name"] = args.program
        if args.host:
            query["subdomain"] = {"$regex": args.host, "$options": "i"}
        if args.q:
            query["$or"] = [{"title": {"$regex": args.q, "$options": "i"}},
                            {"tech": {"$regex": args.q, "$options": "i"}}]
        rows = list(w["http"].find(query, {"_id": 0}).limit(args.limit))
        _print(rows)
    elif args.what == "urls":
        query = {}
        if args.program:
            query["program_name"] = args.program
        if args.q:
            query["url"] = {"$regex": args.q, "$options": "i"}
        rows = list(w["urls"].find(query, {"_id": 0}).limit(args.limit))
        _print(rows)
    elif args.what == "findings":
        query = {}
        if args.program:
            query["program_name"] = args.program
        rows = list(w["finding"].find(query, {"_id": 0}).sort("first_seen", -1)
                    .limit(args.limit))
        _print(rows)
    elif args.what == "subdomains":
        query = {}
        if args.program:
            query["program_name"] = args.program
        if args.q:
            query["subdomain"] = {"$regex": args.q, "$options": "i"}
        rows = list(w["live_subdomains"].find(query, {"_id": 0}).limit(args.limit))
        _print(rows)
    else:
        sys.exit("unknown db query")


def cmd_prioritize(args) -> None:
    result = scoring.prioritise(program=args.program, limit=args.limit,
                                create_tasks=args.create,
                                min_priority=args.min_priority)
    if args.json:
        _print(result)
        return
    print(f"Programs: {', '.join(result['programs'])}  ranked: {result['count']}  "
          f"tasks created: {len(result['created'])}")
    for item in result["ranked"]:
        print(f"{item['priority']:>3}  {item['category']:<26} "
              f"{item['program_name']:<14} {item['path']}  "
              f"params={','.join(item['params'][:6])}")
    if result["created"]:
        print("\nCreated: " + ", ".join(result["created"]))
    for reason in result.get("blocked") or []:
        print(f"  blocked: {reason}")


def _recon_evidence(program: str, host: str = "", limit: int = 200) -> dict[str, Any]:
    """Existing x8/katana/browser evidence available to a specialist.

    This is a read-only view.  It never starts a scanner; it exposes what Watch
    and the Browser already observed so a task can choose a bounded next step.
    """
    from urllib.parse import urlsplit
    query: dict[str, Any] = {"program_name": program}
    if host:
        query["subdomain"] = host
    endpoints = []
    for row in db.watch()["endpoints"].find(
            query, {"_id": 0, "subdomain": 1, "path": 1, "example_url": 1,
                    "params": 1, "params_from_crawl": 1, "param_records": 1,
                    "x8_checked": 1, "x8_last_checked": 1,
                    "hit_count": 1}).sort("hit_count", -1).limit(limit):
        endpoints.append(row)
    urls = []
    for row in db.watch()["urls"].find(
            {**query, "sources": {"$exists": True}},
            {"_id": 0, "subdomain": 1, "url": 1, "path": 1, "params": 1,
             "sources": 1}).sort("last_update", -1).limit(limit):
        urls.append(row)
    intel_query: dict[str, Any] = {"program": program}
    if host:
        intel_query["host"] = host
    verified = list(db.target_intel().find(
        {**intel_query, "observation_level": "http_verified"},
        {"_id": 0, "host": 1, "endpoint": 1, "normalized_endpoint": 1,
         "method": 1, "methods": 1, "observed_status": 1, "final_status": 1,
         "content_type": 1, "observed_parameters": 1,
         "observed_body_parameters": 1, "observed_object_ids": 1,
         "discovery_source": 1, "browser_capture_id": 1,
         "browser_evidence_path": 1, "evidence_path": 1,
         "known_functionality": 1, "supporting_evidence": 1}).sort(
            "updated_at", -1).limit(limit))
    x8_params = sorted({str(name) for row in endpoints
                        for name in (row.get("params_from_crawl") or []) +
                        (row.get("params") or []) if str(name).strip()})
    sources: dict[str, int] = {}
    for row in urls:
        for source in row.get("sources") or []:
            sources[str(source)] = sources.get(str(source), 0) + 1
    return {
        "program": program, "host": host or None,
        "endpoints": endpoints[:limit],
        "urls": urls[:limit],
        "verified_intel": verified[:limit],
        "x8_parameters": x8_params[:200],
        "url_sources": sources,
        "browser_captures": [
            row for row in verified
            if row.get("discovery_source") == "browser.capture"
            or row.get("browser_capture_id")],
    }


def cmd_intel(args) -> None:
    if args.action == "build":
        programs = [args.program] if args.program else db.program_names()
        result = {program: intel.build_program(program, limit=args.limit,
                                               offset=args.offset)
                  for program in programs}
        _print(result)
    elif args.action == "show":
        record = intel.get(args.program, args.host, args.path or "/", args.method)
        _print(record or {"found": False})
    elif args.action == "observe":
        headers = {}
        for item in getattr(args, "header", None) or []:
            name, separator, value = item.partition(":")
            if not separator or not name.strip() or "\r" in value or "\n" in value:
                sys.exit("headers must use --header 'Name: value'")
            headers[name.strip()] = value.strip()
        _print(intel.observe_http(args.program, args.host, args.url,
                                  method=args.method, account=args.account,
                                  wait_ms=args.wait_ms, ua_profile=args.ua_profile,
                                  compare_ua=args.compare_ua, max_requests=args.max_requests,
                                  capture_excerpt=getattr(args, 'capture_excerpt', False),
                                  body=getattr(args, 'body', '') or '',
                                  role=args.role, task_id=args.task_id,
                                  content_type=getattr(args, 'content_type', 'application/json'),
                                  headers=headers))
    elif args.action == "capture":
        _print(browser_capture.capture(args.program, args.host, args.url,
                                       wait_ms=args.wait_ms, max_api=args.max_api,
                                       max_requests=args.max_requests,
                                       task_id=getattr(args, "task_id", ""),
                                       account=getattr(args, "account", ""),
                                       interaction=getattr(args, "interaction", "")))
    elif args.action == "discover":
        from . import discovery
        if getattr(args, "create", False):
            _print({"created": discovery.ensure_discovery_tasks(limit=1)})
        else:
            _print(discovery.plan(args.program, host=getattr(args, "host", "") or "",
                                  limit=getattr(args, "limit", discovery.MAX_PATHS)))
    elif args.action == "recon":
        _print(_recon_evidence(args.program, getattr(args, "host", "") or "",
                               limit=getattr(args, "limit", 200)))
    elif args.action == "reclassify":
        _print(intel.reclassify_retained(
            program=getattr(args, "program", None),
            host=getattr(args, "host", None) or None,
            limit=getattr(args, "limit", 200) or 200,
            apply=bool(getattr(args, "apply", False))))
    elif args.action == "backfill":
        _print(intel.backfill_response_structure(
            args.program, limit=getattr(args, "limit", 500)))
    elif args.action == "feedback":
        _print(intel.backfill_input_behavior(
            args.program, task_ids=getattr(args, "task_id", None),
            limit=getattr(args, "limit", 500),
            dry_run=bool(getattr(args, "dry_run", False))))
    elif args.action == "stats":
        _print(intel.stats(args.program))
    else:
        sys.exit("unknown intel action")


def cmd_workflow(args) -> None:
    from . import workflows

    if args.action == "show":
        _print(workflows.summary(program=args.program or None))
    elif args.action == "quality":
        _print(workflows.quality_report(since_hours=args.hours))
    elif args.action == "record":
        _print(workflows.record())
    elif args.action == "tick":
        _print(workflows.tick(dry_run=bool(args.dry_run), force=True))
    else:
        sys.exit("unknown workflow action")


def cmd_skills(args) -> None:
    import json as _json
    from pathlib import Path as _Path

    path = _Path("/var/lib/bughunt/openbot-skill-assignment.json")
    if not path.exists():
        sys.exit("no skill assignment manifest; run the install script")
    data = _json.loads(path.read_text(encoding="utf-8"))
    if args.json:
        _print(data)
        return
    for role, info in sorted(data.get("agents", {}).items()):
        if args.agent and args.agent != role:
            continue
        skills = [item["slug"] for item in info.get("skills", [])]
        errors = [item for item in info.get("skills", [])
                  if item.get("state") != "loaded"]
        print(f"{role:<26} effective={info.get('effective_count')} "
              f"managed={len(info.get('managed', []))} "
              f"assigned={len(skills)} errors={len(errors)}")
        print("  " + ", ".join(skills))
        for item in errors:
            print(f"  ERROR {item.get('slug')}: {item.get('problem')}")
    if data.get("errors"):
        print("global errors: " + "; ".join(data["errors"]))


def cmd_capacity(args) -> None:
    from . import capacity

    if args.action == "status":
        _print(capacity.status())
    else:
        _print(capacity.replenish(dry_run=bool(args.dry_run)))


def cmd_audit(args) -> None:
    if getattr(args, "action", "") == "review":
        result = tasks.review_backlog(
            older_than_days=args.days, limit=args.limit,
            apply=bool(args.apply))
        _print(result)
        return
    result = tasks.audit_lifecycle(apply=bool(args.apply))
    if args.json:
        _print(result)
        return
    print(f"completed hunt tasks: {result['tasks']}  tested: {result['tested']}  "
          f"recon/not-applicable: {result['recon_or_not_applicable']}  "
          f"no evidence: {result['no_evidence']}  failed: {result['failed_tasks']}")
    if result.get("failed_by_reason"):
        print("failed by reason: " + ", ".join(
            f"{key}={value}" for key, value in result["failed_by_reason"].items()))
    for row in result["rows"]:
        print(f"{row['task_id']}  {row['program']:<9} {row['agent']:<20} "
              f"criterion={row['criterion']:<21} req={row['request_count']:<3} "
              f"{row['result_quality']:<20} {str(row['endpoint'])[:70]}")


def cmd_validity(args) -> None:
    if args.action == "audit":
        _print(validity.audit_existing(
            limit=args.limit, program=args.program, apply=bool(args.apply),
            task_ids=args.task or None))
    else:
        sys.exit("unknown validity action")


def cmd_pilot(args) -> None:
    if args.action == "select":
        programs = tuple(args.programs.split(",")) if args.programs else pilot.PILOT_PROGRAMS
        _print(pilot.select(programs=programs, per_program=args.per_program,
                            create=args.create,
                            session_only=bool(getattr(args, "session_only", False))))
    elif args.action == "report":
        _print(pilot.report(pilot_id=args.pilot_id))


def cmd_finding(args) -> None:
    if args.action == "new":
        task = _task_or_die(args.task)
        if task["status"] in ("completed", "failed"):
            sys.exit("task is already closed; file the finding before closing the task")
        try:
            doc, created = findings.create(
                program=args.program or task["program_name"],
                asset=args.asset or task["asset"],
                endpoint=args.endpoint or task.get("endpoint") or "",
                category=args.category or task["category"],
                title=args.title, task_id=task["task_id"],
                agent_role=task["agent_role"], reproduction=args.reproduction,
                expected=args.expected, observed=args.observed,
                evidence=args.evidence or [], confidence=args.confidence,
                impact=args.impact or "", severity=args.severity,
                auth_context=args.auth_context or "", parameter=task.get("parameter") or "",
                force=args.force,
            )
        except ValueError as exc:
            sys.exit(str(exc))
        findings.ensure_validation_tasks()
        _print({"ok": True, "created": created, "finding_id": doc["finding_id"],
                "state": doc["state"],
                "note": "A validation task is queued for WATCH_VALIDATOR." if created else
                        "A duplicate finding already exists."})
    elif args.action == "list":
        _print(findings.list_findings(state=args.state, program=args.program,
                                      limit=args.limit))
    elif args.action == "show":
        doc = findings.get(args.finding_id)
        if not doc:
            sys.exit("unknown finding")
        doc.pop("_id", None)
        _print(doc)
    elif args.action == "validate":
        try:
            doc = findings.validate(
                args.finding_id, verdict=args.verdict, rationale=args.rationale,
                reproduces=(None if args.reproduces is None else args.reproduces == "yes"),
                impact=args.impact, severity=args.severity,
                evidence=args.evidence or [], validator=args.agent or "WATCH_VALIDATOR")
        except ValueError as exc:
            sys.exit(str(exc))
        if not doc:
            sys.exit("unknown finding")
        _print({"ok": True, "finding_id": args.finding_id, "state": doc["state"]})
    elif args.action == "publish":
        doc = findings.publish(args.finding_id, actor=args.agent or "WATCH_COORDINATOR")
        if not doc:
            sys.exit("unknown finding")
        notify.queue(kind="confirmed_finding", title=f"Confirmed: {doc['title']}",
                     body=f"{doc['program_name']} / {doc['asset']}\n{doc['impact'][:600]}",
                     ref={"finding_id": doc["finding_id"]}, dedupe_minutes=1440)
        _print({"ok": True, "finding_id": args.finding_id,
                "report": doc.get("report_path"), "published": True})
    elif args.action == "export":
        _print(findings.export_to_watch(args.finding_id, write=args.write))
    elif args.action == "sync-watch":
        from . import watch_publish

        queued = watch_publish.recover_unpublished()
        result = watch_publish.publish_pending(
            watch_db_name=args.watch_db or "watch",
            notify=False if args.no_notify else None)
        _print({"queued": queued, **result})
    elif args.action == "watch-status":
        rows = list(db.db()["watch_publications"].find(
            {}, {"_id": 0, "payload": 0}).sort("updated_at", -1).limit(50))
        _print(rows)
    elif args.action == "report":
        doc = findings.get(args.finding_id)
        if not doc:
            sys.exit("unknown finding")
        _print({"report": findings.write_report(doc)})
    else:
        sys.exit("unknown finding action")


def _auth_execution(task_id: str) -> dict:
    """Use the native workspace actor; never infer the caller from Task ownership."""
    from . import interactive
    if not task_id:
        sys.exit('task_agent_and_delivery_required: pass --task-id')
    try:
        who = interactive.actor()
    except interactive.Refused as exc:
        sys.exit(str(exc))
    task = _task_or_die(task_id)
    delivery_id = str(task.get('delivery_id') or '')
    if (task.get('status') != 'running' or task.get('agent_id') != who['agent_id'] or
            task.get('agent_role') != who['role'] or not delivery_id):
        sys.exit('running_task_owned_by_native_agent_required')
    if not openbot.delivery_is_active_for_agent(who['agent_id'], delivery_id):
        sys.exit('native_task_delivery_not_active')
    return {'task_id': task_id, 'agent_id': who['agent_id'],
            'delivery_id': delivery_id}


def cmd_auth(args) -> None:
    if args.action == "status":
        _print({"broker": auth.broker_call("/health", timeout=5),
                "sessions": auth.sessions(),
                "requests": auth.pending_requests()})
    elif args.action == "sessions":
        _print(auth.sessions())
    elif args.action == "requests":
        _print(auth.pending_requests())
    elif args.action == "need":
        if args.task:
            req = tasks.need_auth(args.task, target=args.target, account=args.account,
                                  reason=args.reason, agent_id=args.agent or "agent")
        else:
            req = auth.create_request(task_id="", target=args.target,
                                      account=args.account, reason=args.reason,
                                      requested_by=args.agent or "agent")
        _print({"ok": True, "request_id": req.get("request_id"),
                "usable": req.get("usable"),
                "target": req.get("target"), "account": req.get("account"),
                "note": req.get("note") or ("The Coordinator will tell the owner. "
                                            "Unrelated tasks continue.")})
    elif args.action == "request":
        payload = {"target": args.target, "account": args.account,
                   "method": args.method, "url": args.url,
                   "headers": json.loads(args.headers_json) if args.headers_json else (_load_json(args.headers) if args.headers else {}),
                   "body": args.body, "max_bytes": args.max_bytes,
                   'follow_redirects': bool(args.follow_redirects),
                   **_auth_execution(args.task_id)}
        digest = guard.request_digest(payload)
        if args.describe_binding:
            _print({'request_digest':digest,'prepare_command':guard.request_plan_command(payload),
                    'target_request_sent':False,
                    'next':'Run the exact prepare command as one native tool call, then the same command without --prepare.'})
            return
        if args.approval_sha256 != digest:
            sys.exit('native_request_plan_digest_required; use --describe-binding first')
        if args.prepare:
            _print({'prepared':True,'request_digest':digest,'target_request_sent':False})
            return
        payload['approval_sha256'] = digest
        if getattr(args, "resource_ref", None):
            payload.update({"resource_ref": args.resource_ref,
                            "resource_owner_account": args.resource_owner_account,
                            "task_id": args.task_id})
        _print(auth.broker_call("/v1/request", "POST", payload, timeout=90))
    elif args.action == "check":
        _print(auth.broker_call(f"/v1/sessions/{args.target}/{args.account}/check",
                                "POST", {}))
    elif args.action == "accounts":
        _print(auth.broker_call("/v1/accounts"))
    elif args.action == "contexts":
        path = "/v1/auth/contexts"
        if args.program:
            path += f"?program={args.program}"
        _print(auth.broker_call(path, timeout=30))
    elif args.action == "resources":
        _print({"summary": readiness.resource_summary(
                    args.program or "dell", account=getattr(args, "account", None),
                    host=getattr(args, "host", None)),
                "resources": resource_evidence.list_rows(
                    args.program or "dell", account=getattr(args, "account", None),
                    host=getattr(args, "host", None))})
    elif args.action == "verify-host":
        identity = auth.resolve_identity(args.host, args.account or None)
        if not identity:
            sys.exit('no_configured_identity')
        who = _auth_execution(args.task_id)
        url = args.url or f'https://{args.host}/'
        spec = {"task_id": who['task_id'], "agent_id": who['agent_id'],
                "delivery_id": who['delivery_id'], "target": identity['origin'],
                "account": identity['account'], "method": "GET", "url": url,
                "headers": {}, "body": None, "max_bytes": 60000,
                "follow_redirects": False}
        digest = guard.request_digest(spec)
        if args.describe_binding:
            _print({'request_digest': digest,
                    'prepare_command': guard.request_plan_command(spec),
                    'target_request_sent': False,
                    'next': 'Run the exact prepare command as one native tool call, then run verify-host with --approval-sha256.'})
            return
        if args.approval_sha256 != digest:
            sys.exit('native_request_plan_digest_required; use --describe-binding first')
        if args.prepare:
            _print({'prepared': True, 'request_digest': digest,
                    'target_request_sent': False})
            return
        _print(auth.broker_call("/v1/hosts/verify", "POST", {
            "host": args.host, "account": identity['account'],
            "program": args.program or identity['program'], "url": url,
            "force": bool(args.force), "approval_sha256": digest,
            **who}, timeout=120))
    elif args.action == "browser":
        _print(auth.broker_call("/v1/browser", "POST", {
            "target": args.target, "account": args.account, "url": args.url,
            "wait_ms": args.wait_ms, "script": args.script,
            **_auth_execution(args.task_id)}, timeout=120))
    elif args.action == "compare":
        who = _auth_execution(args.task_id)
        kwargs = dict(target=args.target, url=args.url,
                      owner_account=args.owner_account,
                      other_account=args.other_account,
                      identity_fields=args.identity_field or None,
                      control_url=args.control_url,
                      max_bytes=args.max_bytes,
                      task_id=who['task_id'], agent_id=who['agent_id'],
                      delivery_id=who['delivery_id'])
        if args.describe_binding:
            _print(authorization.compare_binding(**kwargs))
            return
        if not args.owner_approval_sha256 or not args.other_approval_sha256:
            sys.exit('native_request_plan_digest_required; use --describe-binding and run both prepare commands')
        _print(authorization.compare(
            **kwargs,
            owner_approval_sha256=args.owner_approval_sha256,
            other_approval_sha256=args.other_approval_sha256))
    else:
        sys.exit("unknown auth action")


def cmd_oob(args) -> None:
    """Use the loopback-only OOB management API; never print or persist secrets."""
    import urllib.error
    import urllib.parse
    import urllib.request

    broker_token = Path("/etc/bughunt/broker.token").read_text().strip()
    base = "http://127.0.0.1"
    payload = None
    method = "GET"
    if args.action == "base":
        path = "/api/v1/config"
    elif args.action == "self-test":
        path = "/api/v1/self-tests"
        method = "POST"
        payload = {}
    else:
        from . import interactive
        actor = interactive.actor()
        task_id = urllib.parse.quote(args.task_id, safe="")
        query = urllib.parse.urlencode({"agent_id": actor["agent_id"]})
        if args.action == "issue":
            path = "/api/v1/tokens"
            method = "POST"
            payload = {"task_id": args.task_id, "agent_id": actor["agent_id"]}
        elif args.action == "events":
            path = f"/api/v1/tasks/{task_id}/events?{query}"
        else:
            path = f"/api/v1/tasks/{task_id}/revoke?{query}"
            method = "POST"
            payload = {}

    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(base + path, data=data, method=method)
    request.add_header("Authorization", f"Bearer {broker_token}")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8", "replace")
            result = json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            result = json.loads(body)
        except Exception:
            result = {"error": body[:500]}
        result["http_status"] = exc.code
    except Exception as exc:
        result = {"error": config.redact(str(exc))[:500]}
    _print(result)


def cmd_login(args) -> None:
    if args.action == "start":
        payload = {"target": args.target, "account": args.account}
        if args.task:
            payload["task_id"] = args.task
        if args.url:
            payload["login_url"] = args.url
        _print(auth.broker_call("/v1/login/attempts", "POST", payload, timeout=30))
    elif args.action == "show":
        _print(auth.broker_call(f"/v1/login/attempts/{args.attempt_id}", timeout=15))
    elif args.action == "identity":
        _print(auth.broker_call(f"/v1/login/attempts/{args.attempt_id}/identity",
                                timeout=15))
    elif args.action == "state":
        _print(auth.broker_call(
            f"/v1/login/attempts/{args.attempt_id}/state", "POST",
            {"state": args.state, "evidence": args.evidence or "",
             "trusted_device": getattr(args, "trusted_device", "") or ""}, timeout=30))
    elif args.action == "dispatch":
        _print(auth.broker_call(f"/v1/login/attempts/{args.attempt_id}/dispatch",
                                "POST", {}, timeout=60))
    elif args.action == "commit":
        _print(auth.broker_call(f"/v1/login/attempts/{args.attempt_id}/commit",
                                "POST", {}, timeout=60))
    elif args.action == 'application':
        _print(auth.broker_call(f'/v1/login/attempts/{args.attempt_id}/application',
                               'POST', {'cookie_names': args.auth_cookie or []}, timeout=30))
    elif args.action == 'portal':
        _print(auth.broker_call(f'/v1/login/attempts/{args.attempt_id}/portal',
                               'POST', {'cookie_names': args.auth_cookie or []}, timeout=30))
    elif args.action == "recover":
        _print(auth.broker_call("/v1/login/recover", "POST", {}, timeout=60))
    elif args.action == "cleanup-test":
        _print(auth.broker_call("/v1/login/cleanup-test", "POST", {}, timeout=60))
    elif args.action == "abort":
        _print(auth.broker_call(f"/v1/login/attempts/{args.attempt_id}/abort",
                                "POST", {"reason": args.reason or "aborted by agent"}))
    elif args.action == "list":
        _print(auth.broker_call("/v1/login/attempts", timeout=15))
    elif args.action == "pending":
        _print(auth.broker_call("/v1/openbot/status", timeout=30))
    elif args.action == "poll":
        _print(auth.broker_call("/v1/openbot/poll", "POST", {}, timeout=60))
    elif args.action == "diagnose":
        _print(auth.broker_call(f"/v1/login/attempts/{args.attempt_id}/diagnose",
                                timeout=30))
    elif args.action == "playwright-open":
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}/open", "POST", {},
            timeout=180))
    elif args.action == "playwright-continue":
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}/continue", "POST", {},
            timeout=300))
    elif args.action == "playwright-status":
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}", timeout=30))
    elif args.action == "playwright-retry-otp":
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}/retry-otp", "POST", {},
            timeout=300))
    elif args.action == "playwright-abort":
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}/abort", "POST",
            {"reason": args.reason or "aborted by agent"}, timeout=60))
    elif args.action == "admission":
        _print(auth.broker_call(
            f"/v1/login/admission/{args.target}/{args.account}", timeout=30))
    elif args.action == "quota":
        _print(auth.broker_call(
            f"/v1/login/quota/{args.target}/{args.account}", timeout=30))
    elif args.action == "playwright-inspect":
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}/inspect", timeout=120))
    elif args.action == "playwright-identity-operation":
        _print(auth.broker_call(f"/v1/login/playwright/{args.attempt_id}/identity-operation", timeout=15))
    elif args.action in {"playwright-checkpoint", "playwright-recover"}:
        health = auth.broker_call("/health", timeout=15)
        if not (health.get("capabilities") or {}).get("dell_recovery_v1"):
            _print({"ok": False, "error": "recovery_runtime_not_active",
                    "attempt_id": args.attempt_id, "restart_safe": False,
                    "reason": "No supported live checkpoint export; preserve existing context"})
            return
        suffix = "checkpoint" if args.action == "playwright-checkpoint" else "recover"
        _print(auth.broker_call(f"/v1/login/playwright/{args.attempt_id}/{suffix}", "POST", {}, timeout=180))
    elif args.action == "playwright-verify-identity":
        health = auth.broker_call("/health", timeout=15)
        if not (health.get("capabilities") or {}).get("dell_profile_identity_v1"):
            _print({"ok": False, "error": "identity_navigation_not_active",
                    "reason": "Running Broker lacks bounded profile navigation. Preserve the live context; do not restart, login, continue or abort.",
                    "attempt_id": args.attempt_id, "context_preserved": True})
            return
        _print(auth.broker_call(
            f"/v1/login/playwright/{args.attempt_id}/verify-identity", "POST",
            {}, timeout=120))
    else:
        sys.exit("unknown login action")


def cmd_agents(args) -> None:
    if args.action == "sync":
        _print(openbot.sync_mapping())
    elif args.action == "list":
        _print(openbot.roster())
    elif args.action == "map":
        _print(openbot.mapping())
    elif args.action == "automation":
        _print(openbot.automation_agents())
    else:
        sys.exit("unknown agents action")


def cmd_notify(args) -> None:
    if args.action == "queue":
        doc = notify.queue(kind=args.kind, title=args.title, body=args.body)
        _print({"ok": True, "kind": doc["kind"], "status": doc["status"]})
    else:
        _print(notify.pending())


def cmd_pause(args) -> None:
    now = db.utcnow()
    meta = {
        "paused": True,
        "at": db.iso(now),
        "actor": getattr(args, "actor", None) or "operator",
        "reason": getattr(args, "reason", None) or "not provided",
    }
    db.set_state("paused", True)
    db.set_state("paused_meta", meta)
    _print({"ok": True, "paused": True,
            "pause": meta,
            "note": "New dispatches stop; running tasks, recovery and monitoring continue."})


def cmd_resume(args) -> None:
    from . import lab_hold, lab_scope
    if lab_scope.enabled():
        held = lab_hold.state()
        if held:
            sys.exit(
                "operator hold active; resume is refused. A root owner release "
                "must use /opt/watch/bug-hunters/bin/bb-lab-hold --release "
                f"with the token for context {held.get('context')!r}.")
    previous = db.get_state("paused_meta", {})
    db.set_state("paused", False)
    db.set_state("paused_meta", {
        **(previous if isinstance(previous, dict) else {}),
        "paused": False,
        "resumed_at": db.iso(),
        "resumed_by": getattr(args, "actor", None) or "operator",
        "resume_reason": getattr(args, "reason", None) or "not provided",
    })
    _print({"ok": True, "paused": False,
            "pause": db.get_state("paused_meta", {})})


def cmd_tool(args) -> None:
    action = args.action
    if action == "audit":
        _print(tooling.audit())
        return
    if action == "mcp-status":
        _print(tooling.zap_mcp_status())
        return
    if action == "surfaces":
        programs = [p.strip() for p in (args.programs or "").split(",") if p.strip()] or None
        result = tooling.select_surfaces(programs, limit=args.limit,
                                         per_host=args.per_host)
        if args.json:
            _print(result)
        else:
            _print({k: v for k, v in result.items() if k != "candidates"})
            for surface in result["candidates"]:
                print(f"{surface['program']:9s} {surface['priority']:3d} "
                      f"{surface['host']}{surface['path']} "
                      f"params={','.join(surface['params'][:4])} "
                      f"source={surface['source']}")
        return
    if action == "pilot":
        programs = [p.strip() for p in (args.programs or "").split(",") if p.strip()] or None
        result = tooling.run_pilot(
            programs, limit=args.limit, pilot_id=args.pilot_id,
            verify=not args.no_verify, dalfox_limit=args.dalfox_limit,
            zap_limit=args.zap_limit, nuclei_limit=args.nuclei_limit,
            active_zap_limit=args.active_zap_limit, dry_run=args.dry_run)
        if args.dry_run:
            _print({k: v for k, v in result.items() if k != "surfaces"})
            for surface in result["surfaces"]:
                print(f"{surface['program']:9s} {surface['priority']:3d} "
                      f"{surface['host']}{surface['path']} "
                      f"params={','.join(surface['params'][:4])} source={surface['source']}")
            return
        summary = result.get("summary") or {}
        _print({"pilot_id": result.get("pilot_id"), "selected": result.get("selected"),
                "verified": result.get("verified"),
                "verification_failures": result.get("verification_failures"),
                "summary": summary, "errors": result.get("errors", [])[:20]})
        return
    if action == "exec":
        from urllib.parse import urlparse
        surface = {
            "program": args.program, "host": args.host, "endpoint": args.url,
            "path": urlparse(args.url).path or "/",
            "method": args.method if getattr(args, "method", None) else "GET",
            "params": args.param or [], "body_params": [],
            "content_type": "", "source": "manual",
        }
        observed = None
        if getattr(args, "from_intel", False):
            path = urlparse(args.url).path or "/"
            observed = intel.get(args.program, args.host, path,
                                 getattr(args, "method", None))
            if not observed:
                observed = db.target_intel().find_one(
                    {"program": args.program, "host": args.host,
                     "endpoint": args.url},
                    {"_id": 0}, sort=[("updated_at", -1)])
            if not observed:
                sys.exit("no observed target-intel request for this URL; "
                         "run bb intel recon/show first")
            surface["method"] = observed.get("method") or surface["method"]
            surface["params"] = list(observed.get("observed_parameters") or [])
        if args.tool == "dalfox":
            _print(tooling.run_dalfox(surface, pilot_id=args.pilot_id,
                                      task_id=args.task_id))
        elif args.tool == "zap-passive":
            _print(tooling.run_zap_passive(surface, pilot_id=args.pilot_id,
                                           task_id=args.task_id,
                                           observed=observed))
        elif args.tool == "zap-active":
            _print(tooling.run_zap_active(surface, pilot_id=args.pilot_id,
                                          task_id=args.task_id))
        else:
            _print(tooling.run_nuclei(surface, pilot_id=args.pilot_id,
                                      task_id=args.task_id))
        return
    if action == "status":
        _print(tooling.list_runs(limit=args.limit, status=args.status))
        return
    if action == "archive-unbound":
        _print(tooling.archive_unbound(apply=args.apply))
        return
    if action == "handoff":
        run = db.db()["tool_runs"].find_one({"run_id": args.run_id}, {"_id": 0})
        if not run:
            sys.exit("tool run not found")
        task_id = tooling.handoff_task(run)
        _print({"run_id": args.run_id, "task_id": task_id})


def cmd_guard(args) -> None:
    if args.action == "status":
        _print(guard.health())
    elif args.action == "usage":
        _print(guard.usage(args.task_id))
    elif args.action == "proxy":
        _print({"proxy": guard.proxy_argument(args.task_id),
                "curl": f"curl -x {guard.proxy_argument(args.task_id)} <url>",
                "requests": guard.proxies_for(args.task_id)})
    else:
        sys.exit("unknown guard action")


def cmd_budget(args) -> None:
    if args.action == "open":
        _print(run_budget.open_run(
            args.run_id, args.limit,
            metered_scanners=args.metered_scanners,
            task_ids=args.task_id or [], programs=args.program or [],
            note=args.note or ""))
    elif args.action == "status":
        _print(run_budget.status(args.run_id))
    elif args.action == "close":
        _print(run_budget.close(args.run_id, note=args.note or ""))
    elif args.action == "attach":
        _print(run_budget.attach(args.run_id, args.task_id))
    elif args.action == "events":
        _print(run_budget.events(args.run_id, limit=args.limit))
    else:
        sys.exit("unknown budget action")


def cmd_status(args) -> None:
    _print({"paused": bool(db.get_state("paused", False)),
            "pause": db.get_state("paused_meta", {}),
            "armed": not bool(db.get_state("paused", False)),
            "queue": tasks.stats(),
            "last_tick": db.get_state("last_tick_summary"),
            "auth_requests": len(auth.pending_requests()),
            "login_attempts": auth.broker_call("/v1/login/attempts", timeout=10).get("attempts", []),
            "notifications_pending": len(notify.pending()),
            "readiness": readiness.compact(),
            "health": tick.health_summary()})


def cmd_readiness(args) -> None:
    _print(readiness.overall())


def cmd_checker_baseline(args) -> None:
    """Use the existing Broker for the one task-bound anonymous baseline."""
    from . import checker_baseline, interactive
    task = _task_or_die(args.task_id)
    if not checker_baseline.is_checker_task(task):
        sys.exit("task is not the observed public checker discovery")
    if args.action == "readiness":
        _print(tasks.checker_readiness(task))
        return
    who = interactive.actor()
    _print(auth.broker_call("/v1/checker-baseline", "POST", {
        "task_id": task["task_id"], "agent_id": who["agent_id"]}, timeout=45))


def cmd_health(args) -> None:
    _print(tick.health_summary())


def cmd_setup(args) -> None:
    _print({"database": db.ensure_indexes(), "evograph": evograph.ensure_indexes()})


def cmd_evograph(args) -> None:
    if args.action == "status":
        _print(evograph.status())
    elif args.action == "backfill":
        _print(evograph.ingest_recent(limit=args.limit, days=args.days))
    elif args.action == "task":
        _print(evograph.show_task(args.task_id))
    elif args.action == "endpoint":
        _print(evograph.show_endpoint(args.program, args.host, args.path))
    elif args.action == "agent":
        _print(evograph.show_agent(args.agent_id, args.program))
    elif args.action == "hypotheses":
        _print(evograph.show_hypotheses(args.program, args.state, args.limit))
    elif args.action == "findings":
        _print(evograph.show_findings(args.program, args.limit))
    elif args.action == "research":
        _print(evograph.show_research(args.program, args.limit))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bb", description="Watch bug-hunter agent tools")
    sub = parser.add_subparsers(dest="command", required=True)
    from . import interactive
    interactive.add_parser(sub)

    p = sub.add_parser("tick", help="one scheduler tick")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-auto-send", action="store_true")
    p.add_argument("--limit", type=int)
    p.add_argument("--daily", action="store_true")
    p.add_argument("--fallback", action="store_true")
    p.set_defaults(func=cmd_tick)

    p = sub.add_parser("task", help="task commands")
    tsub = p.add_subparsers(dest="action", required=True)
    q = tsub.add_parser("show"); q.add_argument("task_id"); q.add_argument("--json", action="store_true"); q.set_defaults(func=cmd_task_show)
    q = tsub.add_parser("claim"); q.add_argument("task_id"); q.add_argument("--agent"); q.set_defaults(func=cmd_task_claim)
    q = tsub.add_parser("note"); q.add_argument("task_id"); q.add_argument("text"); q.add_argument("--agent"); q.set_defaults(func=cmd_task_note)
    q = tsub.add_parser("result"); q.add_argument("task_id")
    q.add_argument("--status", required=True, choices=["completed", "failed", "needs_review"])
    q.add_argument("--summary", required=True); q.add_argument("--confidence", type=float)
    q.add_argument("--evidence", action="append"); q.add_argument("--details")
    q.add_argument("--agent"); q.set_defaults(func=cmd_task_result)
    q = tsub.add_parser("need-auth"); q.add_argument("task_id")
    q.add_argument("--target", required=True); q.add_argument("--account", required=True)
    q.add_argument("--reason", required=True); q.add_argument("--agent"); q.set_defaults(func=cmd_task_need_auth)
    q = tsub.add_parser("dispatched"); q.add_argument("task_id"); q.add_argument("delivery_id"); q.set_defaults(func=cmd_task_dispatched)
    q = tsub.add_parser("create"); q.add_argument("--program", required=True); q.add_argument("--asset", required=True)
    q.add_argument("--endpoint", required=True); q.add_argument("--category", required=True)
    q.add_argument("--role", required=True); q.add_argument("--title", required=True)
    q.add_argument("--brief", required=True); q.add_argument("--priority", type=int, default=50)
    q.add_argument("--parameter"); q.add_argument("--auth-required", action="store_true")
    q.add_argument("--auth-target"); q.add_argument("--auth-account")
    q.add_argument("--hypothesis"); q.add_argument("--preconditions")
    q.add_argument("--safe-test"); q.add_argument("--expected")
    q.add_argument("--baseline"); q.add_argument("--validation")
    q.add_argument("--finding-id")
    q.add_argument("--metadata", help="JSON task metadata")
    q.add_argument("--quality-gate-passed", action="store_true",
                   help="Mark a deliberately scoped operator-created follow-up as gate-reviewed")
    q.add_argument("--pilot-id")
    q.add_argument("--created-by", default="WATCH_COORDINATOR")
    q.add_argument("--timeout", type=int); q.add_argument("--max-requests", type=int, default=200)
    q.add_argument("--force", action="store_true"); q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_task_create)

    p = sub.add_parser("tasks", help="list tasks")
    p.add_argument("--status"); p.add_argument("--program"); p.add_argument("--role")
    p.add_argument("--limit", type=int, default=50); p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_tasks)

    p = sub.add_parser("db", help="read Watch reconnaissance data")
    p.add_argument("what", choices=["stats", "programs", "endpoint", "http", "urls",
                                    "findings", "subdomains"])
    p.add_argument("--program"); p.add_argument("--path"); p.add_argument("--host")
    p.add_argument("--q"); p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_db)

    p = sub.add_parser("prioritize", help="rank Watch data and create tasks")
    p.add_argument("--program"); p.add_argument("--limit", type=int, default=40)
    p.add_argument("--min-priority", type=int, default=45)
    p.add_argument("--create", action="store_true"); p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_prioritize)

    p = sub.add_parser("skills", help="per-agent skill assignment and load state")
    q = p.add_argument("--agent"); q = p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_skills)

    p = sub.add_parser("capacity", help="capacity-based queue replenishment")
    csub = p.add_subparsers(dest="action", required=True)
    q = csub.add_parser("status"); q.set_defaults(func=cmd_capacity)
    q = csub.add_parser("replenish"); q.add_argument("--dry-run", action="store_true")
    q.set_defaults(func=cmd_capacity)

    p = sub.add_parser("tool", help="bounded Dalfox/ZAP/Nuclei execution")
    tsub = p.add_subparsers(dest="action", required=True)
    q = tsub.add_parser("audit"); q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("mcp-status"); q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("surfaces"); q.add_argument("--programs")
    q.add_argument("--limit", type=int, default=100)
    q.add_argument("--per-host", type=int, default=2)
    q.add_argument("--json", action="store_true"); q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("pilot"); q.add_argument("--programs")
    q.add_argument("--limit", type=int, default=100)
    q.add_argument("--pilot-id", default="")
    q.add_argument("--dalfox-limit", type=int)
    q.add_argument("--zap-limit", type=int)
    q.add_argument("--nuclei-limit", type=int)
    q.add_argument("--active-zap-limit", type=int, default=0)
    q.add_argument("--no-verify", action="store_true")
    q.add_argument("--dry-run", action="store_true")
    q.add_argument("--json", action="store_true"); q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("exec"); q.add_argument("--tool", required=True,
                                                choices=["dalfox", "zap-passive",
                                                         "zap-active", "nuclei"])
    q.add_argument("--program", required=True); q.add_argument("--host", required=True)
    q.add_argument("--url", required=True); q.add_argument("--param", action="append")
    q.add_argument("--pilot-id", default=""); q.add_argument("--task-id", default="")
    q.add_argument("--method", default=None,
                   help="HTTP method for the observed request (used with --from-intel)")
    q.add_argument("--from-intel", action="store_true",
                   help="replay the exact observed Target Intel request (method/body)")
    q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("status"); q.add_argument("--limit", type=int, default=30)
    q.add_argument("--status"); q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("archive-unbound")
    q.add_argument("--apply", action="store_true"); q.set_defaults(func=cmd_tool)
    q = tsub.add_parser("handoff"); q.add_argument("--run-id", required=True)
    q.set_defaults(func=cmd_tool)

    p = sub.add_parser("guard", help="execution boundary status and per-task proxy")
    gsub = p.add_subparsers(dest="action", required=True)
    q = gsub.add_parser("status"); q.set_defaults(func=cmd_guard)
    q = gsub.add_parser("usage"); q.add_argument("--task-id", required=True)
    q.set_defaults(func=cmd_guard)
    q = gsub.add_parser("proxy"); q.add_argument("--task-id", required=True)
    q.set_defaults(func=cmd_guard)

    p = sub.add_parser("budget", help="owner-defined run request ceiling")
    bsub = p.add_subparsers(dest="action", required=True)
    q = bsub.add_parser("open")
    q.add_argument("--run-id", required=True)
    q.add_argument("--limit", type=int, required=True)
    q.add_argument("--metered-scanners", action="store_true")
    q.add_argument("--task-id", action="append", default=[])
    q.add_argument("--program", action="append", default=[])
    q.add_argument("--note", default="")
    q.set_defaults(func=cmd_budget)
    q = bsub.add_parser("status"); q.add_argument("--run-id")
    q.set_defaults(func=cmd_budget)
    q = bsub.add_parser("close"); q.add_argument("--run-id", required=True)
    q.add_argument("--note", default=""); q.set_defaults(func=cmd_budget)
    q = bsub.add_parser("attach"); q.add_argument("--run-id", required=True)
    q.add_argument("--task-id", required=True); q.set_defaults(func=cmd_budget)
    q = bsub.add_parser("events"); q.add_argument("--run-id", required=True)
    q.add_argument("--limit", type=int, default=100); q.set_defaults(func=cmd_budget)

    p = sub.add_parser("audit", help="audit completed hunt tasks")
    asub = p.add_subparsers(dest="action", required=True)
    q = asub.add_parser("tasks"); q.add_argument("--apply", action="store_true")
    q.add_argument("--json", action="store_true"); q.set_defaults(func=cmd_audit)
    q = asub.add_parser("review", help="close stale needs_review items by age")
    q.add_argument("--days", type=int, default=7)
    q.add_argument("--limit", type=int, default=500)
    q.add_argument("--apply", action="store_true"); q.set_defaults(func=cmd_audit)

    p = sub.add_parser("validity", help="specialty test-validity and coverage audit")
    vsub = p.add_subparsers(dest="action", required=True)
    q = vsub.add_parser("audit")
    q.add_argument("--limit", type=int, default=500)
    q.add_argument("--program")
    q.add_argument("--task", action="append")
    q.add_argument("--apply", action="store_true")
    q.set_defaults(func=cmd_validity)

    p = sub.add_parser("pilot", help="focused endpoint pilot")
    psub = p.add_subparsers(dest="action", required=True)
    q = psub.add_parser("select"); q.add_argument("--programs")
    q.add_argument("--per-program", type=int, default=10)
    q.add_argument("--session-only", action="store_true")
    q.add_argument("--create", action="store_true"); q.set_defaults(func=cmd_pilot)
    q = psub.add_parser("report"); q.add_argument("--pilot-id"); q.set_defaults(func=cmd_pilot)

    p = sub.add_parser("workflow", help="structured application workflow ledger")
    wsub = p.add_subparsers(dest="action", required=True)
    q = wsub.add_parser("show"); q.add_argument("--program"); q.set_defaults(func=cmd_workflow)
    q = wsub.add_parser("record"); q.set_defaults(func=cmd_workflow)
    q = wsub.add_parser("quality"); q.add_argument("--hours", type=int, default=24)
    q.set_defaults(func=cmd_workflow)
    q = wsub.add_parser("tick"); q.add_argument("--dry-run", action="store_true")
    q.set_defaults(func=cmd_workflow)

    p = sub.add_parser("intel", help="target intelligence records and behavior")
    isub = p.add_subparsers(dest="action", required=True)
    q = isub.add_parser("build"); q.add_argument("--program")
    q.add_argument("--limit", type=int, default=5000); q.add_argument("--offset", type=int, default=0)
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("show"); q.add_argument("--program", required=True)
    q.add_argument("--host", required=True); q.add_argument("--path", default="/")
    q.add_argument("--method", default=None); q.set_defaults(func=cmd_intel)
    q = isub.add_parser("observe"); q.add_argument("--program", required=True)
    q.add_argument("--host", required=True); q.add_argument("--url", required=True)
    q.add_argument("--method", default="GET"); q.add_argument("--account")
    q.add_argument("--ua-profile", choices=['curl','browser','native'])
    q.add_argument("--compare-ua", action="store_true", help="One bounded header comparison only when program rules permit; stop on denial/challenge")
    q.add_argument("--max-requests", type=int, default=5, help="Total HTTP attempts including redirects and comparison (max 5)")
    q.add_argument("--capture-excerpt", action="store_true", help="Store one redacted 500-char body excerpt for behavioral comparison")
    q.add_argument("--body", default="", help="JSON/text body; lab requests can use POST/PUT/PATCH")
    q.add_argument("--header", action="append", help="Additional non-secret request header; lab auth is task-managed")
    q.add_argument("--role", choices=['baseline','control','security_probe','discovery'], default='discovery')
    q.add_argument("--task-id", default="", help="Owning task for observation provenance")
    q.add_argument("--content-type", default="application/json")
    q.add_argument("--wait-ms", type=int, default=1500); q.set_defaults(func=cmd_intel)
    q = isub.add_parser("capture"); q.add_argument("--program", required=True)
    q.add_argument("--host", required=True); q.add_argument("--url", required=True)
    q.add_argument("--account", default="",
                   help="Opt-in: seed the isolated capture context from this account's stored session; requires --task-id")
    q.add_argument("--interaction", default="",
                   help="Opt-in: one bounded CSS selector clicked once after load, letting the application generate its own requests")
    q.add_argument("--wait-ms", type=int, default=10000)
    q.add_argument("--max-api", type=int, default=30)
    q.add_argument("--max-requests", type=int, default=60,
                   help="Hard ceiling for all browser HTTP requests, including resources")
    q.add_argument("--task-id", default="", help="Owning task for lab-scope authorization")
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("discover", help="bounded API/resource discovery plan")
    q.add_argument("--program"); q.add_argument("--host", default="")
    q.add_argument("--limit", type=int, default=12)
    q.add_argument("--create", action="store_true",
                   help="create one bounded WATCH_DISCOVERY task")
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("recon", help="existing x8/katana/browser reconnaissance evidence")
    q.add_argument("--program", required=True); q.add_argument("--host", default="")
    q.add_argument("--limit", type=int, default=200)
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("backfill", help="extract JSON response shape from retained evidence")
    q.add_argument("--program"); q.add_argument("--limit", type=int, default=500)
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("reclassify",
                        help="re-derive stored block class from retained artifacts (no requests)")
    q.add_argument("--program"); q.add_argument("--host")
    q.add_argument("--limit", type=int, default=200)
    q.add_argument("--apply", action="store_true")
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("feedback",
                        help="recover measured input behavior from retained task evidence")
    q.add_argument("--program")
    q.add_argument("--task-id", action="append")
    q.add_argument("--limit", type=int, default=500)
    q.add_argument("--dry-run", action="store_true")
    q.set_defaults(func=cmd_intel)
    q = isub.add_parser("stats"); q.add_argument("--program"); q.set_defaults(func=cmd_intel)

    p = sub.add_parser("finding", help="finding lifecycle")
    fsub = p.add_subparsers(dest="action", required=True)
    q = fsub.add_parser("new"); q.add_argument("--task", required=True)
    q.add_argument("--title", required=True); q.add_argument("--category")
    q.add_argument("--program"); q.add_argument("--asset"); q.add_argument("--endpoint")
    q.add_argument("--reproduction", required=True); q.add_argument("--expected", required=True)
    q.add_argument("--observed", required=True); q.add_argument("--impact")
    q.add_argument("--evidence", action="append"); q.add_argument("--confidence", type=float, default=0.5)
    q.add_argument("--severity", default="unknown")
    q.add_argument("--auth-context", default=""); q.add_argument("--force", action="store_true")
    q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("list"); q.add_argument("--state"); q.add_argument("--program"); q.add_argument("--limit", type=int, default=50); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("show"); q.add_argument("finding_id"); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("validate"); q.add_argument("finding_id")
    q.add_argument("--verdict", required=True, choices=["CONFIRMED", "REJECTED", "NEEDS_REVIEW", "confirmed", "rejected", "needs_review"])
    q.add_argument("--rationale", required=True); q.add_argument("--reproduces", choices=["yes", "no"])
    q.add_argument("--impact"); q.add_argument("--severity"); q.add_argument("--evidence", action="append")
    q.add_argument("--agent"); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("publish"); q.add_argument("finding_id"); q.add_argument("--agent"); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("export"); q.add_argument("finding_id"); q.add_argument("--write", action="store_true"); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("sync-watch"); q.add_argument("--watch-db", default="watch")
    q.add_argument("--no-notify", action="store_true"); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("watch-status"); q.set_defaults(func=cmd_finding)
    q = fsub.add_parser("report"); q.add_argument("finding_id"); q.set_defaults(func=cmd_finding)

    p = sub.add_parser("auth", help="authentication broker")
    asub = p.add_subparsers(dest="action", required=True)
    q = asub.add_parser("status"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("sessions"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("requests"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("accounts"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("contexts"); q.add_argument("--program")
    q.set_defaults(func=cmd_auth)
    q = asub.add_parser("resources"); q.add_argument("--program", default="dell")
    q.add_argument("--account"); q.add_argument("--host")
    q.set_defaults(func=cmd_auth)
    q = asub.add_parser("verify-host"); q.add_argument("--host", required=True)
    q.add_argument("--account"); q.add_argument("--program"); q.add_argument("--url")
    q.add_argument("--task-id", required=True)
    q.add_argument("--approval-sha256", default="")
    q.add_argument('--describe-binding', action='store_true')
    q.add_argument('--prepare', action='store_true')
    q.add_argument("--force", action="store_true"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("need"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.add_argument("--reason", required=True)
    q.add_argument("--task", default=""); q.add_argument("--agent"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("request"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.add_argument("--method", default="GET")
    q.add_argument("--url", required=True); q.add_argument("--headers")
    q.add_argument('--headers-json')
    q.add_argument('--follow-redirects', action='store_true')
    q.add_argument('--describe-binding', action='store_true')
    q.add_argument('--prepare', action='store_true')
    q.add_argument('--approval-sha256', default='')
    q.add_argument("--body"); q.add_argument("--max-bytes", type=int, default=60000)
    q.add_argument("--resource-ref"); q.add_argument("--resource-owner-account")
    q.add_argument("--task-id", required=True)
    q.set_defaults(func=cmd_auth)
    q = asub.add_parser("check"); q.add_argument("--target", required=True); q.add_argument("--account", required=True); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("browser"); q.add_argument("--target", required=True); q.add_argument("--account", required=True)
    q.add_argument("--url", required=True); q.add_argument("--wait-ms", type=int, default=1500)
    q.add_argument("--task-id", required=True)
    q.add_argument("--script"); q.set_defaults(func=cmd_auth)
    q = asub.add_parser("compare")
    q.add_argument("--target", required=True); q.add_argument("--url", required=True)
    q.add_argument("--owner-account", required=True); q.add_argument("--other-account", required=True)
    q.add_argument("--identity-field", action="append")
    q.add_argument("--control-url")
    q.add_argument("--task-id", required=True)
    q.add_argument("--describe-binding", action="store_true")
    q.add_argument("--owner-approval-sha256", default="")
    q.add_argument("--other-approval-sha256", default="")
    q.add_argument("--max-bytes", type=int, default=60000)
    q.set_defaults(func=cmd_auth)

    p = sub.add_parser("oob", help="task-scoped self-hosted OOB callbacks")
    osub = p.add_subparsers(dest="action", required=True)
    q = osub.add_parser("base"); q.set_defaults(func=cmd_oob)
    q = osub.add_parser("self-test"); q.set_defaults(func=cmd_oob)
    for name in ("issue", "events", "revoke"):
        q = osub.add_parser(name); q.add_argument("--task-id", required=True)
        q.set_defaults(func=cmd_oob)

    p = sub.add_parser("login", help="agent-driven browser login attempts")
    lsub = p.add_subparsers(dest="action", required=True)
    q = lsub.add_parser("start"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.add_argument("--task")
    q.add_argument("--url"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("show"); q.add_argument("attempt_id"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("identity"); q.add_argument("attempt_id"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("state"); q.add_argument("attempt_id")
    q.add_argument("--state", required=True); q.add_argument("--evidence")
    q.add_argument("--trusted-device", dest="trusted_device",
                   choices=["checked", "unchecked", "not_present", "unknown"])
    q.set_defaults(func=cmd_login)
    q = lsub.add_parser("dispatch"); q.add_argument("attempt_id"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("commit"); q.add_argument("attempt_id"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser('application'); q.add_argument('attempt_id')
    q.add_argument('--auth-cookie', action='append')
    q.set_defaults(func=cmd_login)
    q = lsub.add_parser('portal'); q.add_argument('attempt_id')
    q.add_argument('--auth-cookie', action='append')
    q.set_defaults(func=cmd_login)
    q = lsub.add_parser("recover"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("cleanup-test"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("abort"); q.add_argument("attempt_id"); q.add_argument("--reason")
    q.set_defaults(func=cmd_login)
    q = lsub.add_parser("list"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("pending"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("poll"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("diagnose"); q.add_argument("attempt_id"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-open"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-continue"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-status"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-retry-otp"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-abort"); q.add_argument("--attempt-id", required=True); q.add_argument("--reason"); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-inspect"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-verify-identity"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-identity-operation"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-checkpoint"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("playwright-recover"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("admission"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.set_defaults(func=cmd_login)
    q = lsub.add_parser("quota"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.set_defaults(func=cmd_login)

    p = sub.add_parser("agents", help="OpenBot agent mapping")
    asub = p.add_subparsers(dest="action", required=True)
    for name in ("sync", "list", "map", "automation"):
        q = asub.add_parser(name); q.set_defaults(func=cmd_agents)

    p = sub.add_parser("notify", help="owner notification queue")
    nsub = p.add_subparsers(dest="action", required=True)
    q = nsub.add_parser("queue"); q.add_argument("kind"); q.add_argument("title"); q.add_argument("body"); q.set_defaults(func=cmd_notify)
    q = nsub.add_parser("list"); q.set_defaults(func=cmd_notify)

    p = sub.add_parser("research", help="security research notes")
    rsub = p.add_subparsers(dest="action", required=True)
    q = rsub.add_parser("add"); q.add_argument("--title", required=True); q.add_argument("--topic", required=True)
    q.add_argument("--source", action="append"); q.add_argument("--technology")
    q.add_argument("--technology-list", action="append", dest="technology_list")
    q.add_argument("--applicability", required=True); q.add_argument("--confidence", type=float, default=0.5)
    q.add_argument("--program"); q.add_argument("--host"); q.add_argument("--endpoint")
    q.add_argument("--path"); q.add_argument("--category"); q.add_argument("--parameter")
    q.add_argument("--account")
    q.add_argument("--note"); q.add_argument("--agent"); q.set_defaults(func=cmd_research)
    q = rsub.add_parser("list"); q.add_argument("--limit", type=int, default=50); q.set_defaults(func=cmd_research)

    p = sub.add_parser("xss", help="code-aware DOM XSS source-to-sink analysis")
    xsub = p.add_subparsers(dest="action", required=True)
    q = xsub.add_parser("js-trace", help="trace a source to a sink in one observed JS asset")
    q.add_argument("--program"); q.add_argument("--host"); q.add_argument("--url")
    q.add_argument("--file", help="local JavaScript body")
    q.add_argument("--from-evidence", help="retained intel/Broker artifact holding the body")
    q.add_argument("--fetch", action="store_true",
                   help="one Task-bound GET for the asset through the Guard proxy")
    q.add_argument("--task-id", default="", help="owning Task for --fetch provenance")
    q.add_argument("--content-type", default="")
    q.add_argument("--csp", default="", help="response Content-Security-Policy")
    q.add_argument("--trusted-types", default="", help="Trusted-Types-Report-Only/policy value")
    q.add_argument("--workflow", default="", help="page/workflow that loads this asset")
    q.add_argument("--max-bytes", type=int, default=jsflow.MAX_BYTES)
    q.add_argument("--no-write", action="store_true", help="do not persist analysis evidence")
    q.set_defaults(func=cmd_xss)

    p = sub.add_parser("pause", help="stop new dispatches (running work continues)")
    p.add_argument("--reason", default="not provided")
    p.add_argument("--actor", default="operator")
    p.set_defaults(func=cmd_pause)
    p = sub.add_parser("resume", help="resume new dispatches")
    p.add_argument("--reason", default="not provided")
    p.add_argument("--actor", default="operator")
    p.set_defaults(func=cmd_resume)
    p = sub.add_parser("status"); p.set_defaults(func=cmd_status)
    p = sub.add_parser("readiness"); p.set_defaults(func=cmd_readiness)
    p = sub.add_parser("checker-baseline", help="task-bound public checker discovery through Broker")
    csub = p.add_subparsers(dest="action", required=True)
    for name in ("readiness", "run"):
        q = csub.add_parser(name)
        q.add_argument("task_id")
        q.set_defaults(func=cmd_checker_baseline)
    p = sub.add_parser("health"); p.set_defaults(func=cmd_health)
    p = sub.add_parser("setup"); p.set_defaults(func=cmd_setup)

    p = sub.add_parser("evograph", help="inspect persistent investigation memory")
    esub = p.add_subparsers(dest="action", required=True)
    q = esub.add_parser("status"); q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("backfill"); q.add_argument("--limit", type=int, default=50)
    q.add_argument("--days", type=int, default=14); q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("task"); q.add_argument("task_id"); q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("endpoint"); q.add_argument("--program", required=True)
    q.add_argument("--host", required=True); q.add_argument("--path", required=True)
    q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("agent"); q.add_argument("agent_id")
    q.add_argument("--program"); q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("hypotheses"); q.add_argument("--program", required=True)
    q.add_argument("--state", default="INCONCLUSIVE"); q.add_argument("--limit", type=int, default=50)
    q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("findings"); q.add_argument("--program", required=True)
    q.add_argument("--limit", type=int, default=50); q.set_defaults(func=cmd_evograph)
    q = esub.add_parser("research"); q.add_argument("--program", required=True)
    q.add_argument("--limit", type=int, default=50); q.set_defaults(func=cmd_evograph)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    # Login commands are Broker HTTP clients. Native agents need the Broker
    # token, not a database credential or schema initialization privileges.
    if args.func is not cmd_login:
        db.ensure_indexes()
        try:
            tooling.ensure_indexes()
        except Exception:
            pass
    args.func(args)
