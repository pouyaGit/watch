"""Owner-chat entry points using the existing task manager and auth broker.

No shell is accepted by the broker. Login approval is taken from a fresh native
OpenBot user message, never from an LLM-supplied ``approved`` flag.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

from . import auth, config, db, openbot, tasks

CLI = "/opt/watch/bug-hunters/bin/bb"


class Refused(ValueError):
    pass


def actor(cwd: str | None = None) -> dict:
    match = re.search(r"agent-[0-9a-f-]{36}", cwd or os.getcwd())
    if not match:
        raise Refused("Run from the existing agent workspace; agent identity is required")
    agent_id = match.group()
    for role, entry in openbot.mapping().items():
        if entry.get("agent_id") == agent_id:
            return {"agent_id": agent_id, "role": role}
    raise Refused("Agent is not mapped to this team")


def receipt(agent_id: str, message_id: str | None = None) -> dict:
    rows = openbot._query(
        "select m.message_id,m.created_at,m.message_json from projection_thread_messages m "
        "join projection_threads t on t.thread_id=m.thread_id "
        "where t.agent_id=? and m.author='user' order by m.created_at desc limit 1",
        (agent_id,))
    if not rows:
        raise Refused("No native user request exists for this agent")
    row = rows[0]
    if message_id and row["message_id"] != message_id:
        raise Refused("Request is not this agent's latest user message")
    body = json.loads(row["message_json"])
    if body.get("source") != "user":
        raise Refused("Only a direct user message can begin an interactive operation")
    mailbox = openbot._query(
        "select m.sender_kind,m.sender_agent_id from projection_mailbox_messages m "
        "left join projection_deliveries d on d.message_id=m.message_id "
        "where m.message_id=? or d.delivery_id=? limit 1",
        (row["message_id"], row["message_id"]))
    if mailbox and (mailbox[0]["sender_kind"] != "user" or mailbox[0].get("sender_agent_id")):
        raise Refused("Agent messages cannot authorize an owner command")
    if openbot._query("select r.run_id from projection_routine_runs r "
                      "left join projection_deliveries d on d.delivery_id=r.delivery_id "
                      "where r.delivery_id=? or d.message_id=? limit 1",
                      (row["message_id"], row["message_id"])):
        raise Refused("A routine is not a direct owner command")
    text = str(body.get("text") or "").strip()
    if re.match(r"TASK\s+T-", text, re.I):
        raise Refused("This is an autonomous task packet; use its existing task ID")
    at = datetime.fromisoformat(row["created_at"].replace("Z", "+00:00"))
    if not 0 <= (datetime.now(timezone.utc) - at).total_seconds() <= 1800:
        raise Refused("Owner request is older than 30 minutes; a fresh request is required")
    return {"message_id": row["message_id"], "text": text, "agent_id": agent_id}


def begin(who: dict, request: dict, *, kind: str, title: str,
          program: str = "team", finding_id: str = "") -> dict:
    categories = {"status": "WATCH_PRIORITIZER", "auth-status": "WATCH_PRIORITIZER",
                  "research": "WATCH_SECURITY_RESEARCH", "triage": "WATCH_PRIORITIZER",
                  "validation": "VALIDATION"}
    if kind not in categories:
        raise Refused("Use an existing scoped hunting task for target traffic")
    if kind == "research" and who["role"] != "WATCH_SECURITY_RESEARCH":
        raise Refused("Delegate research to Security Research")
    if kind == "validation":
        if who["role"] != "WATCH_VALIDATOR" or not finding_id:
            raise Refused("Validation requires Validator and an existing finding ID")
        if not candidate(finding_id):
            raise Refused("Unknown finding; no synthetic candidate will be created")
    key = request["message_id"]
    lock = db.acquire_lock("dispatch", 60)
    if not lock:
        raise Refused("Dispatcher busy; retry this same request once it is idle")
    try:
        doc, created = tasks.create(
            program=program, asset="interactive-command",
            endpoint=f"interactive://{who['agent_id']}/{key}",
            category=categories[kind], agent_role=who["role"],
            title=title[:200], brief=(
                "DIRECT OWNER COMMAND (non-HTTP work). Execute with existing tools, save "
                "the real output, and close this task. Do not invent HTTP evidence or a finding.\n"
                f"Owner request: {config.redact(request['text'])[:4000]}\n"
                f"Role: {who['role']}; request: {key}; kind: {kind}"),
            created_by="interactive", finding_id=finding_id or None,
            max_requests=0, timeout_minutes=30, priority=80,
            metadata={"mode": "interactive", "request_id": key,
                      "request_agent_id": who["agent_id"], "kind": kind})
        lightweight = kind in {"status", "auth-status"}
        if doc["status"] == "queued" and not lightweight:
            total, _, per_agent, _ = tasks._running_counts()
            ceiling = min(2, config.get_int("BUGHUNT_MAX_RUNNING", 2))
            guard = db.get_state("resource_guard", {})
            if isinstance(guard, dict) and guard.get("at"):
                age = (db.utcnow().replace(tzinfo=None) - guard["at"].replace(tzinfo=None)).total_seconds()
                if age < 600:
                    ceiling = min(ceiling, int(guard.get("dispatch_ceiling", 2)))
            if total < ceiling and not per_agent.get(who["role"]) and not db.get_state("paused", False):
                doc = tasks.claim(doc["task_id"], agent_id=who["agent_id"]) or doc
                if doc["status"] == "running":
                    db.tasks().update_one({"task_id": doc["task_id"]}, {"$set": {
                        "deadline": db.utcnow() + timedelta(minutes=30),
                        "delivery_id": key}})
        return {"task_id": doc["task_id"], "status": doc["status"], "created": created,
                "request_id": key, "may_execute": doc["status"] == "running" or
                (lightweight and doc["status"] == "queued")}
    finally:
        db.release_lock("dispatch", lock)


def candidate(finding_id: str) -> dict | None:
    """Watch-origin candidates stay read-only; reviews live in task outputs."""
    if finding_id.startswith("watch:"):
        from bson import ObjectId
        if not ObjectId.is_valid(finding_id[6:]):
            return None
        row = db.watch()["finding"].find_one({"_id": ObjectId(finding_id[6:])}, {
            "_id": 0, "target": 1, "name": 1, "program_name": 1,
            "scope": 1, "severity": 1, "source": 1, "status": 1,
            "first_seen": 1, "last_seen": 1})
        return {"reference": finding_id, **row} if row else None
    row = db.findings().find_one({"finding_id": finding_id}, {"_id": 0})
    return row


def save_output(task_id: str, who: dict, output: dict) -> dict:
    task = tasks.get(task_id)
    metadata = (task or {}).get("metadata") or {}
    if not task or task.get("agent_role") != who["role"] or metadata.get("request_agent_id") != who["agent_id"]:
        raise Refused("Task is not owned by this agent")
    lightweight = metadata.get("kind") in {"status", "auth-status"}
    if (task.get("status") != "running" and not (lightweight and task.get("status") == "queued")) or metadata.get("mode") != "interactive":
        raise Refused("Only a running interactive task accepts this output")
    folder = config.REPORTS / "evidence" / task_id
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "interactive-output.json"
    path.write_text(config.redact(json.dumps(output, ensure_ascii=False, indent=2, default=str)))
    path.chmod(0o640)
    failed = bool(output.get("error") or output.get("http_status"))
    result = tasks.complete(task_id, status="failed" if failed else "completed",
                            summary="Interactive command failed; error saved" if failed else "Interactive command executed; output saved",
                            confidence=1.0, evidence=[str(path)], details={"output_reference": str(path),
                            "observed_behavior": "Existing system queried; non-HTTP output persisted",
                            "test_coverage": "Administrative/non-HTTP operation only; no target requests or vulnerability conclusion",
                            "confidence": 1.0,
                            "conclusion": "INCONCLUSIVE"}, agent_id=who["agent_id"])
    return {"task_id": task_id, "status": result["status"], "output_reference": str(path), "output": output}


def account_status(target: str, account: str) -> dict:
    from . import auth_material, login
    identity = auth.resolve_identity(target, account)
    if not identity:
        raise Refused("Registered account not found")
    origin, label, doc = identity["origin"], identity["account"], identity["doc"]
    session = db.auth_sessions().find_one({"target": origin, "account": label}) or {}
    lock = db.auth_login_locks().find_one({"target": origin, "account": label}) or {}
    attempts = list(db.db()["login_attempts"].find(
        {"target": origin, "account": label, "state": {"$nin": list(login.TERMINAL)}},
        {"_id": 0, "attempt_id": 1, "task_id": 1, "state": 1, "backend": 1}))
    return {"target": origin, "account": label, "registered": True,
            "backend": doc.get("login_backend", "openbot"),
            "otp_source": doc.get("otp_source") or doc.get("otp_mode"),
            "mailbox": doc.get("gmail_mailbox_id"),
            "session_status": session.get("status", "none"),
            "session_unexpired": auth.session_active(origin, label),
            "auth_material_reason": auth_material.metadata_reason(session, origin, label, db.utcnow()),
            "identity_verified": bool(session.get("identity_verified")),
            "expires_at": str(session.get("expires_at") or ""),
            "lock": {k: (lock[k] if isinstance(lock[k], (bool, int))
                         else config.redact(str(lock[k]))) for k in (
                "state", "permanent", "lock_code", "last_failure_class", "last_reason",
                "failure_count", "reason", "locked_until", "next_attempt_at", "active_attempt_id")
                if k in lock and lock[k] is not None},
            "context_cache": {"context_alive": lock.get("context_alive"),
                              "checked_at": str(lock.get("context_checked_at") or ""),
                              "source": lock.get("context_observation_source") or "legacy_cache",
                              "live_inspection_performed": False},
            "quota": login._quota_snapshot(origin, label), "active_attempts": attempts,
            "login_started": False, "network_identity_check_performed": False}


def explicit_login(text: str, target: str, account: str) -> bool:
    """Fail closed for quoted examples, negations, status requests and ambiguity."""
    host = re.escape(target)
    label = re.escape(account)
    aliases = host
    if target == "www.dell.com":
        aliases = r"(?:Dell|dell\.com|www\.dell\.com)"
    value = " ".join(text.strip().split()).rstrip(".!۔")
    patterns = [rf"/login {host} {label}(?: --application-host one\.digicert\.com)?",
                rf"(?:لطفاً |لطفا )?با حساب {label} وارد {aliases} شو",
                rf"(?:please )?(?:log in|login|sign in) (?:to )?{aliases} (?:with|using) (?:account )?{label}"]
    return any(re.fullmatch(p, value, re.I) for p in patterns)


def approved_login(agent_id: str, message_id: str, target: str, account: str) -> dict:
    from . import login
    resolved = openbot.resolve("WATCH_AUTH_SESSION") or {}
    if resolved.get("agent_id") != agent_id:
        raise Refused("Only Auth & Sessions can request an owner-approved login")
    request = receipt(agent_id, message_id)
    identity = auth.resolve_identity(target, account)
    if not identity or not explicit_login(request["text"], identity["origin"], identity["account"]):
        raise Refused("No explicit login approval in the fresh owner message; ask only for login confirmation in OpenBot")
    if not openbot.agent_has_active_turn(agent_id):
        raise Refused("No active Auth & Sessions turn")
    if auth.session_active(identity["origin"], identity["account"]):
        return {"status": "existing_session", "account": account_status(target, account)}
    receipts = db.db()["interactive_login_receipts"]
    key = hashlib.sha256(f"{agent_id}:{message_id}".encode()).hexdigest()
    from pymongo.errors import DuplicateKeyError
    try:
        receipts.insert_one({"_id": key, "agent_id": agent_id, "message_id": message_id,
                             "target": identity["origin"], "account": identity["account"], "at": db.utcnow()})
    except DuplicateKeyError:
        previous = receipts.find_one({"_id": key}) or {}
        return {"status": "already_processed", "attempt_id": previous.get("attempt_id"),
                "task_id": previous.get("task_id"), "reason": previous.get("reason"),
                "classification": previous.get("classification"),
                "reason_code": previous.get("reason_code"),
                "retry_after_seconds": previous.get("retry_after_seconds"),
                "next_attempt_at": db.iso(previous.get("next_attempt_at"))
                if previous.get("next_attempt_at") else None}
    try:
        options = {}
        if re.fullmatch(r'/login ' + re.escape(identity['origin']) + r' ' +
                        re.escape(identity['account']) + r' --application-host one\.digicert\.com',
                        ' '.join(request['text'].strip().split()), re.I):
            options['application_host'] = 'one.digicert.com'
        attempt = login.start(target=identity["origin"], account=identity["account"],
                              requested_by=f"owner-chat:{message_id}", approved=True, **options)
    except login.LoginRefused as exc:
        retry_after = max(0, int(exc.retry_after or 0))
        classification = "BROKER_COOLDOWN" if retry_after or exc.next_attempt_at else "BROKER_LOGIN_REFUSED"
        receipts.update_one({"_id": key}, {"$set": {
            "classification": classification,
            "reason_code": exc.code,
            "reason": config.redact(str(exc))[:600],
            "retry_after_seconds": retry_after,
            "next_attempt_at": exc.next_attempt_at,
            "permanent": bool(exc.permanent),
            "updated_at": db.utcnow(),
        }})
        raise
    receipts.update_one({"_id": key}, {"$set": {"attempt_id": attempt["attempt_id"], "task_id": attempt.get("task_id")}})
    # Return only public identifiers. Existing broker owns secrets, OTP, quota,
    # identity verification, CAPTCHA continuation and session commit.
    return {k: attempt.get(k) for k in ("attempt_id", "task_id", "backend", "state", "target", "account")}


def command(args) -> dict:
    who = actor()
    request = receipt(who["agent_id"])
    if args.action == "candidate":
        if who["role"] not in {"WATCH_VALIDATOR", "WATCH_COORDINATOR"}:
            raise Refused("Candidate review belongs to Validator")
        return candidate(args.finding_id) or {"error": "candidate_not_found"}
    if args.action == "login":
        return auth.broker_call("/v1/interactive/login", "POST", {
            **who, "message_id": request["message_id"], "target": args.target, "account": args.account})
    if args.action == "begin":
        return begin(who, request, kind=args.kind, title=args.title,
                     program=args.program, finding_id=args.finding_id)
    if args.action == "finish":
        task = tasks.get(args.task_id) or {}
        if (task.get("metadata") or {}).get("request_id") != request["message_id"]:
            raise Refused("Task belongs to another owner request")
        # The output file must be a regular file in this task's evidence folder.
        path = Path(args.output).resolve()
        expected = (config.REPORTS / "evidence" / args.task_id).resolve()
        if path.parent != expected or not path.is_file() or path.stat().st_size > 100000:
            raise Refused("Output must be a small JSON file inside the task evidence directory")
        return save_output(args.task_id, who, json.loads(path.read_text()))
    kind = args.action
    result = begin(who, request, kind=kind, title=f"Interactive {kind}")
    if not result["may_execute"]:
        return result
    if kind == "auth-status":
        output = auth.broker_call(f"/v1/interactive/accounts/{quote(args.target, safe='')}/{quote(args.account, safe='')}")
    else:
        output = {"queue": list(db.tasks().aggregate([{"$group": {"_id": "$status", "count": {"$sum": 1}}}])),
                  "role": who["role"], "max_workers": config.get_int("BUGHUNT_MAX_RUNNING", 2),
                  "paused": db.get_state("paused", False),
                  "role_tasks": tasks.list_tasks(role=who["role"], limit=5)}
    return save_output(result["task_id"], who, output)


def run(args) -> None:
    try:
        result = command(args)
    except Refused as exc:
        result = {"error": config.redact(str(exc)), "executed": False}
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    if result.get("error"):
        raise SystemExit(1)


def add_parser(parent) -> None:
    p = parent.add_parser("interactive", help="Execute a direct OpenBot owner request")
    sub = p.add_subparsers(dest="action", required=True)
    for action in ("status", "auth-status", "login", "begin", "finish", "candidate"):
        s = sub.add_parser(action)
        if action in {"auth-status", "login"}:
            s.add_argument("--target", required=True); s.add_argument("--account", required=True)
        if action == "begin":
            s.add_argument("--kind", choices=["research", "triage", "validation"], required=True)
            s.add_argument("--title", required=True); s.add_argument("--program", default="team")
            s.add_argument("--finding-id", default="")
        if action == "finish":
            s.add_argument("task_id"); s.add_argument("--output", required=True)
        if action == "candidate":
            s.add_argument("--finding-id", required=True)
        s.set_defaults(func=run)
