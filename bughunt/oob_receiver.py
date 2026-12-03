"""Small, non-proxying HTTP OOB receiver for Watch.

The public surface is only ``/h/<random-token>`` and always returns an empty
204. Management operations require the existing Broker token and a loopback
client. Tokens are stored as hashes; event records never contain request
bodies, headers, query strings, or the callback token.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from pymongo import ReturnDocument

from . import config, db, openbot, tasks

LOG = logging.getLogger("bughunt.oob")
PUBLIC_BASE = os.environ.get("BUGHUNT_OOB_PUBLIC_BASE_URL", "").rstrip("/")
TOKEN_TTL = timedelta(hours=24)
MAX_EVENTS_PER_TOKEN = 25
MAX_TOKENS_PER_TASK = 3
_report_lock = threading.Lock()

APP = FastAPI(title="Watch OOB Receiver", docs_url=None, redoc_url=None,
              openapi_url=None)


class TokenIn(BaseModel):
    task_id: str = Field(min_length=8, max_length=80)
    agent_id: str = Field(min_length=20, max_length=80)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()


def _source_is_external(source_ip: str | None) -> bool:
    try:
        source = ipaddress.ip_address(source_ip or "")
        if not source.is_global:
            return False
        base_host = urlsplit(PUBLIC_BASE).hostname or ""
        try:
            receiver = ipaddress.ip_address(base_host)
        except ValueError:
            receiver = None
        return receiver is None or source != receiver
    except ValueError:
        return False


def _receiver_ready() -> bool:
    completed = db.tasks().find(
        {"metadata.mode": "oob-infrastructure-self-test", "status": "completed"},
        {"task_id": 1},
    )
    task_ids = [row["task_id"] for row in completed if row.get("task_id")]
    if not task_ids:
        return False
    return bool(db.db()["oob_events"].find_one({
        "task_id": {"$in": task_ids},
        "source_external": True,
        "report_log_written": True,
    }, {"_id": 1}))


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _base_url() -> str:
    parts = urlsplit(PUBLIC_BASE)
    if parts.scheme != "http" or not parts.hostname or parts.path not in ("", "/"):
        raise RuntimeError("BUGHUNT_OOB_PUBLIC_BASE_URL must be an HTTP origin")
    return PUBLIC_BASE


def _agent_role(agent_id: str) -> str | None:
    return next((role for role, item in openbot.mapping().items()
                 if item.get("agent_id") == agent_id), None)


def _task_binding(task: dict[str, Any], agent_id: str | None,
                  *, allow_self_test: bool = False) -> dict[str, str]:
    metadata = task.get("metadata") or {}
    if allow_self_test and metadata.get("mode") == "oob-infrastructure-self-test":
        if task.get("status") != "running" or task.get("test_mode") is not True:
            raise HTTPException(status_code=409,
                                detail="infrastructure self-test task is not active")
        return {
            "candidate_id": "INFRA-OOB-SELFTEST",
            "target": str(task.get("asset") or "self-hosted-oob"),
            "endpoint": str(task.get("endpoint") or "oob://self-test"),
            "parameter": "self-test",
            "input_location": "infrastructure",
        }
    if (task.get("status") != "running" or task.get("test_mode") or
            task.get("category") != "WATCH_SSRF" or
            task.get("agent_role") != "WATCH_SSRF" or
            task.get("quality_gate_passed") is not True):
        raise HTTPException(status_code=409,
                            detail="OOB tokens require an active, gate-passed SSRF task")
    candidate_id = str(metadata.get("candidate_id") or "")
    if not re.fullmatch(r"C-[0-9a-f]{20}", candidate_id):
        raise HTTPException(status_code=409,
                            detail="task has no stable Candidate ID")
    if not agent_id or task.get("agent_id") != agent_id or _agent_role(agent_id) != "WATCH_SSRF":
        raise HTTPException(status_code=403,
                            detail="only the assigned SSRF Hunter can use this task token")
    parameter = str(task.get("parameter") or "")[:120]
    intel = task.get("target_intel") or {}
    if parameter and parameter in (intel.get("observed_body_parameters") or []):
        location = "body"
    elif parameter and parameter in (intel.get("observed_url_parameters") or []):
        location = "query"
    elif parameter:
        location = "observed"
    else:
        location = "endpoint"
    endpoint = urlsplit(str(task.get("endpoint") or "")).path or "/"
    return {
        "candidate_id": candidate_id,
        "target": str(task.get("asset") or "")[:253],
        "endpoint": endpoint[:500],
        "parameter": parameter,
        "input_location": location,
    }


def issue_token(task: dict[str, Any], *, agent_id: str | None = None,
                allow_self_test: bool = False, now: datetime | None = None) -> dict[str, Any]:
    """Bind a random one-day callback capability to one active task."""
    if not allow_self_test and not _receiver_ready():
        raise HTTPException(status_code=503,
                            detail="external OOB self-test has not succeeded")
    binding = _task_binding(task, agent_id, allow_self_test=allow_self_test)
    task_id = str(task.get("task_id") or "")
    if not task_id:
        raise HTTPException(status_code=400, detail="task ID is required")
    collection = db.db()["oob_tokens"]
    issued_at = now or _utcnow()
    existing = collection.count_documents({"task_id": task_id})
    if existing >= MAX_TOKENS_PER_TASK:
        raise HTTPException(status_code=429, detail="task token issuance limit reached")
    token = secrets.token_urlsafe(32)
    digest = token_digest(token)
    document = {
        "_id": digest,
        "task_id": task_id,
        **binding,
        "protocol": "http",
        "active": True,
        "event_count": 0,
        "issued_at": issued_at,
        "expires_at": issued_at + TOKEN_TTL,
    }
    collection.insert_one(document)
    return {
        "task_id": task_id,
        "candidate_id": binding["candidate_id"],
        "target": binding["target"],
        "parameter": binding["parameter"],
        "input_location": binding["input_location"],
        "issued_at": issued_at.isoformat(),
        "expires_at": (issued_at + TOKEN_TTL).isoformat(),
        "callback_url": f"{_base_url()}/h/{token}",
    }


def _append_report(event: dict[str, Any]) -> None:
    path = config.REPORTS / "oob-events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {key: value for key, value in event.items()
           if key not in {"_id", "token", "token_hash", "callback_url"}}
    if isinstance(row.get("received_at"), datetime):
        row["received_at"] = row["received_at"].isoformat()
    payload = (json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode()
    with _report_lock:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)


def record_callback(token: str, *, method: str, source_ip: str | None,
                    received_at: datetime | None = None) -> dict[str, Any] | None:
    """Record a matched HTTP callback without retaining request content."""
    if len(token) != 43 or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return None
    now = received_at or _utcnow()
    digest = token_digest(token)
    token_doc = db.db()["oob_tokens"].find_one_and_update(
        {"_id": digest, "active": True, "expires_at": {"$gt": now},
         "event_count": {"$lt": MAX_EVENTS_PER_TOKEN}},
        {"$inc": {"event_count": 1}},
        return_document=ReturnDocument.AFTER,
    )
    if not token_doc:
        return None
    event = {
        "event_id": f"OE-{now:%Y%m%dT%H%M%S}-{secrets.token_hex(4)}",
        "task_id": token_doc["task_id"],
        "candidate_id": token_doc["candidate_id"],
        "target": token_doc["target"],
        "endpoint": token_doc["endpoint"],
        "parameter": token_doc["parameter"],
        "input_location": token_doc["input_location"],
        "protocol": "http",
        "method": method.upper(),
        "source_ip": source_ip or "unknown",
        "source_external": _source_is_external(source_ip),
        "received_at": now,
    }
    event["evidence_path"] = str(config.REPORTS / "oob-events.jsonl")
    db.db()["oob_events"].insert_one(event)
    report_logged = True
    try:
        _append_report(event)
    except OSError:
        report_logged = False
        LOG.warning("OOB event was recorded in Mongo but report append failed")
    db.db()["oob_events"].update_one(
        {"_id": event["_id"]}, {"$set": {"report_log_written": report_logged}})
    event["report_log_written"] = report_logged
    if token_doc.get("candidate_id") == "INFRA-OOB-SELFTEST":
        db.db()["oob_tokens"].update_one(
            {"_id": digest, "task_id": token_doc["task_id"]},
            {"$set": {"active": False, "consumed_at": now}},
        )
    _complete_self_test(token_doc, event)
    return event


def _complete_self_test(token_doc: dict[str, Any], event: dict[str, Any]) -> None:
    task = tasks.get(str(token_doc.get("task_id") or ""))
    if not task or (task.get("metadata") or {}).get("mode") != "oob-infrastructure-self-test":
        return
    folder = config.REPORTS / "evidence" / task["task_id"]
    folder.mkdir(parents=True, exist_ok=True)
    evidence_path = folder / "oob-self-test.json"
    payload = {
        "task_id": task["task_id"],
        "candidate_id": "INFRA-OOB-SELFTEST",
        "protocol": event["protocol"],
        "method": event["method"],
        "received_at": event["received_at"].isoformat(),
        "source_ip": event["source_ip"],
        "external_source_confirmed": bool(event.get("source_external")),
        "mongo_event_id": str(event["_id"]),
        "report_event_path": event["evidence_path"],
        "report_log_written": bool(event.get("report_log_written")),
        "scope": "receiver self-test only; no program target was contacted",
    }
    evidence_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    os.chmod(evidence_path, 0o640)
    if not event.get("source_external") or not event.get("report_log_written"):
        tasks.complete(
            task["task_id"], status="needs_review",
            summary="OOB self-test callback lacked independent-source or report-file proof",
            confidence=0.0, evidence=[str(evidence_path)],
            details={"conclusion": "INCONCLUSIVE",
                     "observed_behavior": "A callback reached the receiver, but the external end-to-end acceptance condition was not met",
                     "test_coverage": "OOB receiver callback only; independent-source and Mongo/report evidence requirements were not both satisfied",
                     "request_count": 1,
                     "evidence_references": [str(evidence_path), event["evidence_path"]]},
            agent_id="oob-receiver-selftest",
        )
        return
    tasks.complete(
        task["task_id"], status="completed",
        summary="Self-hosted HTTP OOB receiver reached and event correlated; infrastructure test only",
        confidence=1.0, evidence=[str(evidence_path)],
        details={"conclusion": "INCONCLUSIVE",
                 "observed_behavior": "External HTTP client reached the unique callback token",
                 "test_coverage": "OOB receiver transport and Task correlation only; no vulnerability test",
                 "request_count": 1,
                 "evidence_references": [str(evidence_path), event["evidence_path"]]},
        agent_id="oob-receiver-selftest",
    )


def _broker_token_ok(authorization: str) -> bool:
    try:
        expected = Path("/etc/bughunt/broker.token").read_text().strip()
    except OSError:
        return False
    supplied = authorization.removeprefix("Bearer ").strip()
    return bool(expected and hmac.compare_digest(supplied, expected))


def _require_local_broker(request: Request, authorization: str) -> None:
    address = (request.client.host if request.client else "")
    try:
        if not ipaddress.ip_address(address).is_loopback:
            raise HTTPException(status_code=404, detail="not found")
    except ValueError:
        raise HTTPException(status_code=404, detail="not found")
    if not _broker_token_ok(authorization):
        raise HTTPException(status_code=401, detail="unauthorized")


def _verify_task_agent(task: dict[str, Any], agent_id: str) -> None:
    if task.get("agent_id") != agent_id or _agent_role(agent_id) != task.get("agent_role"):
        raise HTTPException(status_code=403, detail="task is assigned to another agent")


@APP.api_route("/h/{token}", methods=["GET", "HEAD", "POST"], include_in_schema=False)
async def public_callback(token: str, request: Request) -> Response:
    """An indistinguishable, fixed empty response for valid and unknown tokens."""
    try:
        source_ip = request.client.host if request.client else None
        record_callback(token, method=request.method, source_ip=source_ip)
    except Exception:
        # A callback remains non-interactive and never exposes storage details.
        LOG.warning("OOB callback could not be persisted")
    return Response(status_code=204, headers={
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


@APP.get("/api/v1/config")
def api_config(request: Request, authorization: str = Header(default="")) -> dict[str, Any]:
    _require_local_broker(request, authorization)
    return {"callback_base_url": _base_url(), "protocol": "http",
            "external_self_test_passed": _receiver_ready()}


@APP.post("/api/v1/tokens")
def api_issue_token(payload: TokenIn, request: Request,
                    authorization: str = Header(default="")) -> dict[str, Any]:
    _require_local_broker(request, authorization)
    task = tasks.get(payload.task_id)
    if not task:
        raise HTTPException(status_code=404, detail="task not found")
    _verify_task_agent(task, payload.agent_id)
    return issue_token(task, agent_id=payload.agent_id)


@APP.get("/api/v1/tasks/{task_id}/events")
def api_task_events(task_id: str, request: Request, agent_id: str = "",
                    authorization: str = Header(default="")) -> dict[str, Any]:
    _require_local_broker(request, authorization)
    task = tasks.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="task not found")
    if (task.get("metadata") or {}).get("mode") == "oob-infrastructure-self-test":
        pass
    else:
        _verify_task_agent(task, agent_id)
        if task.get("agent_role") != "WATCH_SSRF":
            raise HTTPException(status_code=403, detail="SSRF task required")
    rows = list(db.db()["oob_events"].find(
        {"task_id": task_id}, {"_id": 0}).sort("received_at", -1).limit(100))
    return {"task_id": task_id, "events": rows}


@APP.post("/api/v1/tasks/{task_id}/revoke")
def api_revoke_task_tokens(task_id: str, request: Request, agent_id: str = "",
                           authorization: str = Header(default="")) -> dict[str, Any]:
    _require_local_broker(request, authorization)
    task = tasks.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="task not found")
    if (task.get("metadata") or {}).get("mode") != "oob-infrastructure-self-test":
        _verify_task_agent(task, agent_id)
    result = db.db()["oob_tokens"].update_many(
        {"task_id": task_id, "active": True},
        {"$set": {"active": False, "revoked_at": _utcnow()}},
    )
    return {"task_id": task_id, "revoked": result.modified_count}


@APP.post("/api/v1/self-tests")
def api_start_self_test(request: Request,
                        authorization: str = Header(default="")) -> dict[str, Any]:
    _require_local_broker(request, authorization)
    lock = db.acquire_lock("dispatch", 60)
    if not lock:
        raise HTTPException(status_code=409, detail="dispatcher busy")
    task = None
    try:
        total, _, _, _ = tasks._running_counts()
        ceiling = min(2, config.get_int("BUGHUNT_MAX_RUNNING", 2))
        if total >= ceiling:
            raise HTTPException(status_code=409,
                                detail="worker concurrency is at its existing ceiling")
        task, _ = tasks.create(
            program="watch-internal", asset="self-hosted-oob",
            endpoint=f"oob://self-test/{secrets.token_hex(6)}",
            category="WATCH_PRIORITIZER", agent_role="WATCH_COORDINATOR",
            title="Self-hosted HTTP OOB receiver verification",
            brief=("Infrastructure-only callback verification. No program target, "
                   "account, or vulnerability hypothesis is tested. Do not create a Finding."),
            priority=100, created_by="oob-infrastructure-self-test",
            timeout_minutes=5, max_requests=0, test_mode=True, force=True,
            metadata={"mode": "oob-infrastructure-self-test",
                      "candidate_id": "INFRA-OOB-SELFTEST"},
        )
        task = tasks.claim(task["task_id"], agent_id="oob-receiver-selftest") or task
        if task.get("status") != "running":
            raise HTTPException(status_code=409, detail="self-test task could not be claimed")
    finally:
        db.release_lock("dispatch", lock)
    try:
        issued = issue_token(task, allow_self_test=True)
    except Exception:
        tasks.complete(task["task_id"], status="needs_review",
                       summary="OOB self-test setup did not complete", confidence=0.0,
                       details={"conclusion": "INCONCLUSIVE",
                                "test_coverage": "No callback request was sent"},
                       agent_id="oob-receiver-selftest")
        raise
    return {"task_id": task["task_id"], **issued}


@APP.on_event("startup")
def _ensure_indexes() -> None:
    db.db()["oob_tokens"].create_index([("task_id", 1), ("active", 1)])
    db.db()["oob_events"].create_index([("task_id", 1), ("received_at", -1)])


def main() -> None:
    import uvicorn
    _base_url()
    uvicorn.run("bughunt.oob_receiver:APP", host="0.0.0.0", port=80,
                workers=1, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
