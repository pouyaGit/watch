"""Publish CONFIRMED Bug Hunters findings into Watch's Findings collection.

The validator writes an outbox row in ``bughunt.watch_publications``.  A small
root-run publisher service processes it with a dedicated Mongo user that can
only read/insert/update ``watch.finding``.  The outbox survives restarts and
Mongo outages, retries with backoff, and is idempotent on ``dedupe_key``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from pymongo import MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError

from . import config, db, testmode

LOG = logging.getLogger("bughunt.watch_publish")
WATCH_ENV = Path("/opt/watch/.env")
OUTBOX = "watch_publications"
SEVERITIES = ("info", "low", "medium", "high", "critical")

# Ordered: the most specific classification wins.  The finding category is a
# weak signal; title/observed/validation text disambiguates the vuln class.
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("dom_xss", re.compile(r"\b(dom[- ]?xss|dom[- ]based|dom clobber|innerhtml|postmessage)\b", re.I)),
    ("stored_xss", re.compile(r"\b(stored|persistent|second[- ]order)\s*xss\b|\bxss\b.*\b(stored|persistent)\b", re.I)),
    ("reflected_xss", re.compile(r"\breflected\s*xss\b|\bxss\b.*\breflect", re.I)),
    ("bola", re.compile(r"\bbola\b|broken object level authorization|object[- ]level authori", re.I)),
    ("idor", re.compile(r"\bidor\b|insecure direct object", re.I)),
    ("broken_access_control", re.compile(r"broken access control|\bbfla\b|function[- ]level authori|privilege escalation", re.I)),
    ("ssrf", re.compile(r"\bssrf\b|server[- ]side request forgery", re.I)),
    ("nosql_injection", re.compile(r"\bnosql(i)?\b|nosql injection|mongodb injection", re.I)),
    ("sql_injection", re.compile(r"\bsql(i)?\b|sql injection", re.I)),
    ("ssti", re.compile(r"\bssti\b|server[- ]side template injection|template injection", re.I)),
    ("command_injection", re.compile(r"command injection|os command|shell injection|\brce\b|remote code execution", re.I)),
    ("mass_assignment", re.compile(r"mass assignment|property[- ]level authori|over[- ]posting|autobinding", re.I)),
    ("authentication_bypass", re.compile(r"auth(entication)? bypass|authn bypass|login bypass|sso bypass|jwt bypass", re.I)),
    ("session_fixation", re.compile(r"session fixation|session[- ]fix", re.I)),
    ("race_condition", re.compile(r"race condition|\btoctou\b|double[- ]spend|concurrent request", re.I)),
    ("business_logic", re.compile(r"business logic|workflow bypass|price manipulation|payment logic|state machine", re.I)),
    ("unrestricted_file_upload", re.compile(r"file upload|unrestricted upload|upload bypass|webshell", re.I)),
    ("information_disclosure", re.compile(r"information disclosure|sensitive data exposure|data exposure|secret leak", re.I)),
]

CATEGORY_FALLBACK = {
    "WATCH_IDOR_BAC": "idor",
    "WATCH_SSRF": "ssrf",
    "WATCH_MASS_ASSIGNMENT": "mass_assignment",
    "WATCH_AUTH_SESSION": "authentication_bypass",
    "WATCH_BUSINESS_LOGIC": "business_logic",
    "WATCH_FILE_UPLOAD": "unrestricted_file_upload",
}

TEST_PROGRAMS = ("zz-", "fixture", "synthetic", "integration", "test-")


def _text(finding: dict[str, Any], validation: dict[str, Any]) -> str:
    parts = [
        finding.get("category") or "",
        finding.get("title") or "",
        finding.get("observed") or "",
        finding.get("impact") or "",
        finding.get("reproduction") or "",
        validation.get("rationale") or "",
        validation.get("impact") or "",
    ]
    return "\n".join(parts)


def classify(finding: dict[str, Any], validation: dict[str, Any]) -> str | None:
    """Return the canonical vulnerability name, or None if not certain."""
    text = _text(finding, validation)
    for name, pattern in RULES:
        if pattern.search(text):
            return name
    category = (finding.get("category") or "").upper()
    if category in CATEGORY_FALLBACK:
        # A category alone is only concrete for these classes.  Injection,
        # XSS and research results must say which subtype they are.
        if category != "WATCH_IDOR_BAC" or "access" in text.lower() or "object" in text.lower():
            return CATEGORY_FALLBACK[category]
    return None


def _normalise_target(finding: dict[str, Any]) -> tuple[str, str]:
    endpoint = (finding.get("endpoint") or finding.get("asset") or "").strip()
    if not endpoint:
        return "", ""
    if "://" not in endpoint:
        endpoint = "https://" + endpoint.lstrip("/")
    parsed = urlparse(endpoint)
    host = (parsed.hostname or finding.get("asset") or "").lower()
    path = parsed.path or "/"
    target = f"{parsed.scheme}://{host}{path}".rstrip("/") or f"{parsed.scheme}://{host}/"
    parameter = str(finding.get("parameter") or "").strip()
    if parameter:
        # The existing Watch unique index is target+name.  A stable parameter
        # fragment keeps two independent bugs on one path distinguishable.
        target = f"{target}#param={quote(parameter, safe='')}"
    return target, endpoint


def _http_method(finding: dict[str, Any], text: str) -> str:
    explicit = (finding.get("http_method") or "").strip().upper()
    if explicit in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        return explicit
    match = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text)
    return match.group(1) if match else ""


def _evidence(finding: dict[str, Any], validation: dict[str, Any]) -> list[str]:
    items: list[str] = []
    for value in list(finding.get("evidence") or []) + list(validation.get("evidence") or []):
        value = str(value).strip()
        if value and value not in items:
            items.append(value[:500])
    return items[:30]


def _blocked_reason(finding: dict[str, Any], validation: dict[str, Any],
                    evidence: list[str]) -> str | None:
    if finding.get("state") != "CONFIRMED":
        return "state is not CONFIRMED"
    if str(validation.get("verdict") or "").upper() != "CONFIRMED":
        return "no CONFIRMED validation entry"
    severity = str(finding.get("severity") or "").lower()
    if severity not in SEVERITIES:
        return f"invalid severity: {severity or 'missing'}"
    if not evidence:
        return "no evidence reference"
    if len(str(validation.get("rationale") or "").strip()) < 20:
        return "validator rationale is missing or too short"
    if validation.get("reproduces") is False:
        return "validator reported not reproducible"
    host = testmode.host_of(finding.get("asset") or finding.get("endpoint") or "")
    if (testmode.is_test_target(finding.get("asset") or finding.get("endpoint") or "",
                                program=finding.get("program_name") or "")
            or (finding.get("program_name") or "").lower().startswith(TEST_PROGRAMS)):
        if config.get("WATCH_PUBLISH_ALLOW_TEST", "0") != "1":
            return "test/fixture finding is not published in production"
    if not host:
        return "missing target host"
    return None


def build_payload(finding: dict[str, Any], validation: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    evidence = _evidence(finding, validation)
    blocked = _blocked_reason(finding, validation, evidence)
    if blocked:
        return None, blocked
    name = classify(finding, validation)
    if not name:
        return None, "vulnerability type is not certain; classification required"
    target, endpoint = _normalise_target(finding)
    if not target:
        return None, "missing target endpoint"
    severity = str(finding.get("severity")).lower()
    method = _http_method(finding, _text(finding, validation))
    parameter = str(finding.get("parameter") or "")
    root = str(validation.get("rationale") or "")[:300]
    basis = "|".join((finding.get("program_name") or "", target, method, name,
                      parameter)).lower()
    dedupe_key = hashlib.sha256(("openBot|" + basis).encode()).hexdigest()[:40]
    now = datetime.now()
    observed = str(finding.get("observed") or "").strip()
    rationale = str(validation.get("rationale") or "").strip()
    description = observed or rationale
    if observed and rationale and rationale not in observed:
        description = f"{observed}\n\nValidator: {rationale}"
    impact = str(validation.get("impact") or finding.get("impact") or "").strip()
    payload = {
        "program_name": finding.get("program_name") or "",
        "scope": (finding.get("asset") or urlparse(endpoint).hostname or "").lower(),
        "target": target,
        "source": "openBot",
        "name": name,
        "severity": severity,
        "matched": endpoint[:500],
        "first_seen": finding.get("created_at") or now,
        "last_seen": now,
        "status": "open",
        "title": str(finding.get("title") or f"{name} on {target}")[:300],
        "description": description[:6000],
        "affected_endpoint": endpoint[:1000],
        "http_method": method,
        "evidence_reference": "\n".join(evidence)[:4000],
        "reproduction_steps": str(finding.get("reproduction") or "")[:6000],
        "impact": impact[:3000],
        "validation_status": "confirmed",
        "agent_id": str(finding.get("agent_role") or "")[:200],
        "agent_role": str(finding.get("agent_role") or "")[:200],
        "task_id": str(finding.get("task_id") or "")[:200],
        "finding_id": str(finding.get("finding_id") or "")[:200],
        "dedupe_key": dedupe_key,
        "extra": {
            "finding_id": str(finding.get("finding_id") or ""),
            "category": str(finding.get("category") or ""),
            "confidence": float(finding.get("confidence") or 0),
            "agent_role": str(finding.get("agent_role") or ""),
            "task_id": str(finding.get("task_id") or ""),
            "parameter": parameter,
            "validator": str(validation.get("validator") or ""),
            "validated_at": str(validation.get("at") or ""),
            "root_cause": root,
            "evidence_count": len(evidence),
            "dedupe_basis": basis[:500],
        },
    }
    return payload, None


def enqueue(finding_id: str, actor: str = "WATCH_VALIDATOR") -> dict[str, Any]:
    """Create/refresh the outbox event for a CONFIRMED finding."""
    doc = db.findings().find_one({"finding_id": finding_id})
    if not doc:
        return {"ok": False, "error": "unknown finding"}
    validation = next((v for v in reversed(doc.get("validation") or [])
                       if str(v.get("verdict") or "").upper() == "CONFIRMED"), {})
    payload, error = build_payload(doc, validation)
    now = db.utcnow()
    update: dict[str, Any] = {
        "$set": {"finding_id": finding_id, "updated_at": now,
                 "last_event_at": now, "actor": actor},
        "$setOnInsert": {"created_at": now, "attempts": 0},
    }
    if error:
        update["$set"].update({"status": "blocked", "last_error": error,
                               "next_attempt_at": now})
    else:
        update["$set"].update({"status": "pending", "payload": payload,
                               "dedupe_key": payload["dedupe_key"],
                               "last_error": None, "next_attempt_at": now})
    db.db()[OUTBOX].update_one({"finding_id": finding_id}, update, upsert=True)
    if error:
        db.finding_event(finding_id, "watch_publication_blocked",
                         {"reason": error}, actor=actor)
        LOG.warning("publication blocked for %s: %s", finding_id, error)
        return {"ok": False, "blocked": error}
    db.finding_event(finding_id, "watch_publication_queued",
                     {"dedupe_key": payload["dedupe_key"]}, actor=actor)
    return {"ok": True, "queued": True}


def cancel(finding_id: str, reason: str = "not confirmed") -> None:
    db.db()[OUTBOX].update_one(
        {"finding_id": finding_id, "status": {"$in": ["pending", "blocked"]}},
        {"$set": {"status": "cancelled", "last_error": reason,
                  "updated_at": db.utcnow()}})


def recover_unpublished(limit: int = 200) -> int:
    """Queue CONFIRMED findings that predate the outbox or lost their event."""
    queued = 0
    for finding in db.findings().find({"state": "CONFIRMED"}).limit(limit):
        existing = db.db()[OUTBOX].find_one({"finding_id": finding["finding_id"]})
        if existing:
            if existing.get("status") in ("published", "pending", "processing"):
                continue
            if (existing.get("status") == "blocked"
                    and existing.get("updated_at")
                    and finding.get("updated_at")
                    and existing["updated_at"] >= finding["updated_at"]):
                continue
        result = enqueue(finding["finding_id"], actor="watch-publisher-recovery")
        if result.get("ok"):
            queued += 1
    return queued


def _watch_client(uri: str | None = None) -> MongoClient:
    uri = uri or config.get("WATCH_PUBLISH_MONGO_URI") or ""
    if not uri:
        raise RuntimeError("WATCH_PUBLISH_MONGO_URI is not configured")
    return MongoClient(uri, serverSelectionTimeoutMS=5000, connectTimeoutMS=5000,
                       socketTimeoutMS=15000, maxPoolSize=3)


def _merge_evidence(old: str, new: str) -> str:
    seen = []
    for line in (old or "").splitlines() + (new or "").splitlines():
        line = line.strip()
        if line and line not in seen:
            seen.append(line)
    return "\n".join(seen)[:4000]


def _notify(payload: dict[str, Any], watch_id: str) -> None:
    if config.get("WATCH_PUBLISH_NOTIFY", "1") == "0":
        return
    if payload.get("severity") not in ("medium", "high", "critical"):
        return
    try:
        token = ""
        chat = ""
        for line in WATCH_ENV.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("TELEGRAM_BOT_TOKEN="):
                token = line.split("=", 1)[1].strip()
            elif line.startswith("TELEGRAM_CHAT_ID="):
                chat = line.split("=", 1)[1].strip()
        if not token or not chat:
            return
        import requests
        text = (f"Confirmed {payload['severity'].upper()} · {payload['name']} · "
                f"{payload['program_name']}\n{payload['matched']}\n"
                f"Validator-confirmed OpenBot finding · {watch_id}")
        requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                      data={"chat_id": chat, "text": text[:3500]},
                      timeout=10)
    except Exception as exc:
        LOG.warning("telegram notification failed: %s", type(exc).__name__)


def publish_one(event: dict[str, Any], watch_db) -> dict[str, Any]:
    payload = event.get("payload") or {}
    if not payload:
        raise RuntimeError("outbox event has no payload")
    collection = watch_db["finding"]
    now = datetime.now()
    existing = collection.find_one({"dedupe_key": payload["dedupe_key"]})
    if not existing:
        existing = collection.find_one({
            "target": payload["target"], "name": payload["name"],
            "source": "openBot"})
    if existing:
        update = {
            "last_seen": now,
            "severity": payload["severity"],
            "title": payload["title"],
            "description": payload["description"],
            "impact": payload["impact"],
            "reproduction_steps": payload["reproduction_steps"],
            "evidence_reference": _merge_evidence(existing.get("evidence_reference"),
                                                  payload["evidence_reference"]),
            "validation_status": "confirmed",
            "agent_id": payload["agent_id"],
            "task_id": payload["task_id"],
            "finding_id": payload["finding_id"],
            "dedupe_key": payload["dedupe_key"],
            "extra": {**(existing.get("extra") or {}), **payload["extra"]},
        }
        collection.update_one({"_id": existing["_id"]}, {"$set": update})
        return {"watch_id": str(existing["_id"]), "inserted": False}
    doc = dict(payload)
    doc["first_seen"] = payload.get("first_seen") or now
    doc["last_seen"] = now
    result = collection.insert_one(doc)
    return {"watch_id": str(result.inserted_id), "inserted": True}


def publish_pending(limit: int = 20, watch_uri: str | None = None,
                    watch_db_name: str | None = None,
                    notify: bool | None = None) -> dict[str, Any]:
    now = db.utcnow()
    # A crashed publisher must not leave rows in "processing".
    db.db()[OUTBOX].update_many(
        {"status": "processing",
         "locked_at": {"$lt": now - timedelta(minutes=5)}},
        {"$set": {"status": "pending", "next_attempt_at": now}})
    client = _watch_client(watch_uri)
    try:
        watch_db = client[watch_db_name or "watch"]
        watch_db.command("ping")
        processed = published = failed = 0
        while processed < limit:
            event = db.db()[OUTBOX].find_one_and_update(
                {"status": {"$in": ["pending", "retry"]},
                 "next_attempt_at": {"$lte": now}},
                {"$set": {"status": "processing", "locked_at": now}},
                sort=[("next_attempt_at", 1)],
                return_document=ReturnDocument.AFTER)
            if not event:
                break
            processed += 1
            try:
                result = publish_one(event, watch_db)
                db.db()[OUTBOX].update_one(
                    {"finding_id": event["finding_id"]},
                    {"$set": {"status": "published", "watch_id": result["watch_id"],
                              "published_at": db.utcnow(), "last_error": None,
                              "updated_at": db.utcnow()}})
                db.findings().update_one(
                    {"finding_id": event["finding_id"]},
                    {"$set": {"published_to_watch": True,
                              "watch_id": result["watch_id"],
                              "published_at": db.utcnow()}})
                db.finding_event(event["finding_id"], "published_to_watch",
                                 {"watch_id": result["watch_id"],
                                  "inserted": result["inserted"]},
                                 actor="watch-publisher")
                if result["inserted"] and notify is not False:
                    _notify(event["payload"], result["watch_id"])
                published += 1
            except Exception as exc:
                attempts = int(event.get("attempts") or 0) + 1
                delay = min(3600, 30 * (2 ** min(attempts - 1, 7)))
                db.db()[OUTBOX].update_one(
                    {"finding_id": event["finding_id"]},
                    {"$set": {"status": "retry", "attempts": attempts,
                              "next_attempt_at": db.utcnow() + timedelta(seconds=delay),
                              "last_error": f"{type(exc).__name__}: {exc}"[:800],
                              "updated_at": db.utcnow()}})
                failed += 1
                LOG.error("publication failed for %s: %s",
                          event.get("finding_id"), type(exc).__name__)
        return {"processed": processed, "published": published,
                "failed": failed, "at": db.iso()}
    finally:
        client.close()


def write_operational_metrics() -> dict[str, Any]:
    """Export real-hunting KPIs for the existing Watch dashboard.

    The publisher already runs as root every 30 seconds and is therefore the
    right existing process to bridge read-only operational data.  This creates
    no new service and performs no Watch database writes.
    """
    from . import tick

    metrics = tick.operational_metrics()
    config.ensure_dirs()
    path = config.REPORTS / "metrics.json"
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(metrics, sort_keys=True) + "\n", encoding="utf-8")
    temporary.chmod(0o640)
    temporary.replace(path)
    return metrics


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Publish CONFIRMED findings to Watch")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--loop", action="store_true")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--no-notify", action="store_true")
    parser.add_argument("--watch-uri")
    parser.add_argument("--watch-db", default="watch")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    while True:
        try:
            queued = recover_unpublished()
            result = publish_pending(watch_uri=args.watch_uri,
                                     watch_db_name=args.watch_db,
                                     notify=False if args.no_notify else None)
            LOG.info("publisher run: queued=%s %s", queued, json.dumps(result))
        except Exception as exc:
            LOG.error("publisher cycle failed: %s: %s", type(exc).__name__, exc)
        try:
            metrics = write_operational_metrics()
            LOG.info("hunting metrics: %s", json.dumps(metrics, sort_keys=True))
        except Exception as exc:
            # Visibility must not block the confirmed-finding outbox.
            LOG.error("hunting metrics export failed: %s: %s",
                      type(exc).__name__, exc)
        if args.once or not args.loop:
            return 0
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    sys.exit(main())
