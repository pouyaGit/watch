#!/usr/bin/env python3
"""Tests for the login-flow guard and terminal-attempt lock release.

The flow guard is read-only: it inspects the unauthenticated redirect chain and
never sends a credential.  The lock test uses a synthetic target and removes
every test artifact afterwards.

Run:
    /opt/watch/bug-hunters/.venv/bin/python tests/test_login_flow_guard.py
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bughunt import db, login  # noqa: E402

HOST, PORT = "127.0.0.1", 8802
BASE = f"http://{HOST}:{PORT}"
TEST_TARGET = "fixture.dell-like-lock.invalid"
TEST_ACCOUNT = "test-lock"
TEST_ATTEMPT = "LA-TEST-LOCK"
TEST_TASK = "T-TEST-LOCK"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/consumer":
            self.send_response(302)
            self.send_header("Location", "/myaccount/en-us")
            self.end_headers()
        elif self.path == "/premier":
            self.send_response(302)
            self.send_header("Location", "/premier/home")
            self.end_headers()
        elif self.path in ("/myaccount/en-us", "/premier/home"):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/blocked":
            body = b"Access Denied"
            self.send_response(403)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "fixture-secret=must-not-persist")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/limited":
            body = b"Too Many Requests"
            self.send_response(429)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Retry-After", "73")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


def _flow_checks() -> dict:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        time.sleep(0.2)
        allowed_consumer = login._flow_preflight(
            BASE + "/consumer", {"login_flow": "consumer"})
        consumer_refused = _refused(lambda: login._flow_preflight(
            BASE + "/premier", {"login_flow": "consumer"}))
        allowed_premier = login._flow_preflight(
            BASE + "/premier", {"login_flow": "premier"})
        premier_refused = _refused(lambda: login._flow_preflight(
            BASE + "/consumer", {"login_flow": "premier"}))
        blocked = login._flow_preflight(
            BASE + "/blocked", {"login_flow": "consumer"})
        limited = login._flow_preflight(
            BASE + "/limited", {"login_flow": "consumer"})
    finally:
        server.shutdown()
        server.server_close()
    return {
        "consumer_flow_allowed": bool(allowed_consumer.get("checked")),
        "consumer_on_premier_refused": consumer_refused,
        "premier_flow_allowed": bool(allowed_premier.get("checked")),
        "premier_on_consumer_refused": premier_refused,
        "preflight_403_is_diagnostic": (
            blocked.get("status") == 403 and
            blocked.get("classification") == "TARGET_ACCESS_DENIED" and
            blocked.get("authoritative_for_browser") is False and
            blocked.get("blocking") is False and
            blocked.get("challenge_classification") == "access_denied_marker_observed" and
            "set-cookie" not in blocked.get("response_headers", {}) and
            "body" not in blocked),
        "preflight_429_retry_after_is_preserved": (
            limited.get("status") == 429 and
            limited.get("retry_after_seconds") == 73 and
            limited.get("authoritative_for_browser") is False and
            limited.get("blocking") is False),
    }


def _refused(fn) -> bool:
    try:
        fn()
        return False
    except login.LoginRefused as exc:
        return getattr(exc, "code", "") == "login_flow_mismatch"


def _lock_check() -> dict:
    now = db.utcnow()
    db.tasks().delete_one({"task_id": TEST_TASK})
    db.db()["login_attempts"].delete_one({"attempt_id": TEST_ATTEMPT})
    db.auth_login_locks().delete_one({"target": TEST_TARGET, "account": TEST_ACCOUNT})
    try:
        db.tasks().insert_one({
            "task_id": TEST_TASK, "category": "AUTH_LOGIN", "status": "completed",
            "asset": TEST_TARGET, "auth_account": TEST_ACCOUNT,
            "program_name": "fixture", "created_at": now, "updated_at": now,
        })
        db.db()["login_attempts"].insert_one({
            "attempt_id": TEST_ATTEMPT, "target": TEST_TARGET,
            "account": TEST_ACCOUNT, "task_id": TEST_TASK,
            "state": "PASSWORD_REQUIRED", "started_at": now,
            "created_at": now, "updated_at": now, "test_mode": True,
            "history": [],
        })
        db.auth_login_locks().insert_one({
            "target": TEST_TARGET, "account": TEST_ACCOUNT,
            "active_attempt_id": TEST_ATTEMPT, "state": "ACTIVE",
            "created_at": now, "updated_at": now, "permanent": False,
            "last_reason": None, "failure_count": 0,
        })
        login._close_finished_attempts()
        attempt = db.db()["login_attempts"].find_one({"attempt_id": TEST_ATTEMPT}) or {}
        lock = db.auth_login_locks().find_one(
            {"target": TEST_TARGET, "account": TEST_ACCOUNT}) or {}
        first = {
            "attempt_terminal": attempt.get("state") == "LOGIN_FAILED",
            "lock_released": lock.get("active_attempt_id") is None,
            "lock_not_active": lock.get("state") != "ACTIVE",
        }
        # Reproduce the other stale-lock shape: the attempt is already terminal
        # but a task close left the lock naming it.
        db.auth_login_locks().update_one(
            {"target": TEST_TARGET, "account": TEST_ACCOUNT},
            {"$set": {"active_attempt_id": TEST_ATTEMPT, "state": "ACTIVE"}})
        login.release_stale_locks()
        lock = db.auth_login_locks().find_one(
            {"target": TEST_TARGET, "account": TEST_ACCOUNT}) or {}
        first.update({
            "terminal_lock_released": lock.get("active_attempt_id") is None,
            "terminal_lock_not_active": lock.get("state") != "ACTIVE",
        })
        return first
    finally:
        db.tasks().delete_one({"task_id": TEST_TASK})
        db.db()["login_attempts"].delete_one({"attempt_id": TEST_ATTEMPT})
        db.auth_login_locks().delete_one({"target": TEST_TARGET, "account": TEST_ACCOUNT})
        db.task_events().delete_many({"task_id": TEST_TASK})


def main() -> int:
    result = {"flow": _flow_checks(), "lock": _lock_check()}
    result["ok"] = all(result["flow"].values()) and all(result["lock"].values())
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
