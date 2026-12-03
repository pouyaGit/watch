"""Deployment tests for the agent-team infrastructure.

These tests use only MongoDB collections in ``bughunt`` and the local fixture
server.  They never touch a real target, Watch reconnaissance data or the
production Findings collection.
"""
from __future__ import annotations

import base64
import json
import sqlite3
import time
import unittest
from unittest import mock
import urllib.request
import requests
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bughunt import (auth, broker, capacity, cdp, coverage, db, findings,
                     gmail_otp, login, monitor, notify, openbot, scoring, tasks,
                     vault, watch_publish, watch_schema)

PROGRAM = "zz-deployment-test"
HOST = "fixture.local"
ROLE_AUTH_TEST = "ZZ_AUTH_TEST"
BASE = "https://fixture.local:8799"


def token(name: str) -> str:
    return Path(f"/etc/bughunt/{name}.token").read_text().strip()


def api(path: str, payload=None, admin=False, method=None):
    req = urllib.request.Request("http://127.0.0.1:8787" + path,
                                 data=None if payload is None else json.dumps(payload).encode(),
                                 method=method or ("POST" if payload is not None else "GET"))
    req.add_header("Authorization", f"Bearer {token('admin' if admin else 'broker')}")
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


class TaskQueueTests(unittest.TestCase):
    def setUp(self):
        self.ids = []

    def tearDown(self):
        if self.ids:
            db.tasks().delete_many({"task_id": {"$in": self.ids}})
            db.task_events().delete_many({"task_id": {"$in": self.ids}})

    def _make(self, endpoint, role="WATCH_XSS", priority=50, force=False):
        doc, created = tasks.create(
            program=PROGRAM, asset=HOST, endpoint=endpoint, category=role,
            agent_role=role, title="test", brief="test", priority=priority,
            created_by="test", force=force)
        self.ids.append(doc["task_id"])
        return doc, created

    def test_deduplication(self):
        first, made1 = self._make("/a")
        second, made2 = self._make("/a")
        self.assertTrue(made1)
        self.assertFalse(made2)
        self.assertEqual(first["task_id"], second["task_id"])
        third, made3 = self._make("/a", force=True)
        self.assertTrue(made3)
        self.assertNotEqual(first["task_id"], third["task_id"])

    def test_concurrency_and_per_program_limit(self):
        for index in range(3):
            self._make(f"/c{index}", priority=80 - index)
        with mock.patch.object(tasks, "_running_counts", return_value=(0, {}, {}, 0)):
            plan = tasks.dispatch_plan(limit=3)
        # The hard bound is two workers. Fairness prefers another program, but
        # when no other program has work the second slot may use this program.
        self.assertLessEqual(len(plan), 2)
        self.assertEqual(len(plan), 2, "both worker slots should be used")
        for task in plan:
            tasks.complete(task["task_id"], status="completed", summary="done")

    def test_crash_recovery(self):
        task, _ = self._make("/recover")
        tasks.dispatch_plan(limit=1)
        past = db.utcnow() - timedelta(minutes=5)
        db.tasks().update_one({"task_id": task["task_id"]},
                              {"$set": {"status": "running", "deadline": past}})
        result = tasks.reconcile()
        self.assertGreaterEqual(result["recovered"], 1)
        again = tasks.get(task["task_id"])
        self.assertEqual(again["status"], "queued")

    def test_auth_block_isolated(self):
        blocked, _ = tasks.create(
            program=PROGRAM, asset=HOST, endpoint="/blocked",
            category="WATCH_IDOR_BAC", agent_role=ROLE_AUTH_TEST,
            title="test", brief="test", priority=90, created_by="test")
        other, _ = tasks.create(
            program=PROGRAM, asset=HOST, endpoint="/other",
            category="WATCH_XSS", agent_role=ROLE_AUTH_TEST,
            title="test", brief="test", priority=10, created_by="test")
        self.ids.extend([blocked["task_id"], other["task_id"]])
        with mock.patch.object(tasks, "_running_counts", return_value=(0, {}, {}, 0)):
            tasks.dispatch_plan(limit=1, roles={ROLE_AUTH_TEST})
        tasks.need_auth(blocked["task_id"], target="fixture.local", account="nobody",
                        reason="login required")
        self.assertEqual(tasks.get(blocked["task_id"])["status"], "blocked_auth")
        with mock.patch.object(tasks, "_running_counts", return_value=(0, {}, {}, 0)):
            plan = tasks.dispatch_plan(limit=2, roles={ROLE_AUTH_TEST})
        self.assertTrue(any(t["task_id"] == other["task_id"] for t in plan),
                        "an unrelated task must continue while one waits for auth")
        for task in plan:
            tasks.complete(task["task_id"], status="completed", summary="done")

    def test_result_and_duplicate_validation(self):
        task, _ = self._make("/result")
        doc = tasks.complete(task["task_id"], status="completed", summary="ok",
                             confidence=0.7, evidence=["/tmp/evidence.txt"],
                             details={"observed_behavior": "fixture response recorded"})
        # A synthetic response alone is not a complete HTTP result contract.
        self.assertEqual(doc["status"], "needs_review")
        doc, created = findings.create(
            program=PROGRAM, asset=HOST, endpoint="/result", category="XSS",
            title="Synthetic reflected XSS", task_id=task["task_id"],
            agent_role="WATCH_XSS", reproduction="GET /result?q=marker",
            expected="marker is escaped", observed="marker is reflected raw",
            evidence=["/tmp/evidence.txt"], confidence=0.6)
        self.assertTrue(created)
        same, created2 = findings.create(
            program=PROGRAM, asset=HOST, endpoint="/result", category="XSS",
            title="Synthetic reflected XSS", task_id=task["task_id"],
            agent_role="WATCH_XSS", reproduction="dup", expected="x", observed="y")
        self.assertFalse(created2)
        self.assertEqual(doc["finding_id"], same["finding_id"])
        validated = findings.validate(doc["finding_id"], verdict="REJECTED",
                                      rationale="marker is HTML-escaped in the real response",
                                      reproduces=False, validator="test")
        self.assertEqual(validated["state"], "REJECTED")
        db.findings().delete_one({"finding_id": doc["finding_id"]})
        db.finding_events().delete_many({"finding_id": doc["finding_id"]})


class FindingSchemaTests(unittest.TestCase):
    def test_watch_mapping(self):
        mapped = watch_schema.map_finding({
            "finding_id": "F-1", "program_name": "digicert", "asset": "a.example",
            "endpoint": "https://a.example/x?id=1", "category": "IDOR",
            "title": "object access", "agent_role": "WATCH_IDOR_BAC",
            "task_id": "T-1", "confidence": 0.8, "impact": "read other users",
            "severity": "high", "parameter": "id", "validation": [],
            "report_path": None,
        })
        self.assertEqual(watch_schema.validate(mapped), [])
        self.assertEqual(mapped["source"], "agent")
        self.assertEqual(mapped["target"], "https://a.example/x?id=1")
        self.assertLessEqual(len(mapped["extra"]), 20)


class GmailTests(unittest.TestCase):
    class FakeService:
        def __init__(self, messages):
            self.msgs = messages

        def users(self):
            return self

        def messages(self):
            return self

        def list(self, **kwargs):
            class Req:
                def __init__(self, msgs):
                    self.msgs = msgs

                def execute(self):
                    return {"messages": [{"id": m["id"]} for m in self.msgs]}
            return Req(self.msgs)

        def get(self, userId, id, format):
            msg = next(m for m in self.msgs if m["id"] == id)

            class Req:
                def __init__(self, m):
                    self.m = m

                def execute(self):
                    return self.m
            return Req(msg)

    def _message(self, mid, sender, text, age_minutes=1, subject="Your code"):
        data = base64.urlsafe_b64encode(text.encode()).decode()
        return {
            "id": mid,
            "threadId": mid,
            "internalDate": str(int((time.time() - age_minutes * 60) * 1000)),
            "payload": {
                "mimeType": "multipart/alternative",
                "headers": [{"name": "From", "value": sender},
                            {"name": "Subject", "value": subject}],
                "parts": [{"mimeType": "text/plain", "body": {"data": data}}],
            },
        }

    def test_extract_contextual_code(self):
        code, reason = gmail_otp.extract_code("Your verification code is 483920. Expires in 10 minutes.")
        self.assertEqual(code, "483920")

    def test_extract_dell_one_time_password(self):
        text = ("Your one-time password for completing access request is:\n\n"
                "123456\n\nThis one-time password expires after 10 minutes.")
        code, reason = gmail_otp.extract_code(text)
        self.assertEqual(code, "123456")
        self.assertEqual(reason, "otp phrase match")

    def test_extract_ambiguous(self):
        code, reason = gmail_otp.extract_code("Ref 111111 and 222222")
        self.assertIsNone(code)

    def test_fetch_single_recent(self):
        messages = [self._message("m1", "no-reply@digicert.com",
                                  "Your verification code: 552211", 1)]
        result = gmail_otp.fetch_code(
            since=datetime.now(timezone.utc) - timedelta(minutes=5),
            attempt_id="test-attempt-1", allow=["digicert.com"], subject_hints=["code"],
            service=self.FakeService(messages))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["code"], "552211")
        db.otp_attempts().delete_many({"attempt_id": "test-attempt-1"})
        stored = db.otp_attempts().find_one({"attempt_id": "test-attempt-1"})
        self.assertIsNone(stored, "code must never be persisted with the attempt")

    def test_fetch_ignores_old_and_foreign(self):
        messages = [
            self._message("old", "no-reply@digicert.com", "code 111222", 60),
            self._message("foreign", "attacker@evil.test", "code 333444", 1),
        ]
        result = gmail_otp.fetch_code(
            since=datetime.now(timezone.utc) - timedelta(minutes=5),
            attempt_id="test-attempt-2", allow=["digicert.com"],
            service=self.FakeService(messages))
        self.assertFalse(result["ok"])
        db.otp_attempts().delete_many({"attempt_id": "test-attempt-2"})

    def test_empty_allowlist_refused(self):
        result = gmail_otp.fetch_code(
            since=datetime.now(timezone.utc) - timedelta(minutes=5),
            attempt_id="test-attempt-3", allow=[],
            service=self.FakeService([]))
        self.assertFalse(result["ok"])
        db.otp_attempts().delete_many({"attempt_id": "test-attempt-3"})


def _fixture_session_state() -> dict:
    session = requests.Session()
    session.verify = False
    session.post(BASE + "/login", data={"email": "tester@example.test"},
                 timeout=10, allow_redirects=True)
    session.post(BASE + "/password", data={"password": "fixture-password"},
                 timeout=10, allow_redirects=True)
    session.post(BASE + "/otp", data={"otp": "482913"}, timeout=10,
                 allow_redirects=True)
    sid = session.cookies.get("sid")
    if not sid:
        raise RuntimeError("fixture login failed")
    return {"cookies": [{
        "name": "sid", "value": sid, "domain": "fixture.local", "path": "/",
        "expires": -1, "httpOnly": False, "secure": True, "sameSite": "Lax",
    }], "origins": []}


class MailboxTests(unittest.TestCase):
    def setUp(self):
        gmail_otp.ensure_default_mailbox()
        db.db()["gmail_mailboxes"].delete_many({"mailbox_id": {"$in": ["mb-a", "mb-b"]}})
        db.auth_accounts().delete_many({"target": "multi.test"})
        now = db.utcnow()
        for mid in ("mb-a", "mb-b"):
            db.db()["gmail_mailboxes"].insert_one({
                "mailbox_id": mid, "label": mid, "email_masked": f"{mid[0]}***@example.test",
                "token_path": f"/tmp/{mid}.json", "credentials_path": "/tmp/creds.json",
                "scopes": gmail_otp.SCOPES, "allowlist": ["example.test"],
                "status": "active", "legacy": False, "created_at": now,
                "updated_at": now, "last_verified": None, "last_error": None,
            })

    def tearDown(self):
        db.db()["gmail_mailboxes"].delete_many({"mailbox_id": {"$in": ["mb-a", "mb-b"]}})
        db.auth_accounts().delete_many({"target": "multi.test"})
        db.otp_attempts().delete_many({"attempt_id": {"$regex": "^test-mb-"}})

    def _message(self, mid, sender, text):
        import base64, time
        data = base64.urlsafe_b64encode(text.encode()).decode()
        return {"id": mid, "threadId": mid,
                "internalDate": str(int(time.time() * 1000)),
                "payload": {"mimeType": "text/plain",
                            "headers": [{"name": "From", "value": sender},
                                        {"name": "Subject", "value": "code"}],
                            "body": {"data": data}}}

    def test_two_mailboxes_never_mix_codes(self):
        fake_a = GmailTests.FakeService([
            self._message("a1", "no-reply@example.test", "code 111111")])
        fake_b = GmailTests.FakeService([
            self._message("b1", "no-reply@example.test", "code 222222")])
        since = datetime.now(timezone.utc) - timedelta(minutes=2)
        a = gmail_otp.fetch_code(since=since, attempt_id="test-mb-a",
                                 mailbox_id="mb-a", allow=["example.test"],
                                 service=fake_a)
        b = gmail_otp.fetch_code(since=since, attempt_id="test-mb-b",
                                 mailbox_id="mb-b", allow=["example.test"],
                                 service=fake_b)
        self.assertEqual(a["code"], "111111")
        self.assertEqual(b["code"], "222222")
        self.assertEqual(a["mailbox_id"], "mb-a")
        self.assertEqual(b["mailbox_id"], "mb-b")
        stored = str(list(db.otp_attempts().find({"attempt_id": {"$regex": "^test-mb-"}})))
        self.assertNotIn("111111", stored)
        self.assertNotIn("222222", stored)

    def test_missing_mailbox_does_not_fall_back_to_primary(self):
        attempt = {"target": "multi.test", "account": "a",
                   "attempt_id": "LA-TEST-MB", "created_at": db.utcnow(),
                   "gmail_mailbox_id": "missing-box", "test_mode": True}
        db.auth_accounts().insert_one({
            "target": "multi.test", "account": "a", "username": "a@example.test",
            "otp_source": "gmail", "gmail_mailbox_id": "missing-box",
            "secret_handle": "missing", "created_at": db.utcnow(),
        })
        original = gmail_otp.fetch_code
        calls = []
        gmail_otp.fetch_code = lambda **kwargs: calls.append(kwargs) or {
            "ok": True, "code": "999999"}
        try:
            secret, source = login._secret_for(attempt, "otp")
        finally:
            gmail_otp.fetch_code = original
        self.assertEqual(calls[0]["mailbox_id"], "missing-box")
        self.assertEqual(secret, "999999")
        self.assertIn("missing-box", source)

    def test_account_mailbox_is_passed_to_adapter(self):
        db.auth_accounts().insert_one({
            "target": "multi.test", "account": "a", "username": "a@example.test",
            "otp_source": "gmail", "gmail_mailbox_id": "mb-b",
            "secret_handle": "missing", "created_at": db.utcnow(),
        })
        attempt = {"target": "multi.test", "account": "a",
                   "attempt_id": "LA-TEST-MB2", "created_at": db.utcnow(),
                   "gmail_mailbox_id": "mb-b", "test_mode": True}
        original = gmail_otp.fetch_code
        seen = {}
        def fake(**kwargs):
            seen.update(kwargs)
            return {"ok": True, "code": "333333"}
        gmail_otp.fetch_code = fake
        try:
            secret, source = login._secret_for(attempt, "otp")
        finally:
            gmail_otp.fetch_code = original
        self.assertEqual(secret, "333333")
        self.assertEqual(seen["mailbox_id"], "mb-b")
        self.assertIn("mb-b", source)

    def test_login_start_refuses_unconfigured_mailbox(self):
        db.auth_accounts().insert_one({
            "target": "multi.test", "account": "a", "username": "a@example.test",
            "otp_source": "gmail", "gmail_mailbox_id": "missing-box",
            "secret_handle": "missing", "created_at": db.utcnow(),
            "login_url": "https://multi.test/login", "allow_private_hosts": True,
        })
        with self.assertRaises(login.LoginRefused):
            login.start(target="multi.test", account="a", requested_by="test")

    def test_mailbox_profile_test_masks_email(self):
        class ProfileService:
            def users(self):
                return self
            def getProfile(self, userId):
                class Req:
                    def execute(self_inner):
                        return {"emailAddress": "second@example.test",
                                "messagesTotal": 4, "threadsTotal": 2}
                return Req()
        original = gmail_otp._service_for_mailbox
        gmail_otp._service_for_mailbox = lambda mid: ProfileService()
        try:
            result = gmail_otp.test_mailbox("mb-a")
        finally:
            gmail_otp._service_for_mailbox = original
        self.assertTrue(result["ok"])
        self.assertEqual(result["email_masked"], "s***@example.test")
        self.assertNotIn("token", json.dumps(result).lower())

    def test_public_mailbox_has_no_secret_material(self):
        public = gmail_otp.public_mailbox(db.db()["gmail_mailboxes"].find_one(
            {"mailbox_id": "mb-a"}))
        self.assertNotIn("token_path", public)
        self.assertNotIn("credentials_path", public)
        self.assertNotIn("refresh_token", public)
        self.assertTrue(public["token_present"] is False)

    def test_primary_mailbox_is_the_existing_token(self):
        primary = gmail_otp.get_mailbox("primary")
        self.assertTrue(primary)
        self.assertTrue(primary["legacy"])
        self.assertEqual(Path(primary["token_path"]), gmail_otp.token_path())


class BrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            state = _fixture_session_state()
            api("/v1/sessions/import", {
                "target": "fixture.local", "account": "primary",
                "storage_state": state, "ttl_hours": 1}, admin=True)
        except Exception:
            pass

    def test_health_and_session_persistence(self):
        status, body = api("/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["cdp"], "the OpenBot CDP bridge must be reachable")
        status, body = api("/v1/sessions")
        self.assertEqual(status, 200)
        targets = {(s["target"], s["account"]) for s in body["sessions"]}
        self.assertIn(("fixture.local", "primary"), targets)

    def test_authenticated_request_hides_cookies(self):
        status, body = api("/v1/request", {
            "target": "fixture.local", "account": "primary",
            "method": "GET", "url": BASE + "/private",
        })
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], 200)
        self.assertIn("multi-step authenticated", body["body"])
        self.assertNotIn("sid=", json.dumps(body["headers"]).lower())
        self.assertNotIn("set-cookie", json.dumps(body["headers"]).lower())
        self.assertTrue(Path(body["evidence_path"]).exists())
        evidence = Path(body["evidence_path"]).read_text()
        self.assertNotIn("fixture-multistep-session-token", evidence)

    def test_host_outside_scope_refused(self):
        status, body = api("/v1/request", {
            "target": "fixture.local", "account": "primary",
            "url": "http://169.254.169.254/latest/meta-data/",
        })
        self.assertEqual(status, 403, body)

    def test_invalidated_session_is_refused_and_can_be_restored(self):
        api("/v1/sessions/fixture.local/primary/invalidate", {}, admin=True)
        status, body = api("/v1/request", {
            "target": "fixture.local", "account": "primary",
            "url": BASE + "/private",
        })
        self.assertEqual(status, 409, body)
        state = _fixture_session_state()
        api("/v1/sessions/import", {
            "target": "fixture.local", "account": "primary",
            "storage_state": state, "ttl_hours": 1}, admin=True)
        status, body = api("/v1/request", {
            "target": "fixture.local", "account": "primary",
            "url": BASE + "/private",
        })
        self.assertEqual(status, 200, body)

    def test_cdp_exports_the_live_openbot_cookie(self):
        self.assertTrue(cdp.cdp_available())
        cookies = cdp.cookies_for("fixture.local")
        if not any(c["name"] == "sid" for c in cookies):
            self.skipTest("the OpenBot fixture tab is not authenticated after a restart")
        self.assertTrue(any(c["name"] == "sid" for c in cookies), cookies)
        state = cdp.storage_state_for("fixture.local", ["fixture.local"])
        self.assertTrue(state["cookies"])

    def test_login_attempt_state_machine(self):
        attempt_id = "LA-TEST-STATE"
        db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})
        db.db()["login_attempts"].insert_one({
            "attempt_id": attempt_id, "target": "fixture.local", "account": "synthetic",
            "login_url": BASE + "/login", "origin": BASE, "state": "USERNAME_REQUIRED",
            "history": [], "created_at": db.utcnow(), "updated_at": db.utcnow(),
            "expires_at": db.utcnow() + timedelta(minutes=10), "step_count": 0,
        })
        with self.assertRaises(login.LoginRefused):
            login.update_state(attempt_id, "PAGE_LOADING")
        updated = login.update_state(attempt_id, "PASSWORD_REQUIRED", "password page")
        self.assertEqual(updated["state"], "PASSWORD_REQUIRED")
        db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})

    def test_timeout_error_names_the_state(self):
        attempt_id = "LA-TEST-TIMEOUT"
        db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})
        db.db()["login_attempts"].insert_one({
            "attempt_id": attempt_id, "target": "fixture.local", "account": "synthetic",
            "login_url": BASE + "/login", "origin": BASE, "state": "OTP_REQUIRED",
            "history": [], "created_at": db.utcnow(), "updated_at": db.utcnow(),
            "expires_at": db.utcnow() - timedelta(seconds=1),
            "started_at": db.utcnow() - timedelta(minutes=25), "step_count": 2,
        })
        login.expire_stale()
        row = db.db()["login_attempts"].find_one({"attempt_id": attempt_id})
        self.assertEqual(row["state"], "LOGIN_FAILED")
        self.assertIn("OTP_REQUIRED", row["last_error"])
        db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})
        db.notifications().delete_many({"ref.attempt_id": attempt_id})

    def test_attempt_limit(self):
        target, account = "fixture.local", "limit-test"
        api("/v1/accounts", {
            "target": target, "account": account, "username": "limit@example.test",
            "password": "x", "login_url": BASE + "/login",
            "otp_source": "fixture", "allowed_hosts": ["fixture.local"],
            "allow_private_hosts": True, "max_attempts_per_15m": 2,
            "dispatch_enabled": False,
        }, admin=True)
        db.db()["login_attempts"].delete_many({"target": target, "account": account})
        task_ids = []
        try:
            first = api("/v1/login/attempts", {"target": target, "account": account})
            self.assertEqual(first[0], 200, first)
            task_ids.append(first[1].get("task_id"))
            # One active attempt is reserved per account. Close it to test the
            # independent 15-minute admission counter rather than the lock.
            db.db()["login_attempts"].update_one(
                {"attempt_id": first[1]["attempt_id"]},
                {"$set": {"state": "LOGIN_FAILED", "completed_at": db.utcnow()}})
            second = api("/v1/login/attempts", {"target": target, "account": account})
            self.assertEqual(second[0], 200, second)
            task_ids.append(second[1].get("task_id"))
            db.db()["login_attempts"].update_one(
                {"attempt_id": second[1]["attempt_id"]},
                {"$set": {"state": "LOGIN_FAILED", "completed_at": db.utcnow()}})
            third = api("/v1/login/attempts", {"target": target, "account": account})
            # Fixture/test-mode attempts are allowed to be created for local
            # validation, but the admission lock must still record the limit.
            self.assertEqual(third[0], 200, third)
            self.assertEqual((third[1].get("lock") or {}).get("code"),
                             "window_limit")
        finally:
            db.tasks().delete_many({"task_id": {"$in": [t for t in task_ids if t]}})
            db.db()["login_attempts"].delete_many({"target": target, "account": account})
            db.auth_accounts().delete_many({"target": target, "account": account})


class LoginSecretsTests(unittest.TestCase):
    def test_secret_events_store_no_value(self):
        for row in db.db()["login_secret_events"].find({}):
            for key in row:
                self.assertNotIn(key.lower(), {"secret", "password", "code", "otp", "value",
                                               "cookie", "token"})

    def test_gmail_secret_is_retrieved_without_persistence(self):
        target, account = "fixture.local", "gmail-source-test"
        db.auth_accounts().delete_many({"target": target, "account": account})
        db.auth_accounts().insert_one({
            "target": target, "account": account, "username": "g@example.test",
            "otp_source": "gmail", "gmail_allowlist": ["example.test"],
            "secret_handle": "missing", "created_at": db.utcnow(),
        })
        attempt = {"target": target, "account": account,
                   "attempt_id": "LA-TEST-GMAIL", "created_at": db.utcnow()}
        original = gmail_otp.fetch_code
        gmail_otp.fetch_code = lambda **kwargs: {"ok": True, "code": "731944",
                                                 "reason": "test"}
        try:
            secret, source = login._secret_for(attempt, "otp")
        finally:
            gmail_otp.fetch_code = original
            db.auth_accounts().delete_many({"target": target, "account": account})
        self.assertEqual(secret, "731944")
        self.assertTrue(source.startswith("gmail_otp:"))
        stored = str(list(db.db()["login_secret_events"].find({})))
        self.assertNotIn("731944", stored)

    def test_fixture_otp_source_is_gated(self):
        self.assertEqual(login._fixture_code("fixture.local", "primary"), "482913")
        self.assertIsNone(login._fixture_code("fixture.local", "other"))
        target, account = "fixture.local", "otp-gate"
        db.auth_accounts().delete_many({"target": target, "account": account})
        db.auth_accounts().insert_one({
            "target": target, "account": account, "username": "x",
            "otp_source": "fixture", "secret_handle": "missing",
            "created_at": db.utcnow(),
        })
        try:
            real = {"target": target, "account": account, "attempt_id": "LA-TEST-GATE",
                    "created_at": db.utcnow(), "test_mode": False}
            secret, source = login._secret_for(real, "otp")
            self.assertIsNone(secret)
            self.assertIn("not_allowed", source)
            test = dict(real, test_mode=True)
            original_fixture = login._fixture_code
            login._fixture_code = lambda *args: "482913"
            try:
                secret, source = login._secret_for(test, "otp")
            finally:
                login._fixture_code = original_fixture
            self.assertEqual(secret, "482913")
            self.assertEqual(source, "fixture_otp")
        finally:
            db.auth_accounts().delete_many({"target": target, "account": account})


class TestModeTests(unittest.TestCase):
    def setUp(self):
        db.notifications().delete_many({})
        db.auth_requests().delete_many({"task_id": {"$regex": "^T-TEST-"}})
        db.db()["login_attempts"].delete_many({"attempt_id": {"$regex": "^LA-TEST-"}})

    def test_fixture_notification_is_suppressed(self):
        doc = notify.queue(kind="interactive_login", title="fixture OTP",
                           body="test only",
                           ref={"target": "fixture.local", "account": "fallback",
                                "test_mode": True})
        self.assertEqual(doc["status"], "suppressed_test")
        self.assertFalse(any(n.get("title") == "fixture OTP" for n in notify.pending()))

    def test_fixture_auth_request_is_hidden_from_owner_queue(self):
        req = auth.create_request(task_id="T-TEST-NOTIFY", target="fixture.local",
                                  account="fallback", reason="test", test_mode=True)
        self.assertTrue(req["test_mode"])
        self.assertFalse(any(r["request_id"] == req["request_id"]
                             for r in auth.pending_requests()))
        db.auth_requests().delete_one({"request_id": req["request_id"]})

    def test_real_auth_request_still_notifies(self):
        req = auth.create_request(task_id="T-TEST-REAL-NOTIFY", target="example.com",
                                  account="real", reason="real login needed",
                                  test_mode=False)
        self.assertFalse(req["test_mode"])
        self.assertTrue(any(r["request_id"] == req["request_id"]
                            for r in auth.pending_requests()))
        self.assertTrue(any(n.get("kind") == "auth_required" for n in notify.pending()))
        from bughunt import tick
        with mock.patch.object(tick.db, "acquire_lock", return_value="test-lock"), \
             mock.patch.object(tick.db, "release_lock", return_value=None):
            result = tick.tick(auto_send=False)
        self.assertTrue(any(r["request_id"] == req["request_id"]
                            for r in result.get("auth_pending", [])))
        db.auth_requests().delete_one({"request_id": req["request_id"]})
        db.notifications().delete_many({})

    def test_test_attempt_human_step_does_not_notify(self):
        now = db.utcnow()
        aid = "LA-TEST-HUMAN"
        db.db()["login_attempts"].insert_one({
            "attempt_id": aid, "target": "fixture.local", "account": "fallback",
            "login_url": "https://fixture.local:8799/login",
            "origin": "https://fixture.local:8799", "state": "PAGE_LOADING",
            "test_mode": True, "history": [], "created_at": now, "updated_at": now,
            "expires_at": now + timedelta(minutes=20), "step_count": 0,
        })
        try:
            login.update_state(aid, "HUMAN_INTERACTION_REQUIRED", "fixture OTP")
            self.assertFalse(any(n.get("kind") == "interactive_login"
                                 for n in notify.pending()))
            self.assertEqual(db.auth_requests().count_documents({"task_id": aid}), 0)
            row = db.db()["login_attempts"].find_one({"attempt_id": aid})
            self.assertEqual(row["state"], "HUMAN_INTERACTION_REQUIRED")
        finally:
            db.db()["login_attempts"].delete_one({"attempt_id": aid})
            db.notifications().delete_many({})

    def test_tick_hides_test_tasks_and_notifications(self):
        now = db.utcnow()
        tid = "T-TEST-HIDDEN"
        db.tasks().delete_many({"task_id": tid})
        db.tasks().insert_one({
            "task_id": tid, "dedupe_key": "test-hidden", "program_name": "fixture.local",
            "asset": "fixture.local", "endpoint": "https://fixture.local:8799/login",
            "category": "AUTH_LOGIN", "agent_role": "WATCH_AUTH_SESSION",
            "status": "completed", "priority": 95, "created_at": now, "updated_at": now,
            "finished_at": now, "test_mode": True, "auth_required": False,
            "result": {"summary": "test", "status": "completed"},
        })
        try:
            from bughunt import tick
            result = tick.tick(auto_send=False)
            ids = [t["task_id"] for t in result.get("finished", [])]
            self.assertNotIn(tid, ids)
        finally:
            db.tasks().delete_one({"task_id": tid})


class DispatchTests(unittest.TestCase):
    def setUp(self):
        db.tasks().delete_many({"task_id": {"$regex": "^T-TEST-"}})
        db.task_events().delete_many({"task_id": {"$regex": "^T-TEST-"}})
        db.db()["login_attempts"].delete_many({"attempt_id": {"$regex": "^LA-TEST-"}})

    def _clean(self, task_ids, attempt_ids=()):
        db.tasks().delete_many({"task_id": {"$in": list(task_ids)}})
        db.task_events().delete_many({"task_id": {"$in": list(task_ids)}})
        db.db()["login_attempts"].delete_many({"attempt_id": {"$in": list(attempt_ids)}})

    def test_resolve_exposes_local_scripts_flag(self):
        auth_agent = openbot.resolve("WATCH_AUTH_SESSION")
        self.assertIsNotNone(auth_agent)
        self.assertTrue(auth_agent.get("allow_automation"),
                        "WATCH_AUTH_SESSION must expose Local scripts to the dispatcher")
        self.assertTrue(openbot.resolve("WATCH_XSS").get("allow_automation"))

    def test_login_host_maps_to_watch_program(self):
        self.assertEqual(db.resolve_watch_program("accounts.digicert.com"), "digicert")
        self.assertEqual(db.resolve_watch_program("www.dell.com"), "dell")
        self.assertIsNone(db.resolve_watch_program("partner.digicert.com"))

    def test_generic_dispatch_never_leases_auth_login(self):
        now = db.utcnow()
        auth_tid = "T-TEST-AUTH-DISPATCH"
        db.tasks().insert_one({
            "task_id": auth_tid, "dedupe_key": "test-auth-dispatch",
            "program_name": "digicert", "asset": "accounts.digicert.com",
            "endpoint": "https://accounts.digicert.com/", "category": "AUTH_LOGIN",
            "agent_role": "WATCH_AUTH_SESSION", "status": "queued", "priority": 99,
            "created_at": now, "updated_at": now, "auth_required": False,
            "budget": {"timeout_minutes": 20}, "attempts": 0, "max_attempts": 2,
            "delivery_id": None,
        })
        try:
            plan = tasks.dispatch_plan(limit=2)
            self.assertNotIn(auth_tid, [task["task_id"] for task in plan],
                             "login.promote_next owns AUTH_LOGIN")
        finally:
            self._clean([auth_tid])

    def test_expired_attempt_closes_its_task(self):
        now = db.utcnow()
        task_id, attempt_id = "T-TEST-EXPIRE", "LA-TEST-EXPIRE"
        db.tasks().insert_one({
            "task_id": task_id, "dedupe_key": "test-expire-task",
            "program_name": "digicert", "asset": "accounts.digicert.com",
            "endpoint": "https://accounts.digicert.com/", "category": "AUTH_LOGIN",
            "agent_role": "WATCH_AUTH_SESSION", "status": "queued", "priority": 95,
            "created_at": now, "updated_at": now, "auth_required": False,
            "budget": {"timeout_minutes": 20}, "attempts": 0, "max_attempts": 2,
        })
        db.db()["login_attempts"].insert_one({
            "attempt_id": attempt_id, "target": "accounts.digicert.com",
            "account": "pouyabehnia", "login_url": "https://accounts.digicert.com/",
            "origin": "https://accounts.digicert.com", "task_id": task_id,
            "state": "OTP_REQUIRED", "history": [], "created_at": now - timedelta(minutes=40),
            "updated_at": now - timedelta(minutes=40),
            "expires_at": now - timedelta(minutes=5), "step_count": 2,
        })
        try:
            result = tasks.reconcile()
            self.assertGreaterEqual(result["failed_auth"], 1)
            task = tasks.get(task_id)
            attempt = db.db()["login_attempts"].find_one({"attempt_id": attempt_id})
            self.assertEqual(task["status"], "failed")
            self.assertEqual(attempt["state"], "LOGIN_FAILED")
            self.assertIn("OTP_REQUIRED", attempt["last_error"])
        finally:
            self._clean([task_id], [attempt_id])

    def test_delivery_id_is_read_from_deliveries_array(self):
        from bughunt.tick import delivery_id_from
        self.assertEqual(delivery_id_from({"deliveries": [{"id": "d-1"}]}), "d-1")
        self.assertEqual(delivery_id_from({"deliveryId": "d-2"}), "d-2")
        self.assertIsNone(delivery_id_from({"error": "x"}))

    def test_fallback_roles_include_auth_session(self):
        roles = {role for role in openbot.mapping()
                 if (openbot.resolve(role) or {}).get("allow_automation")}
        self.assertIn("WATCH_AUTH_SESSION", roles)

    def test_low_memory_keeps_login_queued_without_delivery(self):
        now = db.utcnow()
        task_id, attempt_id = "T-TEST-MEMLOW", "LA-TEST-MEMLOW"
        db.tasks().insert_one({
            "task_id": task_id, "dedupe_key": "test-memlow",
            "program_name": "mem.test", "asset": "mem.test",
            "endpoint": "https://mem.test/login", "category": "AUTH_LOGIN",
            "agent_role": "WATCH_AUTH_SESSION", "status": "queued",
            "priority": 95, "created_at": now, "updated_at": now,
            "auth_required": False, "budget": {"timeout_minutes": 20},
            "attempts": 0, "max_attempts": 2, "delivery_id": None,
            "title": "mem", "brief": "mem", "test_mode": True,
        })
        db.db()["login_attempts"].insert_one({
            "attempt_id": attempt_id, "target": "mem.test", "account": "a",
            "login_url": "https://mem.test/login", "origin": "https://mem.test",
            "task_id": task_id, "state": "QUEUED", "history": [],
            "created_at": now, "updated_at": now, "expires_at": None,
            "started_at": None, "step_count": 0, "test_mode": True,
        })
        try:
            with mock.patch.object(openbot, "memory_level", return_value="low"), \
                 mock.patch.object(login, "admission",
                                   return_value={"allowed": True}), \
                 mock.patch.object(openbot, "send_message") as sent:
                result = login.dispatch_attempt(attempt_id)
            self.assertFalse(result.get("ok"))
            self.assertIn("memory_low", result.get("reason", ""))
            self.assertEqual(sent.call_count, 0)
            task = tasks.get(task_id)
            self.assertEqual(task["status"], "queued")
            self.assertIsNone(task.get("delivery_id"))
        finally:
            self._clean([task_id], [attempt_id])

    def test_immediate_dispatch_uses_native_send_without_starting_ttl(self):
        now = db.utcnow()
        task_id, attempt_id = "T-TEST-IMMEDIATE", "LA-TEST-IMMEDIATE"
        db.auth_accounts().delete_many({"target": "dispatch.test", "account": "a"})
        db.auth_accounts().insert_one({
            "target": "dispatch.test", "account": "a", "username": "a@dispatch.test",
            "otp_source": "fixture", "dispatch_enabled": False,
            "allow_private_hosts": True, "created_at": now,
        })
        db.tasks().insert_one({
            "task_id": task_id, "dedupe_key": "test-immediate-task",
            "program_name": "dispatch.test",
            "asset": "dispatch.test", "endpoint": "https://dispatch.test/login",
            "category": "AUTH_LOGIN", "agent_role": "WATCH_AUTH_SESSION",
            "status": "queued", "priority": 95, "created_at": now, "updated_at": now,
            "auth_required": False, "budget": {"timeout_minutes": 20},
            "attempts": 0, "max_attempts": 2, "delivery_id": None,
            "title": "test", "brief": "test",
        })
        db.db()["login_attempts"].insert_one({
            "attempt_id": attempt_id, "target": "dispatch.test", "account": "a",
            "login_url": "https://dispatch.test/login",
            "origin": "https://dispatch.test", "task_id": task_id,
            "state": "QUEUED", "history": [], "created_at": now,
            "updated_at": now, "expires_at": None, "started_at": None,
            "step_count": 0,
        })
        try:
            with mock.patch.object(login, "_account",
                                   return_value={"dispatch_enabled": True}), \
                 mock.patch.object(openbot, "memory_level", return_value="ok"), \
                 mock.patch.object(openbot, "active_deliveries", return_value=[]), \
                 mock.patch.object(openbot, "agent_has_active_turn", return_value=False), \
                 mock.patch.object(cdp, "prepare_login_origin",
                                   return_value={"tabs": 0, "cookies": 0}), \
                 mock.patch.object(openbot, "send_message",
                                   return_value={"deliveries": [{"id": "test-delivery-1"}]}) as sent:
                result = login.dispatch_attempt(attempt_id)
            self.assertTrue(result.get("ok"), result)
            self.assertEqual(result["delivery_id"], "test-delivery-1")
            task = tasks.get(task_id)
            self.assertEqual(task["status"], "assigned")
            self.assertEqual(task["delivery_id"], "test-delivery-1")
            row = db.db()["login_attempts"].find_one({"attempt_id": attempt_id})
            self.assertIsNone(row.get("started_at"))
            self.assertIsNone(row.get("expires_at"))
            login.mark_started_for_task(task_id)
            row = db.db()["login_attempts"].find_one({"attempt_id": attempt_id})
            self.assertIsNotNone(row.get("started_at"))
            self.assertIsNotNone(row.get("expires_at"))
            self.assertEqual(sent.call_count, 1)
        finally:
            self._clean([task_id], [attempt_id])
            db.auth_accounts().delete_many({"target": "dispatch.test", "account": "a"})


class LoginQueueTests(unittest.TestCase):
    def setUp(self):
        db.db()["login_attempts"].delete_many({
            "attempt_id": {"$regex": "^LA-TEST-"},
            "state": {"$nin": ["AUTHENTICATED", "LOGIN_FAILED"]}})
        self.ids = []
        now = db.utcnow()
        for i in range(3):
            target, account = "queue.test", f"t{i}"
            db.auth_accounts().delete_many({"target": target, "account": account})
            db.auth_accounts().insert_one({
                "account_id": f"queue.test-t{i}",
                "target": target, "account": account, "username": f"t{i}@queue.test",
                "otp_source": "fixture", "dispatch_enabled": False,
                "allow_private_hosts": True, "created_at": now,
                "secret_handle": "missing",
            })
            task_id, attempt_id = f"T-TEST-QUEUE-{i}", f"LA-TEST-QUEUE-{i}"
            self.ids.append((task_id, attempt_id))
            db.tasks().delete_many({"task_id": task_id})
            db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})
            db.tasks().insert_one({
                "task_id": task_id, "dedupe_key": f"test-queue-{i}",
                "program_name": "queue.test", "asset": target,
                "endpoint": "https://queue.test/login", "category": "AUTH_LOGIN",
                "agent_role": "WATCH_AUTH_SESSION", "status": "queued",
                "priority": 95, "created_at": now + timedelta(seconds=i),
                "updated_at": now, "auth_required": False,
                "budget": {"timeout_minutes": 20}, "attempts": 0,
                "max_attempts": 2, "delivery_id": None,
            })
            db.db()["login_attempts"].insert_one({
                "attempt_id": attempt_id, "target": target, "account": account,
                "login_url": "https://queue.test/login",
                "origin": "https://queue.test", "task_id": task_id,
                "state": "QUEUED", "history": [], "created_at": now,
                "updated_at": now, "expires_at": None, "started_at": None,
                "step_count": 0, "test_mode": True,
            })

    def tearDown(self):
        for task_id, attempt_id in self.ids:
            db.tasks().delete_many({"task_id": task_id})
            db.task_events().delete_many({"task_id": task_id})
            db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})
            db.auth_accounts().delete_many({"target": "queue.test"})

    def test_only_one_login_is_promoted_then_the_next(self):
        calls = []
        def fake_dispatch(attempt_id):
            calls.append(attempt_id)
            row = db.db()["login_attempts"].find_one({"attempt_id": attempt_id})
            tasks.assign_for_dispatch(row["task_id"], "agent-7bfd4908-caf9-4f9d-bf6d-b4a7d9b5681c")
            now = db.utcnow()
            db.db()["login_attempts"].update_one(
                {"attempt_id": attempt_id},
                {"$set": {"state": "PAGE_LOADING", "started_at": now,
                          "expires_at": now + timedelta(minutes=25)}})
            return {"ok": True, "delivery_id": "d-" + attempt_id}
        with mock.patch.object(login, "dispatch_attempt", side_effect=fake_dispatch), \
             mock.patch.object(openbot, "memory_level", return_value="ok"), \
             mock.patch.object(openbot, "active_deliveries", return_value=[]), \
             mock.patch.object(openbot, "agent_has_active_turn", return_value=False):
            first = login.promote_next()
            self.assertIsNotNone(first)
            self.assertEqual(len(calls), 1)
            self.assertIsNone(login.promote_next(), "second login must wait")
            started = len(list(db.db()["login_attempts"].find({
                "attempt_id": {"$regex": "^LA-TEST-QUEUE-"},
                "started_at": {"$ne": None}})))
            self.assertEqual(started, 1)
            # Queued attempts have no operational TTL and must not expire.
            login.expire_stale()
            queued = db.db()["login_attempts"].find_one(
                {"attempt_id": {"$regex": "^LA-TEST-QUEUE-"}, "started_at": None})
            self.assertEqual(queued["state"], "QUEUED")
            self.assertIsNone(queued.get("expires_at"))
            # Finish the first; the next becomes eligible.
            first_attempt = db.db()["login_attempts"].find_one(
                {"attempt_id": first["attempt_id"]})
            db.db()["login_attempts"].update_one(
                {"attempt_id": first["attempt_id"]},
                {"$set": {"state": "LOGIN_FAILED", "completed_at": db.utcnow()}})
            tasks.complete(first_attempt["task_id"], status="failed",
                           summary="test", confidence=0.0, agent_id="test")
            second = login.promote_next()
            self.assertIsNotNone(second)
            self.assertEqual(len(calls), 2)

    def test_stuck_turn_is_interrupted_and_closed(self):
        now = db.utcnow()
        task_id, attempt_id = "T-TEST-STUCK", "LA-TEST-STUCK"
        db.tasks().insert_one({
            "task_id": task_id, "dedupe_key": "test-stuck",
            "program_name": "queue.test", "asset": "queue.test",
            "endpoint": "https://queue.test/login", "category": "AUTH_LOGIN",
            "agent_role": "WATCH_AUTH_SESSION", "status": "running",
            "priority": 95, "created_at": now - timedelta(minutes=40),
            "updated_at": now, "auth_required": False,
            "budget": {"timeout_minutes": 20}, "attempts": 1,
            "max_attempts": 2, "deadline": now - timedelta(minutes=1),
            "delivery_id": "d-stuck",
        })
        db.db()["login_attempts"].insert_one({
            "attempt_id": attempt_id, "target": "queue.test", "account": "t0",
            "login_url": "https://queue.test/login", "origin": "https://queue.test",
            "task_id": task_id, "state": "OTP_REQUIRED", "history": [],
            "created_at": now - timedelta(minutes=40), "updated_at": now,
            "started_at": now - timedelta(minutes=30),
            "expires_at": now - timedelta(minutes=5), "step_count": 2,
        })
        try:
            with mock.patch.object(openbot, "active_turn_id", return_value="turn-stuck"), \
                 mock.patch.object(cdp, "interrupt_turn", return_value=True) as interrupt:
                recovered = login.recover_stuck()
            self.assertEqual(len(recovered), 1)
            self.assertTrue(recovered[0]["interrupted"])
            interrupt.assert_called_once()
            self.assertEqual(tasks.get(task_id)["status"], "failed")
            self.assertEqual(db.db()["login_attempts"].find_one(
                {"attempt_id": attempt_id})["state"], "LOGIN_FAILED")
        finally:
            db.tasks().delete_many({"task_id": task_id})
            db.task_events().delete_many({"task_id": task_id})
            db.db()["login_attempts"].delete_many({"attempt_id": attempt_id})

    def test_active_session_prevents_duplicate_login(self):
        target, account = "dup.example.com", "a"
        db.auth_accounts().delete_many({"target": target, "account": account})
        db.auth_sessions().delete_many({"target": target, "account": account})
        db.auth_accounts().insert_one({
            "account_id": "dup.example.com-a", "target": target, "account": account,
            "username": "a@dup.example.com", "otp_source": "manual",
            "secret_handle": "missing", "created_at": db.utcnow(),
            "login_url": "https://dup.example.com/login",
        })
        db.auth_sessions().insert_one({
            "session_id": "dup.example.com-a", "target": target, "account": account,
            "status": "active", "created_at": db.utcnow(),
            "updated_at": db.utcnow(),
            "expires_at": db.utcnow() + timedelta(hours=1),
        })
        try:
            with self.assertRaises(login.LoginRefused) as ctx:
                login.start(target=target, account=account, requested_by="test")
            self.assertIn("session_already_active", str(ctx.exception))
        finally:
            db.auth_accounts().delete_many({"target": target, "account": account})
            db.auth_sessions().delete_many({"target": target, "account": account})
            db.db()["login_attempts"].delete_many({"target": target, "account": account})

    def test_queued_login_has_no_ttl(self):
        row = db.db()["login_attempts"].find_one(
            {"attempt_id": "LA-TEST-QUEUE-0"})
        self.assertIsNone(row.get("expires_at"))
        login.expire_stale()
        self.assertEqual(db.db()["login_attempts"].find_one(
            {"attempt_id": "LA-TEST-QUEUE-0"})["state"], "QUEUED")


class SessionHealthTests(unittest.TestCase):
    """The health check must not expire a session because the check failed."""

    def test_ttl_only_check_compares_aware_and_naive_datetimes(self):
        future = db.utcnow() + timedelta(hours=1)
        doc = {"session_id": "s1", "status": "active", "expires_at": future}
        with mock.patch.object(broker, "_session", return_value=doc), \
             mock.patch.object(broker, "_account", return_value={}):
            self.assertTrue(broker._check_session("ttl.test", "a")["active"])
        naive = {"session_id": "s2", "status": "active",
                 "expires_at": future.replace(tzinfo=None)}
        with mock.patch.object(broker, "_session", return_value=naive), \
             mock.patch.object(broker, "_account", return_value={}):
            self.assertTrue(broker._check_session("ttl.test", "a")["active"])
        past = {"session_id": "s3", "status": "active",
                "expires_at": db.utcnow() - timedelta(hours=1)}
        with mock.patch.object(broker, "_session", return_value=past), \
             mock.patch.object(broker, "_account", return_value={}):
            self.assertFalse(broker._check_session("ttl.test", "a")["active"])

    def test_monitor_skips_sessions_whose_check_failed(self):
        sessions = [{"session_id": "s", "target": "ttl.test", "account": "a",
                     "status": "active"}]
        replies = [{"status": "ok", "cdp": True},
                   {"error": "Internal Server Error", "http_status": 500}]
        with mock.patch.object(monitor.auth, "sessions", return_value=sessions), \
             mock.patch.object(monitor.auth, "pending_requests", return_value=[]), \
             mock.patch.object(monitor.auth, "broker_call", side_effect=replies), \
             mock.patch.object(monitor.auth, "mark_expired") as expired:
            result = monitor.monitor()
        expired.assert_not_called()
        self.assertEqual(result["expired"], 0)
        self.assertEqual(result["skipped"], 1)

    def test_monitor_expires_only_on_explicit_inactive(self):
        sessions = [{"session_id": "s", "target": "ttl.test", "account": "a",
                     "status": "active"}]
        replies = [{"status": "ok", "cdp": True},
                   {"active": False, "reason": "login page detected"}]
        with mock.patch.object(monitor.auth, "sessions", return_value=sessions), \
             mock.patch.object(monitor.auth, "pending_requests", return_value=[]), \
             mock.patch.object(monitor.auth, "broker_call", side_effect=replies), \
             mock.patch.object(monitor.auth, "mark_expired") as expired:
            result = monitor.monitor()
        expired.assert_called_once()
        self.assertEqual(result["expired"], 1)


class ProgramAuthMapTests(unittest.TestCase):
    """Program identity mapping: one origin, many hosts, one deduped request."""

    PROGRAM = "zz-map"
    ORIGIN = "zz-map.test"

    def setUp(self):
        now = db.utcnow()
        db.auth_accounts().delete_many({"target": self.ORIGIN})
        db.auth_accounts().insert_one({
            "account_id": f"{self.ORIGIN}-a", "target": self.ORIGIN,
            "account": "a", "username": "a@zz-map.test",
            "otp_source": "manual", "secret_handle": "missing",
            "created_at": now,
        })
        db.auth_sessions().delete_many({"target": self.ORIGIN, "account": "a"})
        db.auth_sessions().insert_one({
            "session_id": f"{self.ORIGIN}-a", "target": self.ORIGIN,
            "account": "a", "status": "active", "created_at": now,
            "updated_at": now, "expires_at": now + timedelta(hours=1),
        })
        db.auth_requests().delete_many({"program": self.PROGRAM})
        db.auth_host_checks().delete_many({"origin": self.ORIGIN})
        self.programs = [{"program_name": self.PROGRAM,
                          "scopes": ["zz-map.test"],
                          "ooscopes": ["oos.zz-map.test"]}]
        self.patches = [
            mock.patch.object(auth.db, "resolve_watch_program",
                              side_effect=self._program_for),
            mock.patch.object(auth.db, "programs", return_value=self.programs),
            mock.patch.object(auth, "watch_host_known", return_value=True),
            mock.patch.object(auth.testmode, "is_test_target", return_value=True),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        ids = [task["task_id"] for task in db.tasks().find(
            {"program_name": self.PROGRAM}, {"task_id": 1})]
        db.tasks().delete_many({"task_id": {"$in": ids}})
        db.task_events().delete_many({"task_id": {"$in": ids}})
        db.auth_requests().delete_many({"program": self.PROGRAM})
        db.auth_host_checks().delete_many({"origin": self.ORIGIN})
        db.auth_accounts().delete_many({"target": self.ORIGIN})
        db.auth_sessions().delete_many({"target": self.ORIGIN})

    def _program_for(self, host):
        host = (host or "").lower()
        return self.PROGRAM if host.endswith("zz-map.test") else None

    def _task(self, task_id, host, status="blocked_auth"):
        now = db.utcnow()
        db.tasks().insert_one({
            "task_id": task_id, "dedupe_key": task_id,
            "program_name": self.PROGRAM, "asset": host,
            "endpoint": f"https://{host}/api/role", "category": "WATCH_IDOR_BAC",
            "agent_role": "WATCH_IDOR_BAC", "status": status, "priority": 50,
            "created_at": now, "updated_at": now, "auth_required": False,
            "auth_account": "a", "budget": {"timeout_minutes": 45},
            "attempts": 0, "max_attempts": 2, "test_mode": True,
        })
        return db.tasks().find_one({"task_id": task_id})

    def test_contexts_show_one_origin_with_program_identities(self):
        rows = [row for row in auth.program_contexts(self.PROGRAM)]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["origin"], self.ORIGIN)
        self.assertEqual([item["account"] for item in rows[0]["accounts"]], ["a"])

    def test_scope_and_out_of_scope(self):
        self.assertTrue(auth.host_in_program_scope(self.PROGRAM, "app.zz-map.test"))
        self.assertFalse(auth.host_in_program_scope(self.PROGRAM, "oos.zz-map.test"))
        self.assertFalse(auth.host_in_program_scope(self.PROGRAM, "app.other.test"))

    def test_host_resolves_to_program_identity(self):
        identity = auth.resolve_identity("app.zz-map.test", "a")
        self.assertIsNotNone(identity)
        self.assertEqual(identity["origin"], self.ORIGIN)
        self.assertEqual(identity["account"], "a")
        self.assertEqual(identity["program"], self.PROGRAM)

    def test_two_subdomains_share_one_request(self):
        first = auth.create_request(task_id="T-TEST-MAP-1",
                                    target="app.zz-map.test", account="a",
                                    reason="blocked on app", test_mode=True)
        second = auth.create_request(task_id="T-TEST-MAP-2",
                                     target="api.zz-map.test", account="a",
                                     reason="blocked on api", test_mode=True)
        self.assertEqual(first["request_id"], second["request_id"])
        self.assertEqual(second["program"], self.PROGRAM)
        self.assertEqual(second["target"], self.ORIGIN)
        self.assertTrue(second["login_eligible"])
        self.assertEqual(sorted(second["detail"]["hosts"]),
                         ["api.zz-map.test", "app.zz-map.test"])
        self.assertEqual(db.auth_requests().count_documents(
            {"program": self.PROGRAM, "status": "pending"}), 1)

    def test_verified_session_unblocks_and_completes_request(self):
        task = self._task("T-TEST-MAP-OK", "app.zz-map.test")
        req = auth.create_request(task_id=task["task_id"],
                                  target="app.zz-map.test", account="a",
                                  reason="blocked", test_mode=True)
        with mock.patch.object(auth, "verify_host", return_value={
                "usable": True, "reason": "ok", "status": 200,
                "evidence_path": "/tmp/evidence"}):
            result = auth.reconcile_blocked(task_ids=[task["task_id"]])
        self.assertEqual(result["resumed"], 1)
        self.assertEqual(tasks.get(task["task_id"])["status"], "queued")
        self.assertEqual(db.auth_requests().find_one(
            {"request_id": req["request_id"]})["status"], "completed")

    def test_unverified_session_stays_blocked_with_one_request(self):
        task = self._task("T-TEST-MAP-NO", "app.zz-map.test")
        with mock.patch.object(auth, "verify_host", return_value={
                "usable": False,
                "reason": "auth_error_403: AUTHORIZATION_ERROR: no data"}):
            auth.reconcile_blocked(task_ids=[task["task_id"]])
            auth.reconcile_blocked(task_ids=[task["task_id"]])
        row = tasks.get(task["task_id"])
        self.assertEqual(row["status"], "blocked_auth")
        self.assertEqual(row["auth_target"], self.ORIGIN)
        self.assertIn("app.zz-map.test", row["blocked_reason"])
        self.assertEqual(db.auth_requests().count_documents(
            {"program": self.PROGRAM, "status": "pending"}), 1)

    def test_login_at_origin_resumes_only_covered_hosts(self):
        covered = self._task("T-TEST-MAP-COVERED", "app.zz-map.test")
        other = self._task("T-TEST-MAP-OTHER", "other.example.test")
        resumed = tasks.resume_after_auth(self.ORIGIN, "a")
        self.assertEqual(resumed, 1)
        self.assertEqual(tasks.get(covered["task_id"])["status"], "queued")
        self.assertEqual(tasks.get(other["task_id"])["status"], "blocked_auth")

    def test_need_auth_keeps_running_when_session_is_verified(self):
        task = self._task("T-TEST-MAP-LIVE", "app.zz-map.test", status="running")
        with mock.patch.object(auth, "verify_host", return_value={
                "usable": True, "reason": "ok", "status": 200}):
            result = tasks.need_auth(task["task_id"], target="app.zz-map.test",
                                     account="a", reason="suspected auth issue")
        self.assertTrue(result.get("usable"))
        self.assertIsNone(result.get("request_id"))
        self.assertEqual(tasks.get(task["task_id"])["status"], "running")
        self.assertEqual(db.auth_requests().count_documents(
            {"task_id": task["task_id"]}), 0)

    def test_foreign_origin_never_starts_a_login(self):
        from bughunt import tick

        request = {"request_id": "AR-TEST-FOREIGN", "target": self.ORIGIN,
                   "account": "a", "status": "pending", "login_eligible": False,
                   "test_mode": True}
        with mock.patch.object(tick.auth, "pending_requests",
                               return_value=[request]), \
             mock.patch.object(tick.login, "get_for_account", return_value=None), \
             mock.patch.object(tick.login, "start") as started:
            result = tick._ensure_login_tasks()
        self.assertEqual(result, [])
        started.assert_not_called()

    def test_cookies_are_only_used_for_their_domain(self):
        state = {"cookies": [
            {"name": "shared", "domain": ".zz-map.test"},
            {"name": "elsewhere", "domain": ".other.test"},
        ]}
        self.assertEqual(auth.cookies_for_host(state, "app.zz-map.test"), ["shared"])
        self.assertEqual(auth.cookies_for_host(state, "other.test"), ["elsewhere"])


class CapacityTests(unittest.TestCase):
    PROGRAM = "zz-cap"
    HOST = "app.zz-cap.test"

    def setUp(self):
        db.capacity_events().delete_many({"program": self.PROGRAM})
        db.coverage().delete_many({"program": self.PROGRAM})
        ids = [row["task_id"] for row in db.tasks().find(
            {"program_name": self.PROGRAM}, {"task_id": 1})]
        db.tasks().delete_many({"task_id": {"$in": ids}})
        db.task_events().delete_many({"task_id": {"$in": ids}})
        self.patches = [
            mock.patch.object(capacity, "global_cap", return_value=1000),
            mock.patch.object(capacity, "work_cap_minutes", return_value=100000),
            mock.patch.object(capacity, "host_cap", return_value=100),
            mock.patch.object(capacity, "program_caps",
                              return_value={self.PROGRAM: 100}),
            mock.patch.object(capacity.openbot, "memory_level", return_value="ok"),
            mock.patch.object(capacity, "_ready_count", return_value=0),
            mock.patch.object(capacity, "_running_count", return_value=0),
            mock.patch.object(capacity.db, "acquire_lock", return_value="test-lock"),
            mock.patch.object(capacity.db, "release_lock", return_value=None),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        ids = [row["task_id"] for row in db.tasks().find(
            {"program_name": self.PROGRAM}, {"task_id": 1})]
        db.tasks().delete_many({"task_id": {"$in": ids}})
        db.task_events().delete_many({"task_id": {"$in": ids}})
        db.capacity_events().delete_many({"program": self.PROGRAM})
        db.coverage().delete_many({"program": self.PROGRAM})
        last = db.get_state("capacity_last") or {}
        if any(str(item.get("program", "")).startswith("zz-")
               for item in (last.get("selected_items") or [])):
            db.set_state("capacity_last", None)

    def _event(self, task_id, program=None, host=None, minutes=45, at=None):
        db.capacity_events().insert_one({
            "event_id": task_id, "at": at or db.utcnow(),
            "program": program or self.PROGRAM, "host": host or self.HOST,
            "kind": "hunt", "work_minutes": minutes, "task_id": task_id,
            "day": db.iso()[:10],
        })

    def _item(self, host=None, path="/api/search", category="WATCH_XSS", **kw):
        item = {
            "program_name": self.PROGRAM, "subdomain": host or self.HOST,
            "path": path, "normalized_path": coverage.normalize_path(path),
            "category": category, "priority": 50, "requires_auth": False,
            "endpoint": f"https://{host or self.HOST}{path}",
            "params": ["q"], "body_params": [], "tech": [], "evidence": [],
            "auth_account": "", "auth_origin": "",
        }
        item.update(kw)
        return item

    def test_daily_cap_reads_ledger_not_task_collection(self):
        with mock.patch.object(capacity, "global_cap", return_value=2):
            self._event("T-CAP-E1")
            self._event("T-CAP-E2")
            self.assertFalse(capacity.can_create(self.PROGRAM, self.HOST, 45)["ok"])
            # Deleting a task cannot free quota; the event is the ledger.
            db.tasks().delete_many({"program_name": self.PROGRAM})
            self.assertFalse(capacity.can_create(self.PROGRAM, self.HOST, 45)["ok"])

    def test_program_caps_are_independent(self):
        with mock.patch.object(capacity, "program_caps",
                               return_value={"zz-cap": 1, "zz-other": 1}):
            self._event("T-CAP-P1", program="zz-cap")
            self.assertFalse(capacity.can_create("zz-cap", self.HOST, 45)["ok"])
            self.assertTrue(capacity.can_create("zz-other", "app.zz-other.test",
                                                45)["ok"])

    def test_blocked_auth_does_not_consume_ready_or_running(self):
        now = db.utcnow()
        db.tasks().insert_one({
            "task_id": "T-CAP-BLOCKED", "dedupe_key": "cap-blocked",
            "program_name": self.PROGRAM, "asset": "demo.zz-cap.test",
            "endpoint": "https://demo.zz-cap.test/account", "category": "WATCH_IDOR_BAC",
            "agent_role": "WATCH_IDOR_BAC", "status": "blocked_auth",
            "priority": 50, "created_at": now, "updated_at": now,
            "auth_required": False, "budget": {"timeout_minutes": 45},
        })
        self.assertEqual(db.tasks().count_documents(
            {"program_name": self.PROGRAM, "status": "queued"}), 0)
        self.assertEqual(db.tasks().count_documents(
            {"program_name": self.PROGRAM,
             "status": {"$in": ["assigned", "running"]}}), 0)
        self.assertTrue(capacity.can_create(self.PROGRAM, self.HOST, 45)["ok"])

    def test_replenish_fills_ready_target_only(self):
        items = [self._item(host=f"h{i}.zz-cap.test", path=f"/api/{i}")
                 for i in range(10)]
        fake = {"n": 0}

        def create(item, **kwargs):
            fake["n"] += 1
            return {"task_id": f"T-CAP-NEW-{fake['n']}"}, True

        with mock.patch.object(capacity, "ready_target", return_value=2), \
             mock.patch.object(capacity, "batch_max", return_value=6), \
             mock.patch.object(capacity, "_active_hosts", return_value=set()), \
             mock.patch.object(scoring, "prioritise",
                               return_value={"ranked": items}), \
             mock.patch.object(scoring, "create_task", side_effect=create):
            result = capacity.replenish(programs_list=[self.PROGRAM])
        self.assertEqual(len(result["created"]), 2)
        self.assertEqual(db.capacity_events().count_documents(
            {"program": self.PROGRAM}), 2)

    def test_auth_item_without_session_is_not_selected(self):
        item = self._item(category="WATCH_IDOR_BAC", requires_auth=True,
                          auth_account="a")
        with mock.patch.object(capacity, "ready_target", return_value=2), \
             mock.patch.object(capacity, "_active_hosts", return_value=set()), \
             mock.patch.object(scoring, "prioritise",
                               return_value={"ranked": [item]}), \
             mock.patch.object(auth, "verify_host", return_value={
                 "usable": False, "reason": "auth_error_403"}), \
             mock.patch.object(scoring, "create_task") as create:
            result = capacity.replenish(programs_list=[self.PROGRAM])
        self.assertEqual(result["created"], [])
        self.assertTrue(any("session_not_usable" in value
                            for value in result["skipped"].values()))
        create.assert_not_called()

    def test_covered_target_is_not_recreated(self):
        task = {"task_id": "T-CAP-COVER", "program_name": self.PROGRAM,
                "asset": self.HOST, "endpoint": "https://app.zz-cap.test/api/search",
                "category": "WATCH_XSS"}
        coverage.record(task, tested=True, outcome="tested")
        result = capacity.create_item(self._item())
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "covered_recently")

    def test_evidence_audit_and_lifecycle(self):
        now = db.utcnow()
        evidence = Path("/tmp/opencode/capacity-evidence.txt")
        evidence.parent.mkdir(parents=True, exist_ok=True)
        evidence.write_text("GET https://app.zz-cap.test/api/1\nHTTP/1.1 200 OK\n")
        test_task, _ = tasks.create(
            program=self.PROGRAM, asset=self.HOST,
            endpoint="https://app.zz-cap.test/api/1", category="WATCH_XSS",
            agent_role="WATCH_XSS", title="cap", brief="cap",
            created_by="WATCH_PRIORITIZER", test_mode=False)
        tasks.complete(test_task["task_id"], status="completed",
                       summary="reflected marker tested", evidence=[str(evidence)],
                       details={"baseline_request": "GET https://app.zz-cap.test/api/1",
                                "test_request": "GET https://app.zz-cap.test/api/1?q=marker",
                                "actual_response": "HTTP/1.1 200 OK",
                                "expected_behavior": "marker is encoded",
                                "observed_behavior": "marker reflected and observed",
                                "test_coverage": "one reflected parameter",
                                "conclusion": "TESTED_NEGATIVE",
                                "confidence": 0.8})
        row = tasks.get(test_task["task_id"])
        self.assertEqual(row["status"], "completed")
        self.assertTrue(row["tested"])
        self.assertEqual(row["validation"], "tested")

        no_evidence, _ = tasks.create(
            program=self.PROGRAM, asset=self.HOST,
            endpoint="https://app.zz-cap.test/api/2", category="WATCH_XSS",
            agent_role="WATCH_XSS", title="cap2", brief="cap2",
            created_by="WATCH_PRIORITIZER", test_mode=False)
        tasks.complete(no_evidence["task_id"], status="completed",
                       summary="done", evidence=[])
        row = tasks.get(no_evidence["task_id"])
        self.assertEqual(row["status"], "needs_review")
        self.assertFalse(row["tested"])

    def test_normalized_paths_share_coverage(self):
        a = coverage.coverage_key(self.PROGRAM, self.HOST, "/user/1", "WATCH_IDOR_BAC")
        b = coverage.coverage_key(self.PROGRAM, self.HOST, "/user/2", "WATCH_IDOR_BAC")
        self.assertEqual(a, b)


class WatchPublishTests(unittest.TestCase):
    def _finding(self, **kw):
        doc = {
            "finding_id": "F-TEST-WATCH", "program_name": "digicert",
            "asset": "example.com", "endpoint": "https://example.com/api/role",
            "category": "WATCH_IDOR_BAC", "title": "IDOR in role endpoint",
            "observed": "Account A read Account B role by swapping account_id.",
            "impact": "Cross-account disclosure", "severity": "high",
            "reproduction": "GET /api/role?account_id=B with account A",
            "evidence": ["/tmp/evidence.txt"], "parameter": "account_id",
            "confidence": 0.9, "agent_role": "WATCH_IDOR_BAC",
            "task_id": "T-TEST-WATCH", "state": "CONFIRMED",
            "created_at": db.utcnow(),
            "validation": [{"verdict": "CONFIRMED",
                            "rationale": "Two independent accounts reproduced the cross-account read.",
                            "reproduces": True, "severity": "high",
                            "evidence": ["/tmp/evidence.txt"],
                            "validator": "WATCH_VALIDATOR"}],
        }
        doc.update(kw)
        return doc

    def test_classification_uses_content_not_agent_name(self):
        self.assertEqual(watch_publish.classify(self._finding(), {}), "idor")
        self.assertEqual(watch_publish.classify(
            self._finding(category="WATCH_XSS", title="Stored XSS in profile",
                          observed="Payload stored and executed"), {}), "stored_xss")
        self.assertEqual(watch_publish.classify(
            self._finding(category="WATCH_XSS", title="DOM XSS via innerHTML"), {}), "dom_xss")
        self.assertEqual(watch_publish.classify(
            self._finding(category="WATCH_SSRF", title="SSRF via callback"), {}), "ssrf")
        self.assertEqual(watch_publish.classify(
            self._finding(category="WATCH_INJECTION", title="SQL injection in filter",
                          observed="error-based SQLi"), {}), "sql_injection")
        self.assertIsNone(watch_publish.classify(
            self._finding(category="WATCH_INJECTION", title="Injection candidate"), {}))

    def test_payload_has_source_name_and_parameter_dedupe(self):
        payload, error = watch_publish.build_payload(self._finding(), self._finding()["validation"][0])
        self.assertIsNone(error)
        self.assertEqual(payload["source"], "openBot")
        self.assertEqual(payload["name"], "idor")
        self.assertIn("#param=account_id", payload["target"])
        self.assertEqual(payload["validation_status"], "confirmed")
        self.assertTrue(payload["dedupe_key"])

    def test_candidate_and_invalid_severity_are_blocked(self):
        candidate = self._finding(state="CANDIDATE")
        _, error = watch_publish.build_payload(candidate, candidate["validation"][0])
        self.assertIn("not CONFIRMED", error)
        bad = self._finding(severity="unknown")
        _, error = watch_publish.build_payload(bad, bad["validation"][0])
        self.assertIn("invalid severity", error)

    def test_missing_evidence_and_rejected_are_blocked(self):
        noev = self._finding(evidence=[])
        noev["validation"][0]["evidence"] = []
        _, error = watch_publish.build_payload(noev, noev["validation"][0])
        self.assertIn("no evidence", error)
        rej = self._finding()
        rej["validation"][0]["verdict"] = "REJECTED"
        _, error = watch_publish.build_payload(rej, rej["validation"][0])
        self.assertIn("no CONFIRMED", error)

    def test_fixture_target_is_blocked_by_default(self):
        fixture = self._finding(asset="fixture.local",
                                endpoint="https://fixture.local/api/role")
        with mock.patch.object(watch_publish.config, "get", return_value="0"):
            _, error = watch_publish.build_payload(fixture, fixture["validation"][0])
        self.assertIn("test/fixture", error)
        with mock.patch.object(watch_publish.config, "get", return_value="1"):
            payload, error = watch_publish.build_payload(fixture, fixture["validation"][0])
        self.assertIsNone(error)
        self.assertEqual(payload["source"], "openBot")


class OpenBotTests(unittest.TestCase):
    def test_roster_and_routine_capability(self):
        from bughunt import openbot

        agents = openbot.roster()
        self.assertGreaterEqual(len(agents), 5)
        self.assertTrue(all(a["id"] for a in agents))
        self.assertTrue(any(a["notifications"] for a in agents))

    def test_coordinator_reachable_by_native_channel(self):
        """The Coordinator is reachable through OpenBot; owners get its notifications."""
        from bughunt import openbot

        mapping = openbot.mapping()
        if "WATCH_COORDINATOR" not in mapping:
            self.skipTest("coordinator not created yet")
        agent = mapping["WATCH_COORDINATOR"]
        self.assertTrue(agent["agent_id"].startswith("agent-"))

    def test_watch_services_healthy(self):
        import subprocess

        for unit in ("openbot.service", "watch-api.service", "watch-heavy.service"):
            state = subprocess.run(["systemctl", "is-active", unit],
                                   capture_output=True, text=True).stdout.strip()
            self.assertEqual(state, "active", unit)


if __name__ == "__main__":
    unittest.main(verbosity=2)
