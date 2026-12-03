from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from bughunt import capacity, config, login


class FakeCollection:
    def __init__(self, rows=None):
        self.rows = list(rows or [])
        self.updates = []

    def _match(self, row, query):
        for key, expected in query.items():
            if key.startswith("$"):
                continue
            value = row.get(key)
            if isinstance(expected, dict):
                if "$gte" in expected and (value is None or value < expected["$gte"]):
                    return False
                if "$ne" in expected and value == expected["$ne"]:
                    return False
                if "$exists" in expected and ((key in row) != expected["$exists"]):
                    return False
            elif value != expected:
                return False
        ors = query.get("$or")
        if ors and not any(self._match(row, item) for item in ors):
            return False
        return True

    def find_one(self, query, *args, **kwargs):
        rows = [row for row in self.rows if self._match(row, query)]
        if kwargs.get("sort"):
            rows.sort(key=lambda row: row.get(kwargs["sort"][0][0]), reverse=True)
        return rows[0] if rows else None

    def find(self, query=None, *args, **kwargs):
        return [row for row in self.rows if self._match(row, query or {})]

    def update_one(self, query, update, **kwargs):
        self.updates.append((query, update, kwargs))
        row = self.find_one(query)
        if row and "$set" in update:
            row.update(update["$set"])
        return mock.Mock(modified_count=1 if row else 0)


class FakeDatabase:
    def __init__(self, collections):
        self.collections = collections

    def __getitem__(self, name):
        return self.collections[name]


class LoginLifecycleTests(unittest.TestCase):
    NOW = datetime(2026, 11, 2, 8, 0, tzinfo=timezone.utc)

    def setUp(self):
        self.accounts = FakeCollection([{
            "target": "accounts.digicert.com", "account": "alice",
            "program": "digicert", "username": "alice@example.test",
            "login_url": "https://accounts.digicert.com/login",
            "otp_mode": "none", "max_attempts_per_day": 5,
            "max_attempts_per_15m": 2,
        }])
        self.sessions = FakeCollection([])
        self.locks = FakeCollection([])
        self.attempts = FakeCollection([])
        self.database = FakeDatabase({"login_attempts": self.attempts})
        self.patches = [
            mock.patch.object(login.db, "auth_accounts", return_value=self.accounts),
            mock.patch.object(login.db, "auth_sessions", return_value=self.sessions),
            mock.patch.object(login.db, "auth_login_locks", return_value=self.locks),
            mock.patch.object(login.db, "db", return_value=self.database),
            mock.patch.object(login.auth, "resolve_identity", side_effect=self.resolve),
            mock.patch.object(login.auth, "session_active", return_value=False),
            mock.patch.object(login.db, "resolve_watch_program", return_value="digicert"),
            mock.patch.object(login.db, "utcnow", return_value=self.NOW),
        ]
        for patcher in self.patches:
            patcher.start()

    def tearDown(self):
        for patcher in reversed(self.patches):
            patcher.stop()

    def resolve(self, target, account):
        row = next((item for item in self.accounts.rows if item.get("account") == account), None)
        if not row:
            return None
        return {"program": "digicert", "origin": "accounts.digicert.com",
                "account": account, "doc": row}

    def test_valid_session_is_checked_before_admission(self):
        with mock.patch.object(login.auth, "session_active", return_value=True):
            result = login.admission("accounts.digicert.com", "alice", now=self.NOW)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["code"], "session_already_active")
        self.assertEqual(self.attempts.rows, [])

    def test_duplicate_active_account_is_refused(self):
        self.locks.rows.append({"target": "accounts.digicert.com", "account": "alice",
                                "active_attempt_id": "LA-active"})
        self.attempts.rows.append({"attempt_id": "LA-active", "state": "PAGE_LOADING"})
        result = login.admission("accounts.digicert.com", "alice", now=self.NOW)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["code"], "account_login_active")

    def test_expired_session_can_be_renewed_without_reusing_old_session(self):
        result = login.admission("accounts.digicert.com", "alice", now=self.NOW)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["origin"], "accounts.digicert.com")
        self.assertEqual(self.attempts.rows, [])

    def test_restart_clears_terminal_active_reservation(self):
        self.locks.rows.append({"target": "accounts.digicert.com", "account": "alice",
                                "active_attempt_id": "LA-finished"})
        self.attempts.rows.append({"attempt_id": "LA-finished", "state": "LOGIN_FAILED"})
        result = login.admission("accounts.digicert.com", "alice", now=self.NOW)
        self.assertTrue(result["allowed"])
        self.assertIsNone(self.locks.rows[0].get("active_attempt_id"))

    def test_daily_limit_counts_failed_attempts_and_returns_exact_time(self):
        # Daily caps now require an explicit account pin; the production
        # default is intentionally unlimited. This fixture tests a pinned cap.
        self.accounts.rows[0]['max_attempts_per_day_explicit'] = True
        self.attempts.rows = [{
            "target": "accounts.digicert.com", "account": "alice",
            "state": "LOGIN_FAILED", "created_at": self.NOW - timedelta(hours=23),
        } for _ in range(15)]
        result = login.admission("accounts.digicert.com", "alice", now=self.NOW)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["code"], "daily_limit")
        self.assertEqual(result["next_attempt_at"],
                         (self.NOW + timedelta(hours=1)).replace(tzinfo=None))

    def test_each_account_has_independent_limit(self):
        self.attempts.rows = [{
            "target": "accounts.digicert.com", "account": "alice",
            "state": "LOGIN_FAILED", "created_at": self.NOW - timedelta(hours=1),
        } for _ in range(15)]
        self.accounts.rows.append({**self.accounts.rows[0], "account": "bob"})
        result = login.admission("accounts.digicert.com", "bob", now=self.NOW)
        self.assertTrue(result["allowed"])

    def test_independent_target_origin_is_authorization_error(self):
        with self.assertRaises(login.LoginRefused) as raised:
            login.admission("demo.one.digicert.com", "alice", now=self.NOW)
        self.assertEqual(raised.exception.code, "authorization_error")
        self.assertTrue(raised.exception.permanent)

    def test_retryable_failures_become_permanent_after_threshold(self):
        first = login._failure_policy("browser timeout", {"failure_count": 0})
        second = login._failure_policy("browser timeout", {"failure_count": 1})
        self.assertFalse(first["permanent"])
        self.assertIsNotNone(first["next"])
        self.assertTrue(second["permanent"])
        self.assertIsNone(second["next"])

    def test_missing_native_browser_tools_are_operational_even_after_failures(self):
        policy = login._failure_policy(
            "openbot_browser tools not available in this environment; "
            "cannot drive browser for agent-driven login", {"failure_count": 10})
        self.assertEqual(policy["code"], "browser_unavailable")
        self.assertFalse(policy["permanent"])
        self.assertIsNotNone(policy["next"])

    def test_explicit_operational_holds_do_not_consume_attempts(self):
        with mock.patch.object(config, "get", wraps=config.get):
            self.assertTrue(login._blocked_account(
                "accounts.digicert.com", "tester2", "digicert"))
            self.assertTrue(login._blocked_account(
                "accounts.wien.example", "pouyatotti", "wien"))
        self.assertEqual(self.attempts.rows, [])

    def test_unconfigured_otp_never_defaults_to_gmail(self):
        with mock.patch.object(login, "_account", return_value=self.accounts.rows[0]):
            secret, source = login._secret_for({
                "target": "accounts.digicert.com", "account": "alice"}, "otp")
        self.assertIsNone(secret)
        self.assertIn("otp_unconfigured", source)


class SchedulerIsolationTests(unittest.TestCase):
    def test_blocked_auth_capacity_is_not_execution_usage(self):
        now = datetime(2026, 11, 2, 8, 0, tzinfo=timezone.utc)
        events = FakeCollection([
            {"event_id": "blocked", "task_id": "T-blocked", "program": "digicert",
             "host": "secure.example", "at": now},
            {"event_id": "dell", "task_id": "T-dell", "program": "dell",
             "host": "public.example", "at": now},
        ])
        tasks = FakeCollection([
            {"task_id": "T-blocked", "status": "blocked_auth"},
            {"task_id": "T-dell", "status": "queued"},
        ])
        with mock.patch.object(capacity.db, "capacity_events", return_value=events), \
                mock.patch.object(capacity.db, "tasks", return_value=tasks):
            result = capacity.usage(None, now)
        self.assertEqual(result["tasks"], 1)
        self.assertEqual(result["hosts"], {"public.example": 1})


if __name__ == "__main__":
    unittest.main()
