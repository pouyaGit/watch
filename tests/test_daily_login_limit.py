#!/usr/bin/env python3
"""Boundary tests for the 15/day login quota and pre-credential exclusions.

Uses the same in-memory fake collections as test_session_lifecycle, so no real
account, credential or browser is touched.
"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from bughunt import config, login


class FakeCollection:
    def __init__(self, rows=None):
        self.rows = list(rows or [])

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
        row = self.find_one(query)
        if row and "$set" in update:
            row.update(update["$set"])
        return mock.Mock(modified_count=1 if row else 0)

    def update_many(self, query, update, **kwargs):
        rows = self.find(query)
        for row in rows:
            row.update(update.get("$set", {}))
        return mock.Mock(modified_count=len(rows))

    def count_documents(self, query):
        return len(self.find(query))


class FakeDatabase:
    def __init__(self, collections):
        self.collections = collections

    def __getitem__(self, name):
        return self.collections.setdefault(name, FakeCollection())


class DailyLimitTests(unittest.TestCase):
    NOW = datetime(2026, 11, 2, 8, 0, tzinfo=timezone.utc)

    def setUp(self):
        self.accounts = FakeCollection([{
            "target": "accounts.example.test", "account": "alice",
            "program": "digicert", "username": "alice@example.test",
            "login_url": "https://accounts.example.test/login",
            "otp_mode": "none", "max_attempts_per_day": 5,
            "max_attempts_per_15m": 2,
        }])
        self.sessions = FakeCollection([])
        self.locks = FakeCollection([])
        self.attempts = FakeCollection([])
        self.database = FakeDatabase({"login_attempts": self.attempts,
                                      "login_secret_events": FakeCollection()})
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
        row = next((item for item in self.accounts.rows
                    if item.get("account") == account), None)
        if not row:
            return None
        return {"program": "digicert", "origin": "accounts.example.test",
                "account": account, "doc": row}

    def add_attempts(self, count: int, *, consumed=True, state="LOGIN_FAILED",
                     error="password rejected", account="alice"):
        self.attempts.rows.extend([{
            "target": "accounts.example.test", "account": account,
            "attempt_id": f"LA-{account}-{index}",
            "state": state, "quota_consumed": consumed,
            "last_error": error,
            "created_at": self.NOW - timedelta(hours=1),
        } for index in range(count)])

    def test_legacy_five_is_effective_fifteen(self):
        self.assertEqual(login._daily_limit(self.accounts.rows[0]), 15)

    def test_explicit_five_override_is_preserved(self):
        row = {**self.accounts.rows[0], "max_attempts_per_day": 5,
               "max_attempts_per_day_explicit": True}
        self.assertEqual(login._daily_limit(row), 5)

    def test_boundary_five_and_six_are_allowed(self):
        for count in (4, 5, 6):
            self.attempts.rows = []
            self.add_attempts(count)
            result = login.admission("accounts.example.test", "alice",
                                     now=self.NOW)
            self.assertTrue(result["allowed"], (count, result))
            self.assertEqual(result["quota"]["daily_used"], count)

    def test_boundary_fifteen_denied_and_sixteen_denied(self):
        for count in (15, 16):
            self.attempts.rows = []
            self.add_attempts(count)
            result = login.admission("accounts.example.test", "alice",
                                     now=self.NOW)
            self.assertFalse(result["allowed"], (count, result))
            self.assertEqual(result["code"], "daily_limit")
            self.assertEqual(result["quota"]["daily_used"], count)
            self.assertEqual(result["quota"]["daily_limit"], 15)

    def test_pre_credential_failures_do_not_consume_quota(self):
        errors = ("BLOCKED_ACCESS: HTTP 403", "browser_launch_failed",
                  "login_flow_mismatch", "email_submit_failed",
                  "unknown_page_state")
        for index, error in enumerate(errors * 4):
            self.attempts.rows.append({
                "target": "accounts.example.test", "account": "alice",
                "attempt_id": f"LA-excluded-{index}", "state": "LOGIN_FAILED",
                "quota_consumed": False, "last_error": error,
                "created_at": self.NOW - timedelta(minutes=30),
            })
        result = login.admission("accounts.example.test", "alice", now=self.NOW)
        self.assertTrue(result["allowed"], result)
        self.assertEqual(result["quota"]["daily_used"], 0)
        self.assertEqual(result["quota"]["excluded_pre_credential"], 20)

    def test_mfa_and_account_lock_are_separate(self):
        self.locks.rows.append({
            "target": "accounts.example.test", "account": "alice",
            "active_attempt_id": None, "state": "COOLDOWN",
            "next_attempt_at": self.NOW + timedelta(minutes=20),
            "lock_code": "login_failure_backoff",
            "last_reason": "otp failed", "permanent": False,
        })
        result = login.admission("accounts.example.test", "alice", now=self.NOW)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["code"], "login_failure_backoff")
        self.assertEqual(result["quota"]["daily_used"], 0)

        self.locks.rows[0].update({"permanent": True, "state": "BLOCKED",
                                   "next_attempt_at": None,
                                   "lock_code": "repeated_login_failure"})
        result = login.admission("accounts.example.test", "alice", now=self.NOW)
        self.assertFalse(result["allowed"])
        self.assertTrue(result["permanent"])

    def test_limit_is_per_account(self):
        self.add_attempts(15, account="alice")
        self.accounts.rows.append({**self.accounts.rows[0], "account": "bob"})
        result = login.admission("accounts.example.test", "bob", now=self.NOW)
        self.assertTrue(result["allowed"], result)
        self.assertEqual(result["quota"]["daily_used"], 0)

    def test_reset_at_is_oldest_counted_attempt_plus_24h(self):
        self.add_attempts(15)
        result = login.admission("accounts.example.test", "alice", now=self.NOW)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["quota"]["reset_at"],
                         (self.NOW + timedelta(hours=23)).replace(
                             tzinfo=None).isoformat())

    def test_quota_snapshot_reports_used_remaining_and_reset(self):
        self.add_attempts(6)
        snapshot = login._quota_snapshot("accounts.example.test", "alice",
                                         now=self.NOW)
        self.assertEqual(snapshot["daily_limit"], 15)
        self.assertEqual(snapshot["daily_used"], 6)
        self.assertEqual(snapshot["daily_remaining"], 9)
        self.assertIsNotNone(snapshot["reset_at"])
        self.assertEqual(snapshot["window_hours"], 24)

    def test_legacy_row_inference(self):
        self.assertTrue(login._attempt_consumes_quota(
            {"state": "LOGIN_FAILED", "last_error": "password rejected"}))
        self.assertFalse(login._attempt_consumes_quota(
            {"state": "LOGIN_FAILED", "last_error": "BLOCKED_ACCESS: HTTP 403"}))
        self.assertFalse(login._attempt_consumes_quota(
            {"state": "PAGE_LOADING", "quota_consumed": False}))
        self.assertTrue(login._attempt_consumes_quota(
            {"state": "OTP_REQUIRED", "secret_events": 1}))


if __name__ == "__main__":
    unittest.main()
