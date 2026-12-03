"""Checkpoint contracts; no real browser, login, network or production Vault."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography.fernet import Fernet
from bughunt import dell_recovery as recovery, dell_playwright, tasks, db, coverage, cli, login


class RecoveryCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.patchers = [mock.patch.object(recovery.vault, "VAULT", self.root),
                         mock.patch.object(recovery.vault, "_key", return_value=Fernet.generate_key())]
        for patch in self.patchers:
            patch.start(); self.addCleanup(patch.stop)
        self.account = {"target": "www.dell.com", "account": "totti", "username": "test@example.test",
                        "login_backend": "playwright_dell"}
        self.attempt = {"attempt_id": "LA-unit-recovery", "backend": "playwright_dell",
                        "target": "www.dell.com", "account": "totti", "state": "IDENTITY_UNCONFIRMED",
                        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=20)}
        self.state = {"cookies": [{"name": "session", "value": "FAKE_COOKIE_SECRET"}],
                      "origins": [], recovery.STORAGE_KEY: {"https://www.dell.com": {"key": "FAKE_STORAGE_SECRET"}}}
        self.url = "https://www.dell.com/myaccount/en-us/overview"

    def save(self): return recovery.save(self.attempt, self.account, self.state, self.url)

    def test_encrypted_fsynced_roundtrip_is_quarantined_not_a_session(self):
        result = self.save()
        self.assertTrue(result["roundtrip_verified"])
        self.assertFalse(result["identity_verified"])
        self.assertFalse(result["session_committed"])
        self.assertFalse(result["authenticated_recovery_verified"])
        path = next(self.root.glob("*.enc"))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"FAKE_COOKIE_SECRET", path.read_bytes())
        self.assertNotIn("FAKE_COOKIE_SECRET", json.dumps(result))
        self.assertEqual(recovery.load(self.attempt, self.account)["storage_state"], self.state)

    def test_missing_checkpoint_refuses_recovery(self):
        with self.assertRaisesRegex(recovery.RecoveryRefused, "checkpoint_missing"):
            recovery.load(self.attempt, self.account)

    def test_changed_identity_refuses_existing_checkpoint(self):
        self.save()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "binding_mismatch"):
            recovery.load(self.attempt, {**self.account, "username": "someoneelse@example.test"})

    def test_checkpoint_covers_later_review_inside_fixed_attempt_bound(self):
        self.attempt['created_at'] = datetime.now(timezone.utc)-timedelta(minutes=5)
        self.save()
        later = {**self.attempt, 'expires_at':self.attempt['created_at']+timedelta(minutes=120)}
        record = recovery.load(later, self.account)
        self.assertEqual(datetime.fromisoformat(record['expires_at']), later['expires_at'])

    def test_attempt_extension_cannot_bypass_absolute_checkpoint_expiry(self):
        self.attempt['created_at'] = datetime.now(timezone.utc)-timedelta(minutes=121)
        with self.assertRaisesRegex(recovery.RecoveryRefused, 'expired'):
            self.save()

    def test_another_attempt_cannot_use_checkpoint(self):
        self.save()
        with self.assertRaisesRegex(recovery.RecoveryRefused, "checkpoint_missing"):
            recovery.load({**self.attempt, "attempt_id": "LA-other"}, self.account)

    def test_another_account_is_refused(self):
        with self.assertRaisesRegex(recovery.RecoveryRefused, "account_mismatch"):
            recovery.save(self.attempt, {**self.account, "account": "other"}, self.state, self.url)

    def test_changed_backend_is_refused(self):
        with self.assertRaisesRegex(recovery.RecoveryRefused, "backend_mismatch"):
            recovery.save(self.attempt, {**self.account, "login_backend": "openbot"}, self.state, self.url)

    def test_expired_attempt_cannot_load_checkpoint(self):
        self.save()
        expired = {**self.attempt, "expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)}
        with self.assertRaisesRegex(recovery.RecoveryRefused, "expired"):
            recovery.load(expired, self.account)

    def test_terminal_attempt_is_not_silently_reopened(self):
        for state in ("LOGIN_FAILED", "AUTHENTICATED"):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "unfinished_attempt"):
                recovery.save({**self.attempt, "state": state}, self.account, self.state, self.url)

    def test_cookie_count_is_not_an_authentication_verdict(self):
        result = self.save()
        self.assertEqual(result["cookie_count"], 1)
        self.assertFalse(result["authenticated_recovery_verified"])

    def test_no_guessed_login_or_off_domain_recovery_url(self):
        for url in ["https://www.dell.com/di/login", "https://evil.example/profile"]:
            with self.assertRaisesRegex(recovery.RecoveryRefused, "account_page"):
                recovery.save(self.attempt, self.account, self.state, url)

    def test_capture_explicitly_keeps_indexeddb_and_session_storage(self):
        page = mock.Mock()
        page.is_closed.return_value = False
        page.url = self.url
        page.evaluate.return_value = {"origin": "https://www.dell.com", "values": {"key": "value"}}
        ctx = mock.Mock(pages=[page])
        ctx.storage_state.return_value = {"cookies": [], "origins": [{"indexedDB": ["snapshot"]}]}
        result = recovery.capture(ctx)
        ctx.storage_state.assert_called_once_with(indexed_db=True)
        self.assertIn("https://www.dell.com", result[recovery.STORAGE_KEY])
        self.assertEqual(result["origins"][0]["indexedDB"], ["snapshot"])

    def test_restore_session_storage_does_not_inject_other_origins(self):
        ctx = mock.Mock()
        recovery.restore_session_storage(ctx, {"https://evil.example": {"a": "b"},
                                               "https://www.dell.com": {"a": "b"}})
        script = ctx.add_init_script.call_args.args[0]
        self.assertNotIn("evil.example", script)
        self.assertIn("JSON.parse", script)

    def test_launch_filters_private_state_extension_before_playwright(self):
        backend = dell_playwright.DellPlaywrightBackend()
        ctx = mock.Mock(pages=[mock.Mock()])
        browser = mock.Mock()
        browser.new_context.return_value = ctx
        with mock.patch.object(backend._worker, "start"), \
             mock.patch.object(backend, "_profile_dir", return_value=self.root), \
             mock.patch.object(backend, "_chromium", return_value=None), \
             mock.patch.object(backend, "_shared_browser", return_value=browser):
            backend._launch(self.account, self.state)
        passed = browser.new_context.call_args.kwargs["storage_state"]
        self.assertNotIn(recovery.STORAGE_KEY, passed)
        self.assertEqual(passed["cookies"], self.state["cookies"])
        ctx.add_init_script.assert_called_once()

    def test_live_context_is_reused_without_launch_or_state_replacement(self):
        backend = dell_playwright.DellPlaywrightBackend()
        key = backend._key("www.dell.com", "totti")
        backend._contexts[key] = object()
        backend._pages[key] = mock.Mock(is_closed=lambda: False)
        backend._meta[key] = {"attempt_id": self.attempt["attempt_id"]}
        with mock.patch.object(backend, "_account", return_value=self.account), \
             mock.patch.object(backend, "_launch") as launch:
            result = backend._recover("www.dell.com", "totti", self.attempt["attempt_id"])
            self.assertTrue(result["original_context_reused"])
            self.assertFalse(result["identity_verified"])
            launch.assert_not_called()

    def test_live_context_cannot_be_attributed_to_another_attempt(self):
        backend = dell_playwright.DellPlaywrightBackend()
        key = backend._key("www.dell.com", "totti")
        backend._contexts[key] = object()
        backend._pages[key] = mock.Mock(is_closed=lambda: False)
        backend._meta[key] = {"attempt_id": "LA-other"}
        with mock.patch.object(backend, "_account", return_value=self.account):
            with self.assertRaisesRegex(recovery.RecoveryRefused, "binding_missing"):
                backend._recover("www.dell.com", "totti", self.attempt["attempt_id"])

    def test_inactive_runtime_never_attempts_checkpoint_or_recovery_post(self):
        for action in ("playwright-checkpoint", "playwright-recover"):
            with mock.patch.object(cli.auth, "broker_call", return_value={"status": "ok"}) as call, \
                 mock.patch.object(cli, "_print") as output:
                cli.cmd_login(SimpleNamespace(action=action, attempt_id=self.attempt["attempt_id"]))
                call.assert_called_once_with("/health", timeout=15)
                self.assertFalse(output.call_args.args[0]["restart_safe"])

    def test_auth_review_does_not_close_the_live_attempt(self):
        doc = {"task_id": "T-unit-review", "category": "AUTH_LOGIN", "status": "needs_review"}
        collection = mock.Mock()
        collection.find_one.return_value = doc
        collection.find_one_and_update.return_value = doc
        attempts = mock.Mock()
        with mock.patch.object(db, "tasks", return_value=collection), \
             mock.patch.object(db, "db", return_value={"login_attempts": attempts}), \
             mock.patch.object(db, "event"), \
             mock.patch.object(coverage, "audit_evidence", return_value={"tested_with_evidence": False, "files": 0}):
            result = tasks.complete(doc["task_id"], status="needs_review", summary="identity verification pending")
        self.assertEqual(result["status"], "needs_review")
        attempts.update_one.assert_not_called()
        attempts.find_one.assert_not_called()

    def test_lifecycle_sweeper_does_not_treat_review_as_terminal(self):
        attempts = mock.Mock()
        attempts.find.return_value = [{**self.attempt, "task_id": "T-unit-review"}]
        with mock.patch.object(db, "db", return_value={"login_attempts": attempts}), \
             mock.patch.object(tasks, "get", return_value={"status": "needs_review"}), \
             mock.patch.object(login, "_release_account") as release:
            self.assertEqual(login._close_finished_attempts(), 0)
        attempts.update_one.assert_not_called()
        release.assert_not_called()

    def test_expired_or_review_work_is_not_a_permanent_credential_failure(self):
        for reason in ["timeout at state IDENTITY_UNCONFIRMED", "human interaction wait expired (CAPTCHA/OTP)",
                       "task closed without a committed session", "identity_navigation_not_active"]:
            policy = login._failure_policy(reason, {"failure_count": 99})
            self.assertFalse(policy["permanent"])
            self.assertEqual(policy["code"], "operation_incomplete")

    def test_operational_close_does_not_consume_credential_failure_count(self):
        collection = mock.Mock()
        collection.find_one.return_value = {"failure_count": 1, "operational_failure_count": 3}
        with mock.patch.object(db, "auth_login_locks", return_value=collection):
            login._release_account(self.attempt, "timeout at state IDENTITY_UNCONFIRMED")
        update = collection.update_one.call_args.args[1]["$set"]
        self.assertEqual(update["failure_count"], 1)
        self.assertEqual(update["operational_failure_count"], 4)
        self.assertFalse(update["permanent"])


if __name__ == "__main__": unittest.main()
