"""Bounded identity operations; no real browser, credentials or network."""
import threading
import unittest
from concurrent.futures import Future, TimeoutError as FutureTimeout
from types import SimpleNamespace
from unittest import mock

from playwright.sync_api import TimeoutError as PlaywrightTimeout
from bughunt import auth, broker, dell_identity, dell_playwright, login
from tests.test_dell_profile_identity import Page, Items, EXPECTED, ATTEMPT


class IdentityTimeoutTests(unittest.TestCase):
    def inspect(self, page):
        return dell_identity.inspect_profile(page, EXPECTED, ATTEMPT,
                                             lambda: {"stage": "authenticated"})

    def test_navigation_timeout_has_stage_trace_and_keeps_page(self):
        page = Page()
        page.goto = mock.Mock(side_effect=PlaywrightTimeout("Page.goto timed out"))
        result = self.inspect(page)
        self.assertEqual(result["error"]["stage"], "account_settings_navigation")
        self.assertEqual(result["error"]["kind"], "playwright_timeout")
        self.assertIn("TimeoutError", result["error"]["traceback"])
        self.assertTrue(result["context_preserved"])
        self.assertIsNone(page.handler)

    def test_missing_locator_is_not_a_timeout(self):
        page = Page(email=None)
        page.get_by_role = lambda *a, **kw: Items()
        result = self.inspect(page)
        self.assertEqual(result["reason"], "full_account_email_not_observed")
        self.assertNotIn("error", result)
        self.assertEqual(page.clicks, [])

    def test_spa_render_uses_bounded_heading_wait(self):
        page = Page()
        waits = []
        original = page.get_by_role
        def locate(role, **kw):
            if role == "heading" and page.index >= 2:
                return Items([SimpleNamespace(wait_for=lambda **args: waits.append(args))])
            return original(role, **kw)
        page.get_by_role = locate
        self.assertEqual(self.inspect(page)["status"], "verified")
        self.assertTrue(waits)
        self.assertLessEqual(waits[0]["timeout"], 6000)
        self.assertEqual(waits[0]["state"], "visible")

    def test_dell_http_failure_retains_target_status(self):
        page = Page()
        page.goto = mock.Mock(return_value=SimpleNamespace(status=403))
        result = self.inspect(page)
        self.assertEqual(result["http_status"], 403)
        self.assertEqual(result["failing_stage"], "account_settings_navigation")
        self.assertNotIn("error", result)

    def test_visible_exact_email_text_is_strong_proof(self):
        page = Page(email=None)
        page.url = "https://www.dell.com/myaccount/en-us/account-settings/profile"
        node = SimpleNamespace(is_visible=lambda: True, inner_text=lambda **kw: EXPECTED)
        page.locator = lambda selector: Items([SimpleNamespace(get_by_text=lambda pattern: Items([node]))]) if selector.startswith("main") else Items()
        proof = self.inspect(page)
        self.assertEqual(proof["method"], "profile_email_text")
        self.assertTrue(dell_identity.valid_proof(proof, EXPECTED, ATTEMPT))

    def test_duplicate_verify_is_single_flight(self):
        backend = dell_playwright.DellPlaywrightBackend()
        ready, finish = threading.Event(), threading.Event()
        future = Future()
        def result(timeout):
            ready.set()
            self.assertTrue(finish.wait(2))
            return {"ok": False}
        future.result = result
        backend._worker.submit = mock.Mock(return_value=future)
        thread = threading.Thread(target=backend.verify_and_commit, args=("www.dell.com", "totti", ATTEMPT))
        thread.start()
        self.assertTrue(ready.wait(2))
        try:
            duplicate = backend.verify_and_commit("www.dell.com", "totti", ATTEMPT)
            self.assertEqual(duplicate["stage"], "identity_in_progress")
            backend._worker.submit.assert_called_once()
        finally:
            finish.set()
            thread.join(2)

    def test_gateway_deadline_cancels_queued_work(self):
        backend = dell_playwright.DellPlaywrightBackend()
        future = Future()
        future.result = mock.Mock(side_effect=FutureTimeout())
        backend._worker.submit = mock.Mock(return_value=future)
        result = backend.verify_and_commit("www.dell.com", "totti", ATTEMPT)
        self.assertEqual(result["timeout_source"], "worker_queue")
        self.assertTrue(future.cancelled())
        self.assertFalse(result["operation_still_running"])

    def test_worker_deadline_cancels_queue(self):
        worker = dell_playwright._PlaywrightWorker()
        future = Future()
        worker.submit = mock.Mock(return_value=future)
        with self.assertRaises(dell_playwright.WorkerOperationTimeout) as raised:
            worker.call(lambda: None, timeout=0)
        self.assertEqual(raised.exception.source, "worker_queue_timeout")
        self.assertTrue(future.cancelled())

    def test_handler_internal_failure_is_not_dell_502(self):
        backend = mock.Mock()
        backend.verify_and_commit.side_effect = RuntimeError("internal")
        with mock.patch.object(broker, "_playwright_attempt", return_value={"target":"www.dell.com", "account":"totti"}), mock.patch.object(dell_playwright, "backend", return_value=backend), mock.patch("logging.Logger.error"):
            with self.assertRaises(broker.HTTPException) as raised:
                broker.playwright_verify_identity(ATTEMPT)
        self.assertEqual(raised.exception.status_code, 500)
        self.assertEqual(raised.exception.detail["stage"], "broker_identity_handler")

    def test_unresolved_identity_parks_task_without_new_login(self):
        attempt = {"attempt_id": ATTEMPT, "task_id": "T-unit", "state":"IDENTITY_UNCONFIRMED", "test_mode":True}
        with mock.patch.object(login, "get", return_value=attempt), mock.patch.object(login.db, "db"), mock.patch.object(login.db, "tasks") as tasks, mock.patch.object(login.db, "event"), mock.patch.object(login.db, "auth_requests", return_value=SimpleNamespace(find=lambda q:[])), mock.patch.object(login, "show", return_value={}), mock.patch.object(login, "update_state") as update:
            login.mark_identity_unconfirmed(ATTEMPT, "navigation timeout")
            self.assertEqual(tasks.return_value.update_one.call_args.args[1]["$set"]["status"], "needs_review")
            update.assert_not_called()

    def test_otp_retry_refused_during_identity_operation(self):
        backend = mock.Mock()
        backend.identity_operation_status.return_value = {"status":"running"}
        with mock.patch.object(broker, "_playwright_attempt", return_value={"target":"www.dell.com", "account":"totti"}), mock.patch.object(dell_playwright, "backend", return_value=backend):
            with self.assertRaises(broker.HTTPException) as raised:
                broker.playwright_retry_otp(ATTEMPT)
        self.assertEqual(raised.exception.status_code, 409)
        backend.retry_otp.assert_not_called()

    def test_client_timeout_distinguishes_server_operation_lifetime(self):
        with mock.patch.object(auth, "_broker_token", return_value="fake"), mock.patch.object(auth.urllib.request, "urlopen", side_effect=TimeoutError()):
            result = auth.broker_call("/v1/login/playwright/LA-unit/verify-identity", "POST", {})
        self.assertEqual(result["timeout_source"], "http_client")
        self.assertTrue(result["operation_may_still_be_running"])
        self.assertFalse(result["retry_verification"])
        self.assertEqual(result["operation_status_path"], "/v1/login/playwright/LA-unit/identity-operation")
