"""Structured classification for Broker gates and target HTTP responses."""
from __future__ import annotations

import unittest
from unittest import mock

from bughunt import broker, dell_playwright, interactive, login


class BrokerLoginErrorClassificationTests(unittest.TestCase):
    def test_owner_thread_gate_is_not_reported_as_target_denial(self):
        error = broker._authorization_refusal_http_exception(
            interactive.Refused("fresh owner message missing"))
        self.assertEqual(error.status_code, 403)
        self.assertEqual(error.detail["code"], "BROKER_AUTHORIZATION_REFUSED")
        self.assertEqual(error.detail["reason_code"], "owner_thread_agent_gate")
        self.assertNotIn("TARGET_ACCESS_DENIED", str(error.detail))

    def test_internal_cooldown_has_standard_retry_after_without_attempt(self):
        refusal = login.LoginRefused(
            "retry later", retry_after=37, code="login_failure_backoff")
        error = broker._login_refusal_http_exception(refusal)
        self.assertEqual(error.status_code, 429)
        self.assertEqual(error.headers["Retry-After"], "37")
        self.assertEqual(error.detail["code"], "BROKER_COOLDOWN")
        self.assertEqual(error.detail["reason_code"], "login_failure_backoff")

    def test_login_start_stops_before_creating_attempt_on_internal_cooldown(self):
        identity = {"origin": "www.dell.com", "account": "fixture",
                    "requested_target": "www.dell.com", "program": "fixture",
                    "doc": {"login_backend": "playwright_dell"}}
        with mock.patch.object(login, "_identity", return_value=identity), \
                mock.patch.object(login.testmode, "is_test_target", return_value=False), \
                mock.patch.object(login, "admission", return_value={
                    "allowed": False, "code": "login_failure_backoff",
                    "reason": "internal cooldown", "retry_after": 62,
                    "permanent": False}), \
                mock.patch.object(login.tasks, "create") as create_task, \
                mock.patch.object(login.db, "db") as get_db:
            with self.assertRaises(login.LoginRefused) as caught:
                login.start(target="www.dell.com", account="fixture", approved=True)
        self.assertEqual(caught.exception.code, "login_failure_backoff")
        create_task.assert_not_called()
        get_db.assert_not_called()

    def test_target_403_stays_target_classified(self):
        refusal = login.LoginRefused(
            "Dell denied the request", code="target_access_denied",
            http_status=403, evidence={
                "source": "playwright_main_frame_navigation", "status": 403,
                "navigation_stage": "login_initial_navigation",
                "final_url": "https://www.dell.com/myaccount/en-us",
                "challenge_classification": "http_403_unclassified",
                "response_headers": {"content-type": "text/html",
                                     "set-cookie": "session=must-not-pass"},
                "redirect_chain": [{"status": 302,
                                    "url": "https://www.dell.com/start",
                                    "body": "must-not-pass"}],
                "body": "must not pass through",
            })
        error = broker._login_refusal_http_exception(refusal)
        self.assertEqual(error.status_code, 403)
        self.assertEqual(error.detail["code"], "TARGET_ACCESS_DENIED")
        self.assertNotIn("body", error.detail["target"])
        self.assertNotIn("set-cookie", error.detail["target"]["response_headers"])
        self.assertNotIn("body", error.detail["target"]["redirect_chain"][0])

    def test_target_429_preserves_retry_after_as_target_evidence(self):
        refusal = login.LoginRefused(
            "Dell rate limited the request", code="target_rate_limited",
            http_status=429, evidence={
                "status": 429, "retry_after_seconds": 82,
                "source": "playwright_main_frame_navigation",
            })
        error = broker._login_refusal_http_exception(refusal)
        self.assertEqual(error.status_code, 429)
        self.assertEqual(error.headers["Retry-After"], "82")
        self.assertEqual(error.detail["code"], "TARGET_ACCESS_DENIED")
        self.assertEqual(error.detail["target"]["retry_after_seconds"], 82)

    def test_browser_classifier_records_markers_without_response_body(self):
        self.assertEqual(
            dell_playwright._challenge_classification(
                403, {"x-akamai-request-id": "trace-id"}, ""),
            "akamai_marker_observed")
        self.assertEqual(
            dell_playwright._challenge_classification(
                403, {"content-type": "text/html"}, "Access Denied"),
            "access_denied_marker_observed")
        headers = dell_playwright._safe_response_headers({
            "content-type": "text/html", "retry-after": "30",
            "set-cookie": "session=secret", "authorization": "bearer secret",
        }, "https://www.dell.com/myaccount/en-us")
        self.assertEqual(headers, {"content-type": "text/html", "retry-after": "30"})


if __name__ == "__main__":
    unittest.main()
