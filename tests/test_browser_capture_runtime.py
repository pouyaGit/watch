"""Offline Browser Capture runtime, admission and evidence failure checks."""
from __future__ import annotations

import json
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from bughunt import browser_capture


class BrowserCaptureRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.reports = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(mock.patch.object(browser_capture.config, "REPORTS", self.reports))
        self.stack.enter_context(mock.patch.object(browser_capture.auth, "host_in_program_scope", return_value=True))
        self.cooldown = self.stack.enter_context(mock.patch.object(
            browser_capture.coverage, "host_blocked", return_value=None))
        self.memory = self.stack.enter_context(mock.patch.object(
            browser_capture, "_mem_available_kib", return_value=6_000_000))
        self.guard = self.stack.enter_context(mock.patch.object(
            browser_capture.db, "get_state", return_value={
                "at": datetime.now(timezone.utc), "dispatch_ceiling": 2,
                "mem_available_kib": 6_000_000}))
        self.stack.enter_context(mock.patch.object(browser_capture, "CHROMIUM", ""))
        self.upsert = self.stack.enter_context(mock.patch.object(browser_capture.intel, "upsert"))
        self.factory = self.stack.enter_context(mock.patch("playwright.sync_api.sync_playwright"))
        self.playwright = self.factory.return_value.__enter__.return_value
        self.playwright.chromium.executable_path = (
            "/var/lib/openbot/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome")
        self.browser = self.playwright.chromium.launch.return_value
        self.context = self.browser.new_context.return_value
        self.page = self.context.new_page.return_value
        self.page.title.return_value = "Fixture"
        self.page.evaluate.return_value = "Fixture response"
        self.responses = []
        self.main_response = mock.Mock(
            status=200, url="https://fixture.test/",
            headers={"content-type": "text/html"},
            text=mock.Mock(return_value="<html>Fixture response</html>"))
        self.page.goto.side_effect = self._navigate

    def _navigate(self, *_args, **_kwargs):
        callback = self.context.on.call_args.args[1]
        for response in self.responses:
            callback(response)
        return self.main_response

    def _api_response(self, body='{"filters": "all"}', response='{"total": 2}'):
        return mock.Mock(
            request=mock.Mock(resource_type="fetch", method="POST", post_data=body,
                              headers={"content-type": "application/json"}),
            url="https://fixture.test/api/search", status=200,
            headers={"content-type": "application/json"},
            body=mock.Mock(return_value=response.encode()))

    def capture(self, **kwargs):
        return browser_capture.capture(
            "fixture", "fixture.test", "https://fixture.test/", wait_ms=0,
            capture_id="runtime-fixture", **kwargs)

    def test_http_budget_includes_document_and_script_not_only_api_captures(self):
        routes = [mock.Mock(request=mock.Mock(resource_type=kind, url="https://fixture.test/resource"))
                  for kind in ("document", "script", "fetch", "image", "fetch")]
        def navigate(*args, **kwargs):
            admit = self.context.route.call_args.args[1]
            for route in routes:
                admit(route)
            return self._navigate(*args, **kwargs)
        self.page.goto.side_effect = navigate
        result = self.capture(max_requests=2)
        self.assertEqual(result["network_requests_admitted"], 2)
        self.assertTrue(result["budget_exhausted"])
        self.assertEqual(result["http_request_budget"], 2)
        for route in routes[:2]:
            route.continue_.assert_called_once_with()
        for route in routes[2:]:
            route.abort.assert_called_once_with()
        self.page.route.assert_not_called()  # Context routing also covers popups.

    def test_empty_http_budget_refuses_before_browser_launch(self):
        result = self.capture(max_requests=0)
        self.assertEqual(result["result"], "NOT_SENT")
        self.assertEqual(result["network_requests_admitted"], 0)
        self.factory.assert_not_called()

    def test_matching_full_browser_uses_callers_cache_and_private_evidence(self):
        result = self.capture()
        self.assertTrue(result["ok"])
        self.assertEqual(self.playwright.chromium.launch.call_args.kwargs["executable_path"],
                         self.playwright.chromium.executable_path)
        evidence = Path(result["evidence_path"])
        self.assertEqual(stat.S_IMODE(evidence.stat().st_mode), 0o640)
        self.assertEqual(json.loads(evidence.read_text())["capture_id"], "runtime-fixture")
        self.context.close.assert_called_once_with()
        self.browser.close.assert_called_once_with()

    def test_explicit_browser_override_is_preserved(self):
        with mock.patch.object(browser_capture, "CHROMIUM", "/installed/chrome"):
            self.assertTrue(self.capture()["ok"])
        self.assertEqual(self.playwright.chromium.launch.call_args.kwargs["executable_path"],
                         "/installed/chrome")

    def test_active_host_cooldown_stops_before_guard_file_or_driver(self):
        self.cooldown.return_value = {"outcome": "waf_block"}
        result = self.capture()
        self.assertEqual(result["result"], "NOT_SENT")
        self.assertEqual(result["reason"], "active_host_cooldown")
        self.assertEqual(result["request_count"], 0)
        self.guard.assert_not_called()
        self.factory.assert_not_called()
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_cooldown_read_failure_does_not_admit_browser(self):
        self.cooldown.side_effect = RuntimeError("cooldown unavailable")
        result = self.capture()
        self.assertEqual(result["result"], "NOT_SENT")
        self.assertEqual(result["reason"], "host_cooldown_unavailable")
        self.factory.assert_not_called()

    def test_guard_throttle_stops_before_evidence_or_driver(self):
        self.guard.return_value["dispatch_ceiling"] = 1
        result = self.capture()
        self.assertEqual(result["result"], "RESOURCE_GUARD")
        self.assertEqual(result["dispatch_ceiling"], 1)
        self.factory.assert_not_called()
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_cgroup_warning_stops_even_with_inconsistent_stored_ceiling(self):
        self.guard.return_value["openbot_memory_current"] = 5 * 1024**3
        result = self.capture()
        self.assertEqual(result["result"], "RESOURCE_GUARD")
        self.assertEqual(result["dispatch_ceiling"], 1)
        self.factory.assert_not_called()

    def test_missing_stale_or_unreadable_guard_cannot_admit_browser(self):
        for sample in ({}, {"at": datetime.now(timezone.utc) - timedelta(minutes=11),
                            "dispatch_ceiling": 2},
                       {"at": "invalid", "dispatch_ceiling": 2}, None):
            with self.subTest(sample=sample):
                self.guard.return_value = sample
                self.assertEqual(self.capture()["result"], "RESOURCE_GUARD")
        self.guard.side_effect = RuntimeError("telemetry unavailable")
        self.assertEqual(self.capture()["result"], "RESOURCE_GUARD")
        self.factory.assert_not_called()

    def test_low_local_memory_cannot_use_previous_healthy_sample(self):
        self.memory.return_value = 1_540_000
        self.assertEqual(self.capture()["result"], "RESOURCE_GUARD")
        self.factory.assert_not_called()

    def test_evidence_directory_denial_returns_tool_error_before_driver(self):
        with mock.patch.object(Path, "mkdir", side_effect=PermissionError("fixture denied")):
            result = self.capture()
        self.assertEqual(result["result"], "TOOL_ERROR")
        self.assertIn("evidence_unavailable", result["error"])
        self.assertIsNone(result["evidence_path"])
        self.assertEqual(result["request_count"], 0)
        self.factory.assert_not_called()
        self.upsert.assert_not_called()

    def test_evidence_file_denial_returns_before_driver(self):
        with mock.patch.object(browser_capture.os, "open", side_effect=PermissionError("fixture denied")):
            result = self.capture()
        self.assertEqual(result["result"], "TOOL_ERROR")
        self.factory.assert_not_called()
        self.upsert.assert_not_called()

    def test_existing_capture_is_preserved_and_does_not_launch(self):
        path = self.reports / "evidence" / "browser" / "runtime-fixture.json"
        path.parent.mkdir(parents=True)
        path.write_text("previous evidence")
        self.assertEqual(self.capture()["result"], "TOOL_ERROR")
        self.assertEqual(path.read_text(), "previous evidence")
        self.factory.assert_not_called()

    def test_late_evidence_write_failure_cannot_promote_captured_intel(self):
        self.responses = [self._api_response()]
        with mock.patch.object(Path, "write_text", side_effect=OSError("fixture disk full")):
            result = self.capture()
        self.assertEqual(result["result"], "TOOL_ERROR")
        self.assertEqual(result["request_count"], 1)
        self.assertIsNone(result["evidence_path"])
        self.upsert.assert_not_called()

    def test_request_metadata_attached_with_durable_evidence_and_oracle_preserved(self):
        self.responses = [self._api_response(),
                          self._api_response('{"filters": "other"}', '{"total": 3}')]
        with mock.patch.object(browser_capture.intel, "attach_request_metadata",
                               wraps=browser_capture.intel.attach_request_metadata) as attach:
            result = self.capture()
        self.assertTrue(result["ok"])
        attach.assert_called_once()
        self.assertEqual(attach.call_args.kwargs["body"], '{"filters": "all"}')
        self.assertEqual(attach.call_args.kwargs["request_content_type"], "application/json")
        self.assertEqual(attach.call_args.kwargs["request_evidence"], [result["evidence_path"]])
        self.assertEqual(attach.call_args.kwargs["response_evidence"], [result["evidence_path"]])
        record = self.upsert.call_args.args[0]
        self.assertTrue(record["semantic_oracle"])
        self.assertEqual(record["request_body_template"], '{"filters": "all"}')
        self.assertEqual(record["request_body_schema"], {"type": "object", "keys": ["filters"]})

    def test_form_inputs_reach_observed_body_parameters_and_metadata(self):
        response = self._api_response('url=https%3A%2F%2Fpublic.example.test%2F&format=json')
        response.request.headers = {"content-type": "application/x-www-form-urlencoded"}
        self.responses = [response]
        self.assertTrue(self.capture()["ok"])
        record = self.upsert.call_args.args[0]
        self.assertEqual(record["observed_body_parameters"], ["url", "format"])
        self.assertEqual(record["request_content_type"], "application/x-www-form-urlencoded")
        self.assertEqual(record["request_body_schema"], {"type": "form", "keys": ["url", "format"]})

    def test_http_200_imperva_stub_is_not_promoted_or_treated_as_processing(self):
        self.responses = [self._api_response(
            '{"url": "https://public.example.test/"}',
            '<html>Incapsula incident ID: 123 Request unsuccessful. Incapsula</html>')]
        with mock.patch.object(browser_capture.intel, "attach_request_metadata") as attach:
            result = self.capture()
        self.assertFalse(result["ok"])
        self.assertEqual(result["result"], "BLOCKED_WAF")
        self.assertEqual(result["blocking"]["vendor"], "imperva")
        self.assertEqual(result["api_paths"], [])
        self.upsert.assert_not_called()
        attach.assert_not_called()
        self.page.wait_for_timeout.assert_not_called()
        route = mock.Mock(request=mock.Mock(resource_type="fetch", url="https://fixture.test/api/search"))
        self.context.route.call_args.args[1](route)
        route.abort.assert_called_once_with()
        evidence = json.loads(Path(result["evidence_path"]).read_text())
        self.assertEqual(evidence["captures"][0]["status"], 200)
        self.assertEqual(evidence["captures"][0]["diagnosis"]["kind"], "BLOCKED_WAF")

    def test_header_challenge_and_auth_denial_are_preserved_without_promotion(self):
        cases = [(200, {"content-type": "application/json", "cf-mitigated": "challenge"},
                  "{}", "BLOCKED_WAF"),
                 (401, {"content-type": "application/json"},
                  '{"error": "unauthorized"}', "AUTH_DENIED")]
        for index, (status, headers, body, expected) in enumerate(cases):
            with self.subTest(expected=expected):
                response = self._api_response(response=body)
                response.status, response.headers = status, headers
                self.responses = [response]
                result = browser_capture.capture(
                    "fixture", "fixture.test", "https://fixture.test/", wait_ms=0,
                    capture_id=f"blocked-{index}")
                self.assertEqual(result["result"], expected)
                self.assertEqual(result["api_paths"], [])
        self.upsert.assert_not_called()

    def test_optional_auth_failure_does_not_hide_public_api_behavior(self):
        denied = self._api_response(response='{"error":"unauthorized"}')
        denied.status, denied.url = 401, "https://fixture.test/api/me"
        self.responses = [denied, self._api_response()]
        result = self.capture()
        self.assertEqual(result["result"], "OBSERVED")
        self.assertEqual(len(result["api_paths"]), 1)
        self.upsert.assert_called_once()
        self.assertEqual(self.upsert.call_args.args[0]["observed_status"], 200)

    def test_main_document_imperva_and_access_denial_stop_without_api_captures(self):
        cases = [(200, "<html>Incapsula incident ID: 123</html>", "BLOCKED_WAF"),
                 (403, "<html>Forbidden</html>", "ACCESS_DENIED_UNCLASSIFIED")]
        for index, (status, body, expected) in enumerate(cases):
            with self.subTest(expected=expected):
                self.main_response.status = status
                self.main_response.text.return_value = body
                result = browser_capture.capture(
                    "fixture", "fixture.test", "https://fixture.test/", wait_ms=0,
                    capture_id=f"main-blocked-{index}")
                self.assertFalse(result["ok"])
                self.assertEqual(result["result"], expected)
                self.assertEqual(result["request_count"], 0)
                self.assertEqual(result["api_paths"], [])
                evidence = json.loads(Path(result["evidence_path"]).read_text())
                self.assertEqual(evidence["captures"], [])
                self.assertEqual(evidence["main_response"]["status"], status)
                self.assertEqual(evidence["main_response"]["diagnosis"]["kind"], expected)
        self.page.wait_for_timeout.assert_not_called()
        self.upsert.assert_not_called()

    def test_main_document_classifier_text_and_saved_headers_are_bounded(self):
        self.main_response.text.return_value = "Fixture text " * 11000
        self.main_response.headers["set-cookie"] = "fixture-secret"
        with mock.patch.object(browser_capture.http_policy, "classify",
                               wraps=browser_capture.http_policy.classify) as classify:
            result = self.capture()
        self.assertTrue(result["ok"])
        self.assertEqual(len(classify.call_args.args[2]), 120000)
        evidence = json.loads(Path(result["evidence_path"]).read_text())
        self.assertNotIn("set-cookie", evidence["main_response"]["response_headers"])
        self.assertLessEqual(len(evidence["main_response"]["excerpt"]), 500)

    def _seed_session(self, *, vault_state=None, active=True, program="fixture",
                      doc=None):
        self.stack.enter_context(mock.patch.object(
            browser_capture.auth, "resolve_identity",
            return_value={"program": program, "origin": "fixture.test",
                          "account": "pw-alpha", "doc": {}}))
        self.stack.enter_context(mock.patch.object(
            browser_capture.auth, "session_active", return_value=active))
        self.stack.enter_context(mock.patch(
            "bughunt.guard.enabled", return_value=True))
        sessions = mock.Mock()
        # Production calls db.auth_sessions().find_one(...).
        sessions.return_value.find_one.return_value = doc if doc is not None else {
            "target": "fixture.test", "account": "pw-alpha",
            "session_id": "fixture.test-pw-alpha", "status": "active",
            "source": "playwright_dell", "identity_verified": True,
            "storage_state_handle": "fixture.test-pw-alpha"}
        self.stack.enter_context(mock.patch.object(
            browser_capture.db, "auth_sessions", sessions))
        self.vault_state = {
            "cookies": [{"name": "fixture", "value": "opaque-session-value"}],
            "origins": {"https://fixture.test": []},
            "_broker_session_storage": {"https://fixture.test": {"k": "v"}},
        } if vault_state is None else vault_state
        # bughunt.vault/dell_recovery import heavy optional dependencies; the
        # capture path imports them lazily, so stub the module objects.
        vault_stub, recovery_stub = mock.MagicMock(), mock.MagicMock()
        vault_stub.get_state.return_value = self.vault_state
        recovery_stub.STORAGE_KEY = "_broker_session_storage"
        self.restore = recovery_stub.restore_session_storage
        self.stack.enter_context(mock.patch.dict(sys.modules, {
            "bughunt.vault": vault_stub,
            "bughunt.dell_recovery": recovery_stub}))

    def test_authenticated_capture_requires_task(self):
        self._seed_session()
        result = self.capture(account="pw-alpha")
        self.assertEqual(result["result"], "authenticated_capture_requires_task")
        self.assertEqual(result["request_count"], 0)
        self.factory.assert_not_called()
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_authenticated_capture_refuses_unusable_session(self):
        self._seed_session(active=False)
        result = self.capture(account="pw-alpha", task_id="T-test")
        self.assertEqual(result["result"], "NO_USABLE_SESSION")
        self.assertEqual(result["reason"], "session_not_usable")
        self.factory.assert_not_called()

    def test_authenticated_capture_requires_program_match(self):
        self._seed_session(program="other")
        result = self.capture(account="pw-alpha", task_id="T-test")
        self.assertEqual(result["result"], "NO_USABLE_SESSION")
        self.factory.assert_not_called()

    def test_authenticated_capture_refuses_missing_vault_material(self):
        self._seed_session(vault_state={})
        result = self.capture(account="pw-alpha", task_id="T-test")
        self.assertEqual(result["result"], "SESSION_MATERIAL_UNAVAILABLE")
        self.factory.assert_not_called()
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_authenticated_capture_seeds_isolated_context_readonly(self):
        self._seed_session()
        result = self.capture(account="pw-alpha", task_id="T-test")
        self.assertTrue(result["ok"])
        seeded = self.browser.new_context.call_args.kwargs["storage_state"]
        self.assertEqual(seeded, {"cookies": self.vault_state["cookies"],
                                  "origins": self.vault_state["origins"]})
        self.assertNotIn("_broker_session_storage", seeded)
        self.restore.assert_called_once_with(
            self.context, self.vault_state["_broker_session_storage"])
        evidence = json.loads(Path(result["evidence_path"]).read_text())
        self.assertEqual(evidence["authenticated_session"]["account"], "pw-alpha")
        self.assertEqual(evidence["authenticated_session"]["handle"],
                         "fixture.test-pw-alpha")
        self.assertNotIn("opaque-session-value", Path(result["evidence_path"]).read_text())
        self.assertEqual(result["authenticated_session"]["account"], "pw-alpha")
        self.context.close.assert_called_once_with()
        self.browser.close.assert_called_once_with()

    def test_anonymous_capture_never_seeds_session(self):
        result = self.capture()
        self.assertTrue(result["ok"])
        self.assertNotIn("storage_state", self.browser.new_context.call_args.kwargs)
        self.assertIsNone(json.loads(
            Path(result["evidence_path"]).read_text())["authenticated_session"])
        self.assertIsNone(result["authenticated_session"])

    def test_interaction_clicks_once_and_records_evidence(self):
        result = self.capture(interaction=".view_type:not(.active)")
        self.assertTrue(result["ok"])
        self.page.click.assert_called_once_with(".view_type:not(.active)", timeout=5000)
        self.assertEqual(result["interaction"],
                         {"selector": ".view_type:not(.active)", "performed": True})
        evidence = json.loads(Path(result["evidence_path"]).read_text())
        self.assertTrue(evidence["interaction"]["performed"])

    def test_interaction_failure_is_recorded_not_fatal(self):
        self.page.click.side_effect = RuntimeError("selector not found")
        result = self.capture(interaction="#search-ux-pagination-next")
        self.assertTrue(result["ok"])
        self.assertFalse(result["interaction"]["performed"])
        self.assertIn("RuntimeError", result["interaction"]["error"])
        self.context.close.assert_called_once_with()

    def test_interaction_is_skipped_when_blocked(self):
        self.main_response.status = 200
        self.main_response.text.return_value = "<html>Incapsula incident ID: 123</html>"
        result = self.capture(interaction=".view_type")
        self.assertFalse(result["ok"])
        self.assertEqual(result["result"], "BLOCKED_WAF")
        self.page.click.assert_not_called()

    def test_invalid_interaction_selector_refuses_without_click(self):
        result = self.capture(interaction="x" * 201)
        self.assertTrue(result["ok"])
        self.page.click.assert_not_called()
        self.assertEqual(result["interaction"]["error"], "interaction_selector_invalid")

    def test_no_interaction_by_default(self):
        result = self.capture()
        self.assertTrue(result["ok"])
        self.page.click.assert_not_called()
        self.assertEqual(result["interaction"], {})

    def test_click_generated_api_post_is_retained_with_bodies(self):
        api = self._api_response(body='{"SortByQuery":null}',
                                 response='{"total": 5, "results": []}')
        def click(*_args, **_kwargs):
            self.context.on.call_args.args[1](api)
            return None
        self.page.click.side_effect = click
        result = self.capture(interaction=".view_type:not(.active)")
        self.assertTrue(result["ok"])
        self.assertTrue(result["interaction"]["performed"])
        self.assertEqual(len(result["api_paths"]), 1)
        row = self.upsert.call_args.args[0]
        self.assertEqual(row["observed_body_parameters"], ["SortByQuery"])
        self.assertEqual(row["observed_status"], 200)
        evidence = json.loads(Path(result["evidence_path"]).read_text())
        self.assertEqual(evidence["captures"][0]["method"], "POST")
        self.assertEqual(evidence["captures"][0]["status"], 200)


if __name__ == "__main__":
    unittest.main()
