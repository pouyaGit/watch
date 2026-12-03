"""Offline admission, isolation and at-most-once public baseline regressions."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import threading
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

import requests
from fastapi import HTTPException
from pydantic import ValidationError

from bughunt import broker, checker_baseline as checker, db, http_policy, intel, openbot, tasks


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        source = Path(self.directory.name) / "source.txt"
        source.write_text("Offline source fixture: current POST r/host/order_id definitions")
        path = str(source)
        template = "r={generated_r}&host=example.com&order_id="
        self.metadata = {
            "version": checker.VERSION, "url": checker.URL, "method": "POST",
            "content_type": checker.CONTENT_TYPE, "baseline_host": "example.com",
            "observed_body_parameters": ["r", "host", "order_id"],
            "request_body_template": template,
            "request_body_sha256": hashlib.sha256(template.encode()).hexdigest(),
            "request_provenance": {"source": "public_checker_client_js", "url": checker.URL,
                "method": "POST", "request_evidence": [path],
                "artifact_sha256": {path: hashlib.sha256(source.read_bytes()).hexdigest()},
                "field_sources": {
                    "r": {"kind": "generator", "expression": checker.R_EXPRESSION, "evidence": [path]},
                    "host": {"kind": "literal", "value": "example.com", "evidence": [path]},
                    "order_id": {"kind": "literal", "value": "", "evidence": [path]}}}}
        self.task = {"task_id": checker.TASK_ID, "program_name": "fixture",
            "asset": checker.HOST, "target": checker.HOST, "endpoint": checker.URL,
            "method": "POST", "category": "WATCH_ENRICHMENT", "agent_role": "WATCH_PRIORITIZER",
            "agent_id": "fixture-agent", "status": "running", "auth_required": False,
            "deadline": db.utcnow() + timedelta(minutes=5),
            "budget": {"max_requests": 1, "timeout_minutes": 10},
            "metadata": {"checker_baseline": self.metadata, "target_requests_sent": 0}}
        patches = [mock.patch.object(checker.auth, "host_in_program_scope", return_value=True),
            mock.patch.object(checker.coverage, "host_blocked", return_value=None),
            mock.patch.object(db, "get_state", side_effect=lambda key, default=None:
                {"at": db.utcnow() - timedelta(seconds=1), "dispatch_ceiling": 2} if key == "resource_guard" else False),
            mock.patch.object(tasks, "_running_counts", return_value=(1, {}, {}, 0)),
            mock.patch.object(openbot, "mapping", return_value={"WATCH_PRIORITIZER": {"agent_id": "fixture-agent"}})]
        self.mocks = [patch.start() for patch in patches]
        for patch in patches:
            self.addCleanup(patch.stop)

    def gate(self, **kwargs):
        return checker.readiness(self.task, **kwargs)

    def test_complete_metadata_and_bounded_generator(self):
        self.assertTrue(self.gate(agent_id="fixture-agent")["ready"])
        with mock.patch.object(checker.secrets, "randbelow", return_value=999):
            self.assertEqual(checker.request_body(self.metadata), "r=999&host=example.com&order_id=")
        self.assertEqual(self.metadata["request_body_template"], "r={generated_r}&host=example.com&order_id=")

    def test_missing_or_changed_source_and_input_defer(self):
        self.metadata["request_provenance"]["field_sources"]["order_id"]["value"] = None
        result = self.gate(check_runtime=False)
        self.assertFalse(result["ready"])
        self.assertIn("missing_observed_order_id", result["blockers"])
        self.metadata["request_provenance"]["artifact_sha256"] = {}
        self.assertIn("checker_baseline_source_hash_invalid", self.gate(check_runtime=False)["blockers"])

    def test_duplicate_task_id_cannot_authorize_another_baseline(self):
        self.task["task_id"] = "T-duplicate-same-endpoint"
        self.assertIn("checker_baseline_task_mismatch", self.gate(check_runtime=False)["blockers"])

    def test_malformed_source_metadata_does_not_reserve_or_send(self):
        collection, mocks = self.broker_environment()
        self.metadata["observed_body_parameters"] = [{"host": "unhashable"}]
        self.metadata["request_provenance"]["field_sources"]["order_id"] = "not-a-source"
        response = self.call_broker()
        self.assertFalse(response["ok"])
        self.assertEqual(response["request_count"], 0)
        collection.find_one_and_update.assert_not_called()
        mocks[4].assert_not_called()

    def test_production_packet_is_honestly_incomplete(self):
        packet = Path(__file__).parents[1] / "stage14-artifacts/completion-request-metadata.json"
        if not packet.exists():
            self.skipTest("local recovery artifact is not part of the package")
        self.task["metadata"]["checker_baseline"] = json.loads(packet.read_text())["metadata"]["checker_baseline"]
        self.assertFalse(self.gate(check_runtime=False)["ready"])
        self.assertIn("missing_observed_order_id", self.gate(check_runtime=False)["blockers"])

    def test_current_cooldown_has_no_healthy_path_exception(self):
        until = db.utcnow() + timedelta(days=1)
        self.mocks[1].return_value = {"until": until}
        self.task["target_intel"] = {"observation_level": "http_verified", "observed_status": 200}
        gate = self.gate()
        self.assertIn("active_host_cooldown", gate["blockers"])
        self.assertEqual(gate["retry_at"], until)
        self.assertEqual(gate["request_count"], 0)

    def test_scope_actor_resource_and_worker_guards(self):
        self.assertIn("checker_baseline_actor_mismatch", self.gate(agent_id="wrong")["blockers"])
        self.mocks[0].return_value = False
        self.mocks[2].side_effect = lambda key, default=None: {"at": db.utcnow() - timedelta(seconds=1), "dispatch_ceiling": 0} if key == "resource_guard" else True
        result = self.gate()
        self.assertTrue({"checker_baseline_out_of_scope", "dispatcher_paused", "resource_guard_no_capacity", "hunting_worker_limit"} <= set(result["blockers"]))

    def test_stale_guard_deadline_consumed_and_queued_states(self):
        self.task["status"] = "queued"
        self.assertTrue(self.gate()["ready"])
        self.assertFalse(self.gate(agent_id="fixture-agent")["ready"])
        self.task["status"] = "running"
        self.task["checker_baseline_attempt"] = {"state": "reserved"}
        self.task["budget"]["requests_used"] = 1
        self.task["deadline"] = db.utcnow() - timedelta(seconds=1)
        self.mocks[2].side_effect = lambda key, default=None: {"at": db.utcnow() - timedelta(minutes=11), "dispatch_ceiling": 2} if key == "resource_guard" else False
        blockers = self.gate()["blockers"]
        self.assertTrue({"checker_baseline_attempt_already_reserved", "checker_baseline_request_budget_unavailable", "checker_baseline_time_budget_unavailable", "resource_guard_not_current"} <= set(blockers))

    def broker_environment(self):
        collection = mock.Mock()
        collection.find_one.side_effect = lambda *args, **kwargs: copy.deepcopy(self.task)

        def reserve(query, update, **kwargs):
            self.assertEqual(query["checker_baseline_attempt"], {"$exists": False})
            self.assertEqual(len(query["$and"]), 3)
            if "checker_baseline_attempt" in self.task:
                return None
            self.task["checker_baseline_attempt"] = update["$set"]["checker_baseline_attempt"]
            return copy.deepcopy(self.task)

        collection.find_one_and_update.side_effect = reserve
        exchange = {"at": db.iso(), "url": checker.URL, "method": "POST", "profile": "curl",
                    "user_agent": "fixture", "transport": "python-requests/fixture", "elapsed_ms": 1,
                    "status": 200, "headers": {"Content-Type": "text/html"}, "title": "",
                    "body_sha256": "fixture", "response_body": '<p>example.com resolved</p>',
                    "response_body_complete": True, "diagnosis": {"kind": "RESPONSE", "stop": False}}

        def observation(*args, **kwargs):
            row = {**copy.deepcopy(exchange), "request_body": kwargs["body"]}
            return {"exchanges": [row], "request_count": 1, "comparison_performed": False, "stop_reason": ""}

        patches = [mock.patch.object(db, "tasks", return_value=collection),
            mock.patch.object(db, "acquire_lock", return_value="token"),
            mock.patch.object(db, "release_lock"),
            mock.patch.object(broker.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("93.184.216.34", 443))]),
            mock.patch.object(http_policy, "observe", side_effect=observation),
            mock.patch.object(broker, "_write_evidence", return_value="/fixture/evidence.txt"),
            mock.patch.object(intel, "record_http_observation", return_value={}),
            mock.patch.object(intel, "upsert"),
            mock.patch.object(intel, "observed_network_inputs", return_value=[{"name": "host", "location": "body"}]),
            mock.patch.object(tasks, "complete", return_value={"status": "completed"}),
            mock.patch.object(db, "db"),
            mock.patch.object(tasks, "defer_checker", return_value=True)]
        mocks = [patch.start() for patch in patches]
        for patch in patches:
            self.addCleanup(patch.stop)
        return collection, mocks

    def call_broker(self):
        return broker.checker_baseline_request(broker.CheckerBaselineIn(task_id=checker.TASK_ID, agent_id="fixture-agent"))

    def test_broker_single_atomic_baseline_and_repeated_call_cannot_send(self):
        collection, mocks = self.broker_environment()
        response = self.call_broker()
        self.assertEqual(response["result"], "DISCOVERY_COMPLETE")
        transport = mocks[4]
        self.assertEqual(transport.call_count, 1)
        self.assertEqual(transport.call_args.args, (checker.URL,))
        self.assertEqual(transport.call_args.kwargs["max_requests"], 1)
        self.assertFalse(transport.call_args.kwargs["compare"])
        self.assertTrue(transport.call_args.kwargs["anonymous"])
        update = collection.find_one_and_update.call_args.args[1]
        self.assertEqual(set(update["$inc"].values()), {1})
        details = mocks[9].call_args.kwargs["details"]
        self.assertEqual(details["security_probe_requests"], 0)
        self.assertEqual(details["callback_requests"], 0)
        self.assertFalse(self.call_broker()["ok"])
        self.assertEqual(transport.call_count, 1)
        telemetry = mocks[10].return_value.__getitem__.return_value.insert_one.call_args.args[0]
        self.assertEqual(telemetry["role"], "baseline")
        self.assertEqual(telemetry["request_attempts"], 1)
        self.assertNotIn("request_body", telemetry["exchanges"][0])

    def test_initial_cooldown_or_missing_metadata_does_not_reserve(self):
        collection, mocks = self.broker_environment()
        self.mocks[1].return_value = {"until": db.utcnow() + timedelta(days=1)}
        self.assertFalse(self.call_broker()["ok"])
        collection.find_one_and_update.assert_not_called()
        mocks[4].assert_not_called()
        mocks[11].assert_called_once()
        mocks[9].assert_not_called()
        self.mocks[1].return_value = None
        self.task["metadata"] = {}
        self.assertFalse(self.call_broker()["ok"])
        collection.find_one_and_update.assert_not_called()

    def test_busy_dispatcher_returns_unsent_worker_to_deferred_queue(self):
        collection, mocks = self.broker_environment()
        mocks[1].return_value = None
        response = self.call_broker()
        self.assertEqual(response["reason"], "dispatcher_busy")
        mocks[11].assert_called_once()
        self.assertEqual(mocks[11].call_args.args[0]["task_id"], checker.TASK_ID)
        collection.find_one_and_update.assert_not_called()
        mocks[4].assert_not_called()

    def test_reservation_race_and_post_reservation_cooldown_never_send(self):
        collection, mocks = self.broker_environment()
        collection.find_one_and_update.side_effect = None
        collection.find_one_and_update.return_value = None
        self.assertFalse(self.call_broker()["ok"])
        mocks[4].assert_not_called()
        collection.find_one_and_update.return_value = copy.deepcopy(self.task)
        self.mocks[1].side_effect = [None, None, {"until": db.utcnow() + timedelta(hours=1)}]
        response = self.call_broker()
        self.assertEqual(response["reason"], "active_host_cooldown")
        mocks[4].assert_not_called()
        rollback = collection.update_one.call_args.args[1]
        self.assertEqual(set(rollback["$inc"].values()), {-1})

    def test_transport_failure_is_durable_and_never_retried(self):
        collection, mocks = self.broker_environment()
        mocks[4].side_effect = OSError("fixture transport failure")
        response = self.call_broker()
        self.assertEqual(response["result"], "TOOL_ERROR")
        self.assertEqual(response["request_count"], 1)
        self.assertFalse(self.call_broker()["ok"])
        self.assertEqual(mocks[4].call_count, 1)

    def test_response_without_processing_is_inconclusive(self):
        _, mocks = self.broker_environment()
        mocks[8].return_value = []
        self.assertEqual(self.call_broker()["result"], "INCONCLUSIVE")
        self.assertFalse(mocks[7].call_args.args[0]["semantic_oracle"])

    def test_simultaneous_baseline_calls_send_at_most_once(self):
        _, mocks = self.broker_environment()
        mutex, entered, release = threading.Lock(), threading.Event(), threading.Event()
        mocks[1].side_effect = lambda *args: "token" if mutex.acquire(blocking=False) else None
        mocks[2].side_effect = lambda *args: mutex.release()
        normal = mocks[4].side_effect
        def observation(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(timeout=2))
            return normal(*args, **kwargs)
        mocks[4].side_effect = observation
        outcomes = []
        thread = threading.Thread(target=lambda: outcomes.append(self.call_broker()))
        thread.start()
        try:
            self.assertTrue(entered.wait(timeout=2))
            second = self.call_broker()
            self.assertEqual(second["reason"], "dispatcher_busy")
        finally:
            release.set()
            thread.join(timeout=2)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(mocks[4].call_count, 1)

    def test_rate_limit_retains_retry_after_and_writes_host_cooldown(self):
        _, mocks = self.broker_environment()
        normal = mocks[4].side_effect
        def limited(*args, **kwargs):
            result = normal(*args, **kwargs)
            result["exchanges"][0].update(status=429,
                headers={"Retry-After": "7200"}, diagnosis={"kind": "RATE_LIMITED", "stop": True})
            result["stop_reason"] = "RATE_LIMITED"
            return result
        mocks[4].side_effect = limited
        with mock.patch.object(checker.coverage, "record") as cooldown:
            self.assertEqual(self.call_broker()["result"], "RATE_LIMITED")
        self.assertEqual(cooldown.call_args.kwargs["outcome"], "rate_limited")
        self.assertEqual(cooldown.call_args.kwargs["retry_after_seconds"], 7200)
        self.assertFalse(cooldown.call_args.kwargs["tested"])
        self.assertEqual(mocks[4].call_count, 1)

    def test_application_auth_denial_uses_valid_blocked_auth_contract(self):
        _, mocks = self.broker_environment()
        normal = mocks[4].side_effect
        def denied(*args, **kwargs):
            result = normal(*args, **kwargs)
            result["exchanges"][0].update(status=401, diagnosis={"kind": "AUTH_DENIED", "stop": True})
            result["stop_reason"] = "AUTH_DENIED"
            return result
        mocks[4].side_effect = denied
        self.assertEqual(self.call_broker()["result"], "BLOCKED_AUTH")
        self.assertEqual(mocks[9].call_args.kwargs["details"]["conclusion"], "BLOCKED_AUTH")

    def test_evidence_preflight_failure_does_not_consume_attempt(self):
        collection, mocks = self.broker_environment()
        mocks[5].side_effect = PermissionError("fixture")
        self.assertEqual(self.call_broker()["reason"], "evidence_destination_unavailable")
        collection.find_one_and_update.assert_not_called()
        mocks[4].assert_not_called()

    def test_evidence_failure_after_transport_consumes_attempt_and_stores_failure(self):
        _, mocks = self.broker_environment()
        mocks[5].side_effect = ["/fixture/preflight.txt", PermissionError("fixture")]
        response = self.call_broker()
        self.assertEqual(response["reason"], "evidence_write_failed_after_transport")
        self.assertEqual(mocks[4].call_count, 1)
        self.assertEqual(mocks[9].call_args.kwargs["status"], "failed")
        self.assertFalse(self.call_broker()["ok"])
        self.assertEqual(mocks[4].call_count, 1)


class BoundaryTests(unittest.TestCase):
    def test_request_model_refuses_proxy_arguments(self):
        for extra in ({"url": "https://elsewhere.test"}, {"headers": {}}, {"body": "host=other"},
                      {"account": "fixture"}, {"compare_ua": True}, {"max_requests": 2}):
            with self.subTest(extra=extra), self.assertRaises(ValidationError):
                broker.CheckerBaselineIn(task_id=checker.TASK_ID, agent_id="fixture-agent", **extra)

    def test_new_route_requires_existing_agent_auth(self):
        route = next(route for route in broker.APP.routes if route.path == "/v1/checker-baseline")
        self.assertIn(broker.agent_auth, [dependency.call for dependency in route.dependant.dependencies])
        with mock.patch.object(broker, "_read_token", return_value="fixture-broker-token"):
            with self.assertRaises(HTTPException):
                broker.agent_auth("")
            self.assertEqual(broker.agent_auth("Bearer fixture-broker-token"), "agent")

    def test_anonymous_transport_suppresses_netrc_preserves_proxy_and_never_redirects(self):
        original_session = requests.Session
        sessions, prepared = [], []

        def factory():
            session = original_session()
            sessions.append(session)
            return session

        class Raw:
            def read(self, *args, **kwargs):
                return b"redirect"
            def close(self):
                pass

        def send(session, request, **kwargs):
            prepared.append((request, kwargs))
            response = requests.Response()
            response.status_code = 302
            response.headers = {"Location": "https://elsewhere.test/", "Content-Type": "text/plain"}
            response.url = request.url
            response.raw = Raw()
            return response

        with mock.patch.object(requests, "Session", side_effect=factory), \
                mock.patch.object(original_session, "send", new=send), \
                mock.patch("requests.sessions.get_netrc_auth", side_effect=AssertionError("netrc must not be consulted")) as netrc, \
                mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://fixture-proxy.test:8080", "NO_PROXY": ""}):
            result = http_policy.observe(checker.URL, allowed=lambda host: host == checker.HOST,
                profile="curl", max_requests=1, compare=False, method="POST",
                body="r=1&host=example.com&order_id=", content_type=checker.CONTENT_TYPE, anonymous=True)
        netrc.assert_not_called()
        self.assertEqual(result["request_count"], 1)
        self.assertFalse(result["comparison_performed"])
        self.assertEqual(len(prepared), 1)
        request, options = prepared[0]
        self.assertNotIn("Authorization", request.headers)
        self.assertNotIn("Cookie", request.headers)
        self.assertTrue(sessions[0].trust_env)
        self.assertEqual(options["proxies"]["https"], "http://fixture-proxy.test:8080")
        self.assertEqual(sessions[0].get_adapter(checker.URL).max_retries.total, 0)


if __name__ == "__main__":
    unittest.main()
