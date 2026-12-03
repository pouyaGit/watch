"""Evidence-driven production quality regressions; no target traffic."""
import json
import sys
import tempfile
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from bughunt import coverage, db, evidence, hypotheses, intel, ownership, scoring, tasks, validity


class EvidenceFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.paths = []

    def exchange(self, role, value, response, status=200, *, method="GET", task_id="T-quality"):
        body = json.dumps(response)
        url = "https://quality.example.test/api/search"
        request_body = json.dumps({"query": value, "locale": "en"}) if method == "POST" else ""
        if method == "GET":
            from urllib.parse import urlencode
            url += "?" + urlencode({"query": value})
        path = Path(self.temp.name) / f"{len(self.paths)}.txt"
        path.write_text(f"OBSERVATION_ROLE: {role}\nTASK_ID: {task_id}\nTIMESTAMP: 2026-11-07T18:00:00+00:00\n"
                        f"REQUEST: {method} {url}\nREQUEST_BODY: {request_body}\n"
                        f"REQUEST_CONTENT_TYPE: application/json\nSTATUS: {status}\n"
                        f"HEADERS: {{\"content-type\":\"application/json\"}}\n"
                        f"RESPONSE_BODY_JSON: {json.dumps(body)}\nBODY_COMPLETE: true\n")
        self.paths.append(str(path))
        return str(path)

    def task(self, *, method="GET", category="WATCH_INJECTION", **details):
        return {"task_id": "T-quality", "program_name": "zz-quality", "asset": "quality.example.test",
                "endpoint": "https://quality.example.test/api/search?query=alpha",
                "category": category, "agent_role": category, "method": method,
                "parameter": "query", "input_location": "body" if method == "POST" else "query",
                "test_behavior": "injection_quote", "target_intel": {"method": method},
                "result": {"evidence": self.paths[:], "conclusion": "TESTED_NEGATIVE",
                           "details": {"observed_behavior": "byte-identical no differential; no WAF, input treated as data", **details}}}

    def classify(self, task):
        return validity.classify(task, audit=coverage.audit_evidence(self.paths, task["result"]["details"]))


class NegativeReachabilityTests(EvidenceFixture):
    def test_guard_denial_is_not_an_executed_target_exchange(self):
        from bughunt import http_policy
        decision = http_policy.classify(407, {"content-type": "application/json"},
                                       '{"error":"Task-bound proxy credentials required"}')
        self.assertEqual(decision["kind"], "NOT_SENT")
        self.assertFalse(decision["application_reached"])
        path = self.exchange("baseline", "alpha", {"error": "Task-bound proxy credentials required"}, 407)
        Path(path).write_text(Path(path).read_text() + "TRANSPORT: not_sent\n")
        self.assertFalse(coverage.audit_evidence([path])["tested_with_evidence"])

    def test_scheduler_observation_hook_sends_no_unbound_traffic(self):
        from bughunt import tooling
        with mock.patch.object(tooling, "verify_surface") as observe:
            result = tooling.observation_pass()
        observe.assert_not_called()
        self.assertEqual(result["observed"], 0)

    def test_identical_400_auth_envelopes_never_cover_sort_or_query(self):
        for role, value in [("baseline", "alpha"), ("control", "beta"), ("security_probe", "alpha'")]:
            self.exchange(role, value, {"errors": [{"status": "user_not_valid"}]}, 400)
        result = self.classify(self.task())
        self.assertEqual(result["status"], validity.BLOCKED)
        self.assertFalse(result["coverage_eligible"])
        self.assertFalse(result["security_behavior_reached"])

    def test_http_200_auth_envelope_is_not_a_processing_oracle(self):
        for role, value in [("baseline", "alpha"), ("control", "beta"), ("security_probe", "alpha'")]:
            self.exchange(role, value, {"error": "authentication_required"})
        self.assertFalse(self.classify(self.task())["coverage_eligible"])

    def test_identical_generic_prerequisite_errors_are_insufficient(self):
        for role, value in [("baseline", "alpha"), ("control", "beta"), ("security_probe", "alpha'")]:
            self.exchange(role, value, {"error": "workflow_not_initialized"}, 400)
        self.assertEqual(self.classify(self.task())["status"], validity.INSUFFICIENT)

    def test_benign_control_and_json_oracle_establish_a_scoped_negative(self):
        for role, value, count in [("baseline", "alpha", 2), ("control", "beta", 0),
                                   ("security_probe", "alpha'", 2)]:
            self.exchange(role, value, {"count": count}, method="POST")
        result = self.classify(self.task(method="POST", test_oracle={"kind": "json_field", "path": "count"}))
        self.assertEqual(result["status"], validity.VALID_NEGATIVE)
        self.assertTrue(result["hypothesis_evaluated"])

    def test_an_unresponsive_control_does_not_establish_processing(self):
        for role, value in [("baseline", "alpha"), ("control", "beta"), ("security_probe", "alpha'")]:
            self.exchange(role, value, {"count": 2})
        self.assertFalse(self.classify(self.task(test_oracle={"path": "count"}))["coverage_eligible"])

    def test_large_response_uses_transport_measured_summary_oracle(self):
        for role, value, count in [("baseline", "alpha", 2), ("control", "beta", 0),
                                   ("security_probe", "alpha'", 2)]:
            path = Path(self.exchange(role, value, {"count": count}))
            path.write_text(path.read_text().replace("BODY_COMPLETE: true", "BODY_COMPLETE: false") +
                            "SEMANTIC_RESPONSE: " + json.dumps({"total": count}) + "\n")
        self.assertTrue(self.classify(self.task(test_oracle={"path": "total"}))["coverage_eligible"])

    def test_fabricated_json_oracle_path_cannot_create_negative(self):
        self.exchange("baseline", "alpha", {"count": 2})
        self.exchange("control", "beta", {"count": 0})
        self.exchange("security_probe", "alpha'", {"count": 2})
        self.assertFalse(self.classify(self.task(test_oracle={"path": "invented"}))["coverage_eligible"])

    def test_text_claim_and_audit_flag_without_artifacts_are_insufficient(self):
        result = validity.classify(self.task(), audit={"tested_with_evidence": True})
        self.assertFalse(result["coverage_eligible"])

    def test_other_tasks_exchanges_do_not_establish_a_negative(self):
        self.exchange("baseline", "alpha", {"count": 2}, task_id="T-other")
        self.exchange("control", "beta", {"count": 0}, task_id="T-other")
        self.exchange("security_probe", "alpha'", {"count": 2}, task_id="T-other")
        self.assertFalse(self.classify(self.task(test_oracle={"path": "count"}))["coverage_eligible"])

    def test_typed_rejection_needs_a_successful_baseline(self):
        for role, value in [("baseline", "alpha"), ("security_probe", "bad")]:
            self.exchange(role, value, {"status": 400, "errors": {"query": ["Invalid query"]}}, 400)
        self.assertFalse(self.classify(self.task())["coverage_eligible"])

    def test_measured_typed_rejection_is_limited_to_input_validation(self):
        self.exchange("baseline", "alpha", {"count": 2})
        self.exchange("security_probe", "bad", {"status": 400, "errors": {"query": ["Invalid query"]}}, 400)
        task = self.task()
        task["test_behavior"] = "injection_input_validation"
        result = self.classify(task)
        self.assertTrue(result["coverage_eligible"])
        self.assertIn("validation only", result["scope_limit"])

    def test_legacy_400_auth_observation_is_deferred_by_gate(self):
        path = self.exchange("discovery", "alpha", {"errors": [{"status": "user_not_valid"}]}, 400)
        record = intel.build_record(program="zz-quality", host="quality.example.test",
            endpoint="https://quality.example.test/api/search?query=alpha", discovery_source="http.observe",
            observed_status=400, content_type="application/json", observed_parameters=["query"],
            http_verified=True, authentication_required=False, known_functionality="Search API")
        record["evidence_path"] = path
        gate = intel.quality_gate(record, {"category": "WATCH_INJECTION",
            "vulnerability_hypothesis": "observed query", "baseline_plan": "control", "validation_criteria": "count"})
        self.assertEqual(gate["action"], "defer_auth")
        self.assertIn("application_prerequisite_not_met", gate["missing"])


class InvestigationConversionTests(EvidenceFixture):
    def test_behavior_revision_requires_changed_original_baseline_responses(self):
        for counts, accepted in [((2, 2), False), ((2, 3), True)]:
            with self.subTest(counts=counts):
                refs = [self.exchange("discovery", "alpha", {"count": n}, method="POST") for n in counts]
                proposal = {"category": "WATCH_INJECTION", "parameter": "query", "location": "body",
                    "vulnerability_hypothesis": "query affects results", "attack_preconditions": "public API",
                    "proposed_safe_test": "one controlled query", "expected_secure_behavior": "literal query",
                    "baseline_plan": "alpha and beta", "validation_criteria": "observed count",
                    "behavior_revision": "changed observed result contract", "behavior_revision_evidence": refs}
                target = mock.Mock(); target.find_one.return_value = None
                research = mock.Mock()
                details = {"discovered_surfaces": [{"url": "https://quality.example.test/api/search",
                    "method": "POST", "evidence": refs, "security_hypotheses": [proposal]}]}
                with mock.patch.object(intel.auth, "host_in_program_scope", return_value=True), \
                     mock.patch.object(intel.db, "target_intel", return_value=target), \
                     mock.patch.object(intel.db, "research", return_value=research):
                    result = intel.ingest_investigation(self.task(method="POST"), details, refs)
                self.assertEqual(bool(result["hypotheses"]), accepted)
                if accepted:
                    stored = research.update_one.call_args.args[1]["$setOnInsert"]
                    self.assertEqual(stored["metadata"]["behavior_revision_evidence"], refs)
                else:
                    research.update_one.assert_not_called()

    def test_original_post_and_full_hypothesis_survive_conversion(self):
        path = self.exchange("discovery", "alpha", {"count": 2, "items": [{"id": 12}]}, method="POST")
        proposal = {"category": "SQL_INJECTION", "parameter": "query", "location": "body",
                    "behavior": "injection_quote", "vulnerability_hypothesis": "query influences search filtering",
                    "attack_preconditions": "public search returns items", "proposed_safe_test": "compare selected query only",
                    "expected_secure_behavior": "query remains literal", "baseline_plan": "alpha vs beta",
                    "validation_criteria": "compare the observed count JSON field"}
        task = self.task(method="POST")
        details = {"discovered_surfaces": [{"url": "https://quality.example.test/api/search", "method": "POST",
            "evidence": [path], "workflow": "search results", "security_hypotheses": [proposal]}]}
        target = mock.Mock(); target.find_one.return_value = None
        research = mock.Mock()
        with mock.patch.object(intel.auth, "host_in_program_scope", return_value=True), \
             mock.patch.object(intel.db, "target_intel", return_value=target), \
             mock.patch.object(intel.db, "research", return_value=research):
            conversion = intel.ingest_investigation(task, details, self.paths)
        self.assertEqual(len(conversion["hypotheses"]), 1)
        saved = research.update_one.call_args.args[1]["$setOnInsert"]
        record = saved["target_intel"]
        self.assertEqual(record["method"], "POST")
        self.assertEqual(json.loads(record["request_body_template"]), {"query": "alpha", "locale": "en"})
        self.assertEqual(saved["validation_criteria"], proposal["validation_criteria"])
        self.assertEqual(saved["test_location"], "body")
        self.assertEqual(saved["investigation_task_id"], task["task_id"])
        self.assertEqual(saved["evidence_references"], [path])
        self.assertEqual(saved["category"], "WATCH_INJECTION")
        self.assertEqual(saved["source_category"], "SQL_INJECTION")
        self.assertEqual(record["last_observed"].isoformat(), "2026-11-07T18:00:00+00:00")
        cursor = mock.Mock()
        cursor.find.return_value.sort.return_value.limit.return_value = [saved]
        with mock.patch.object(scoring.db, "research", return_value=cursor), \
             mock.patch.object(scoring.intel, "live_accounts", return_value=([], "")):
            candidates = scoring._research_candidates("zz-quality", None, {"paths": set(), "hosts": {}})
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["test_method"], "POST")
        self.assertEqual(candidates[0]["validation_criteria"], proposal["validation_criteria"])
        self.assertTrue(candidates[0]["quality_gate"]["ok"])
        with mock.patch.object(scoring.tasks, "create") as create:
            scoring.create_task(candidates[0])
        self.assertEqual(create.call_args.kwargs["parent_task_id"], "T-quality")
        self.assertEqual(create.call_args.kwargs["target_intel"]["request_body_template"], record["request_body_template"])

    def test_unobserved_surface_and_input_do_not_manufacture_hypotheses(self):
        self.exchange("discovery", "alpha", {"count": 2})
        with mock.patch.object(intel.auth, "host_in_program_scope", return_value=True):
            conversion = intel.ingest_investigation(self.task(), {"discovered_surfaces": [
                {"url": "https://quality.example.test/invented", "method": "POST"}]}, self.paths)
        self.assertEqual(conversion["accepted"], [])
        self.assertEqual(conversion["hypotheses"], [])

    def test_specialist_packet_contains_context_and_followup_control(self):
        task = self.task(method="POST")
        task.update(priority=70, budget={"max_requests": 30, "timeout_minutes": 10}, title="search", brief="observed")
        task["target_intel"].update(request_body_template='{"query":"alpha"}', investigation_context={"source_task_id": "T-source"})
        with mock.patch.object(tasks.auth if hasattr(tasks, "auth") else intel.auth, "program_contexts", return_value=[]):
            packet = tasks.agent_packet(task)
        self.assertIn("INVESTIGATION LOOP", packet)
        self.assertIn("T-source", packet)
        self.assertIn('{"query":"alpha"}', packet)
        self.assertIn("specialist controls follow-ups", packet)


class OwnershipAndLeaseTests(unittest.TestCase):
    def test_explicit_validation_and_handoff_share_an_active_claim(self):
        for flag in ["independent_validation", "specialist_handoff"]:
            collection = mock.Mock()
            collection.find_one.return_value = {"key": "H-owned", "status": "active", "task_id": "T-original"}
            task_collection = mock.Mock(); task_collection.find_one.return_value = {"status": "running"}
            with mock.patch.object(ownership, "evaluate", return_value={"allowed": True, "root_cause_key": "H-owned"}), \
                 mock.patch.object(ownership.db, "db", return_value={ownership.CLAIMS: collection}), \
                 mock.patch.object(ownership.db, "tasks", return_value=task_collection):
                result = ownership.claim({"task_id": "T-validation", "metadata": {flag: True}})
            self.assertTrue(result["allowed"])
            self.assertTrue(result["shared_claim"])
            collection.update_one.assert_not_called()

    def test_principals_boundaries_and_verified_behavior_changes_are_distinct(self):
        base = {"program_name": "p", "asset": "h", "endpoint": "https://h/api/object/1",
                "category": "WATCH_IDOR_BAC", "parameter": "id", "method": "GET"}
        keys = [ownership.task_key(base), ownership.task_key({**base, "auth_account": "a"}),
                ownership.task_key({**base, "auth_account": "b"}),
                ownership.task_key({**base, "metadata": {"security_boundary": "tenant"}}),
                ownership.task_key({**base, "metadata": {"behavior_revision": "changed visibility",
                    "behavior_revision_evidence": ["/original/visibility.txt"]}})]
        self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(ownership.task_key(base), ownership.task_key({**base,
            "metadata": {"behavior_revision": "unsupported claim"}}))

    def test_direct_claim_gets_a_bounded_lease(self):
        collection = mock.Mock()
        collection.find_one.return_value = {"task_id": "T-lease", "category": "WATCH_PRIORITIZER",
            "budget": {"timeout_minutes": 5}, "deadline": None}
        collection.find_one_and_update.return_value = None
        now = datetime(2026, 11, 8, 6, tzinfo=timezone.utc)
        with mock.patch.object(tasks.db, "tasks", return_value=collection), \
             mock.patch.object(tasks.db, "utcnow", return_value=now):
            tasks.claim("T-lease", "oob-receiver-selftest")
        changes = collection.find_one_and_update.call_args.args[1]["$set"]
        self.assertEqual(changes["deadline"], now + timedelta(minutes=5))
        self.assertEqual(changes["lease_until"], changes["deadline"])

    def test_execution_history_of_another_principal_does_not_suppress(self):
        row = {"task_id": "T-old", "status": "completed", "tested": True,
               "coverage_eligible": True, "context_key": coverage.context_key({"auth_account": "a"})}
        decision = scoring.execution_dedup_decision([row], {"auth_account": "b"})
        self.assertFalse(decision["blocked_automatic"])

    def test_nosql_is_not_collapsed_into_sql_processing(self):
        self.assertNotEqual(ownership.infer_behavior(category="WATCH_INJECTION", title="NoSQL operator"),
                            ownership.infer_behavior(category="WATCH_INJECTION", title="SQL query"))


class ProposalSchedulingTests(unittest.TestCase):
    def test_ready_proposal_is_considered_when_enrichment_fills_the_page(self):
        weak = [{"category": "WATCH_XSS", "subdomain": f"weak{i}.example.test",
                 "endpoint": f"https://weak{i}.example.test/", "priority": 40,
                 "session_ready": False} for i in range(8)]
        proposal = {"program_name": "zz-quality", "subdomain": "app.example.test",
                    "endpoint": "https://app.example.test/search?query=a", "normalized_path": "/search",
                    "path": "/search", "category": "WATCH_INJECTION", "priority": 80,
                    "session_ready": False, "test_parameter": "query", "test_location": "query",
                    "test_method": "GET", "test_behavior": "injection_quote", "params": ["query"],
                    "body_params": [], "quality_gate": {"ok": True}, "intel": {},
                    "investigation_task_id": "T-real-investigation"}
        collection = mock.Mock()
        collection.find.return_value.sort.return_value.limit.return_value = []
        collection.find.return_value.sort.return_value.skip.return_value.limit.return_value = []
        patches = [
            mock.patch.object(scoring.intel, "live_accounts", return_value=([], "")),
            mock.patch.object(scoring.readiness, "resource_summary", return_value={}),
            mock.patch.object(scoring, "_http_index", return_value={}),
            mock.patch.object(scoring, "_recent_changes", return_value={}),
            mock.patch.object(scoring.learning, "snapshot", return_value={}),
            mock.patch.object(scoring.coverage, "snapshot", return_value={"hosts": {}, "paths": set()}),
            mock.patch.object(scoring, "_existing_task_index", return_value=(set(), set(), {})),
            mock.patch.object(scoring.intel, "snapshot", return_value={}),
            mock.patch.object(scoring, "_verified_intel_candidates", return_value=[{}]),
            mock.patch.object(scoring, "_endpoint_items", return_value=weak),
            mock.patch.object(scoring.db, "watch", return_value={"endpoints": collection}),
            mock.patch.object(scoring, "_browser_body_candidates", return_value=[]),
            mock.patch.object(scoring, "_research_candidates", return_value=[proposal]),
            mock.patch.object(scoring, "_url_candidates", return_value=[]),
            mock.patch.object(scoring.intel, "attach", side_effect=lambda item, **kw: (item, {})),
        ]
        with ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            result = scoring.prioritise("zz-quality", limit=8, persist_deferred=False)
        self.assertEqual(result["ranked"][0]["investigation_task_id"], "T-real-investigation")


class ZAPImportTests(EvidenceFixture):
    def test_post_import_preserves_original_exchange_and_sends_no_target_request(self):
        from bughunt import tooling
        path = self.exchange("baseline", "alpha", {"count": 2}, method="POST")
        shared = Path(self.temp.name) / "evidence" / "source.txt"
        shared.parent.mkdir()
        Path(path).rename(shared)
        path = str(shared)
        task = self.task(method="POST")
        task.update(status="running", evidence_references=[path])
        collection = mock.Mock(); collection.find_one.return_value = task
        folder = Path(self.temp.name) / "run"; folder.mkdir()
        with mock.patch.object(tooling.db, "tasks", return_value=collection), \
             mock.patch.object(tooling.auth, "host_in_program_scope", return_value=True), \
             mock.patch.object(tooling.config, "REPORTS", Path(self.temp.name)), \
             mock.patch.object(tooling, "_evidence_dir", return_value=folder), \
             mock.patch.object(tooling, "_record_run") as record, \
             mock.patch.object(tooling.subprocess, "run"), \
             mock.patch.object(tooling, "_zap", return_value={"Result": "OK"}) as api:
            result = tooling.import_zap_observation("T-quality", "WATCH_INJECTION", path)
        har = json.loads((folder / "observed.har").read_text())
        request = har["log"]["entries"][0]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(json.loads(request["postData"]["text"]), {"query": "alpha", "locale": "en"})
        self.assertEqual(request["cookies"], [])
        self.assertEqual(result["request_count"], 0)
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(api.call_args.args[0], "/JSON/exim/action/importHar/")
        record.assert_called_once()

    def test_import_refuses_other_role_and_closed_tasks(self):
        from bughunt import tooling
        task = {"agent_role": "WATCH_INJECTION", "status": "completed"}
        collection = mock.Mock(); collection.find_one.return_value = task
        with mock.patch.object(tooling.db, "tasks", return_value=collection), \
             mock.patch.object(tooling, "_zap") as api:
            with self.assertRaises(ValueError):
                tooling.import_zap_observation("T-closed", "WATCH_INJECTION", "/anything")
            task["status"] = "running"
            with self.assertRaises(ValueError):
                tooling.import_zap_observation("T-closed", "WATCH_SSRF", "/anything")
        api.assert_not_called()


class ZAPRedactionTests(unittest.TestCase):
    def test_native_scan_cannot_bypass_task_guard_and_budget(self):
        sys.path.insert(0, "/opt/watch/mcp")
        import zap_mcp_gateway as gateway
        with mock.patch.object(gateway.policy, "rate_limited", return_value=False):
            allowed, code, *_ = gateway.evaluate({"method": "tools/call", "params": {
                "name": "zap_start_active_scan", "arguments": {"target": "https://example.test/"}}},
                "WATCH_INJECTION", "native-session")
        self.assertFalse(allowed)
        self.assertEqual(code, "MCP_TASK_TRANSPORT_REQUIRED")

    def test_actual_mcp_reply_nested_json_and_headers_are_redacted(self):
        sys.path.insert(0, "/opt/watch/mcp")
        import zap_mcp_gateway as gateway
        private = {"responseHeader": "HTTP/1.1 200 OK\r\nSet-Cookie: SID=private-cookie; Path=/\r\n",
                   "requestHeader": "GET / HTTP/1.1\r\nAuthorization: Bearer private-bearer\r\n",
                   "responseBody": json.dumps({"access_token": "private-token", "count": 2})}
        reply = {"result": {"content": [{"type": "text", "text": json.dumps(private)}]}}
        wire = gateway.sanitized_body(json.dumps(reply).encode(), {"method": "tools/call"})
        for secret in [b"private-cookie", b"private-bearer", b"private-token"]:
            self.assertNotIn(secret, wire)
        self.assertIn(b"count", wire)

    def test_sse_reply_is_redacted_before_delivery(self):
        import zap_mcp_gateway as gateway
        reply = b'event: message\ndata: {"result":{"token":"private-token"}}\n\n'
        self.assertNotIn(b"private-token", gateway.sanitized_body(reply, {}))

    def test_forward_emits_one_framed_redacted_http_response(self):
        import zap_mcp_gateway as gateway
        body = b'{"result":{"access_token":"private-token","count":2}}'
        wire = (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n'
                b'Set-Cookie: SID=private-cookie\r\n\r\n' + f'{len(body):x}\r\n'.encode() + body + b'\r\n0\r\n\r\n')
        upstream = mock.Mock(); upstream.recv.side_effect = [wire, b""]
        client = mock.Mock()
        with mock.patch.object(gateway, "ensure_inner", return_value="127.0.0.1"), \
             mock.patch.object(gateway.socket, "create_connection", return_value=upstream):
            gateway.forward(client, None, "POST", "/mcp", "HTTP/1.1", {}, b"{}", {})
        response = b"".join(call.args[0] for call in client.sendall.call_args_list)
        self.assertEqual(response.count(b"HTTP/1.1"), 1)
        self.assertNotIn(b"private-token", response)
        self.assertNotIn(b"private-cookie", response)
        self.assertNotIn(b"Transfer-Encoding", response)


if __name__ == "__main__":
    unittest.main()
