"""Offline fixtures for observed form/JSON network-processing inputs."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import coverage, hypotheses, http_policy, intel, scoring


FIXTURES = Path(__file__).parent / "fixtures"
REQUEST = FIXTURES / "network_request.txt"
RESPONSE = FIXTURES / "network_response.txt"


def observed(**overrides):
    request_text = REQUEST.read_text(encoding="utf-8")
    response_text = RESPONSE.read_text(encoding="utf-8")
    arguments = {
        "method": "POST", "status": 200, "content_type": "application/json",
        "body": request_text.split("REQUEST_BODY: ", 1)[1].strip(),
        "response_body": response_text.split("BODY: ", 1)[1].strip(),
        "request_content_type": "application/x-www-form-urlencoded",
        "request_evidence_path": str(REQUEST), "response_evidence_path": str(RESPONSE),
        "role": "baseline", "waf_blocked": False,
    }
    arguments.update(overrides)
    # These tests never connect to MongoDB, write records, or issue HTTP.
    with mock.patch.object(intel.db, "target_intel") as collection, \
            mock.patch.object(intel, "upsert"):
        collection.return_value.find_one.return_value = None
        return intel.record_http_observation(
            "fixture", "fixture.test", "https://fixture.test/api/check-host.php", **arguments)


def item(category="WATCH_SSRF", **overrides):
    record = observed()
    result = {
        "program_name": "fixture", "subdomain": "fixture.test",
        "path": "/api/check-host.php", "normalized_path": "/api/check-host.php",
        "endpoint": record["endpoint"], "category": category,
        "params": [], "body_params": ["host"], "methods": ["POST"], "tech": [], "evidence": [],
        "vulnerability_hypothesis": "The observed checker may process controlled network input",
        "baseline_plan": "Replay the exact captured form as a baseline",
        "validation_criteria": "Correlate the processing result with the one changed input",
        "intel": record,
    }
    result.update(overrides)
    return result


class ObservedNetworkMetadataTests(unittest.TestCase):
    def test_form_hostname_retains_request_and_separate_response_provenance(self):
        record = observed()
        self.assertEqual(record["observed_body_parameters"], ["host", "order_id"])
        self.assertEqual(record["request_body_template"], "r=123&host=example.com&order_id=fixture")
        self.assertEqual(record["request_content_type"], "application/x-www-form-urlencoded")
        descriptor, = intel.observed_network_inputs(record)
        self.assertEqual((descriptor["name"], descriptor["method"], descriptor["location"],
                          descriptor["input_type"]), ("host", "POST", "body", "hostname"))
        self.assertEqual(descriptor["provenance"]["request_evidence"], [str(REQUEST)])
        self.assertEqual(descriptor["provenance"]["response_evidence"], [str(RESPONSE)])
        self.assertTrue(intel.quality_gate(record, item())["ok"])
        self.assertIn("injection_processing_context_not_observed",
                      intel.quality_gate(record, item("WATCH_INJECTION"))["missing"])
        self.assertEqual(scoring._test_parameters(item("WATCH_INJECTION"), "WATCH_INJECTION"), [])

    def test_json_url_has_its_own_input_type_and_fetch_behavior(self):
        record = observed(body='{"target":"https://example.com/page"}',
                          request_content_type="application/json",
                          response_body='{"target":"https://example.com/page","fetch_status":200}')
        descriptor, = intel.observed_network_inputs(record)
        self.assertEqual((descriptor["name"], descriptor["input_type"]), ("target", "url"))
        candidate = item(intel=record, body_params=["target"])
        self.assertEqual(scoring._test_parameters(candidate, "WATCH_SSRF"), ["target"])
        self.assertEqual(scoring._test_behavior(candidate, "WATCH_SSRF", "target"),
                         "ssrf_fetch_control")
        self.assertEqual(scoring._observed_parameter_value(
            {**candidate, "test_parameter": "target", "test_location": "body"}),
            "https://example.com/page")

    def test_response_type_does_not_replace_request_form_type(self):
        record = observed(content_type="text/html",
                          response_body="<p>example.com resolved to 93.184.216.34</p>")
        self.assertEqual(record["content_type"], "text/html")
        self.assertEqual(record["request_content_type"], "application/x-www-form-urlencoded")
        self.assertEqual(intel.observed_network_inputs(record)[0]["input_type"], "hostname")

    def test_html_tls_result_needs_correlated_certificate_fields_and_validity(self):
        tls = (FIXTURES / "network_tls_response.html").read_text(encoding="utf-8")
        record = observed(content_type="text/html", response_body=tls,
                          response_evidence_path=str(FIXTURES / "network_tls_response.html"))
        descriptor, = intel.observed_network_inputs(record)
        self.assertEqual((descriptor["name"], descriptor["input_type"]), ("host", "hostname"))
        self.assertEqual(descriptor["provenance"]["response_evidence"],
                         [str(FIXTURES / "network_tls_response.html")])
        self.assertTrue(intel.quality_gate(record, item())["ok"])
        self.assertEqual(record["request_body_template"], "r=123&host=example.com&order_id=fixture")
        self.assertEqual(record["request_content_type"], "application/x-www-form-urlencoded")
        self.assertTrue(intel._html_certificate_processing("example.com",
            "SSL certificate result for example.com\nSubject: CN=example.com\n"
            "Issuer: CN=Synthetic Fixture CA\nNot Before: Jan 01 00:00:00 2026 GMT\n"
            "Not After: Jan 01 00:00:00 2027 GMT\n"))
        for incomplete in [tls.replace("CN=example.com", "CN=unrelated.test"),
                           tls.replace("CN=Synthetic Fixture CA, O=Offline Test", ""),
                           tls.replace("2027-01-01T00:00:00Z", "unknown"),
                           tls.replace("2027-01-01T00:00:00Z", "2025-01-01T00:00:00Z")]:
            with self.subTest(incomplete=incomplete):
                self.assertEqual(intel.observed_network_inputs(
                    observed(content_type="text/html", response_body=incomplete)), [])

    def test_html_tls_help_or_form_echo_cannot_supply_certificate_results(self):
        help_text = (FIXTURES / "network_tls_help.html").read_text(encoding="utf-8")
        tls = (FIXTURES / "network_tls_response.html").read_text(encoding="utf-8")
        for response in [help_text, "<form>" + tls + "</form>",
                         '<section class="documentation">' + tls + "</section>",
                         "<h1>Certificate checker help</h1>" + tls]:
            with self.subTest(response=response):
                self.assertEqual(intel.observed_network_inputs(
                    observed(content_type="text/html", response_body=response)), [])

    def test_rejection_help_echo_waf_shell_and_health_do_not_reach_checker(self):
        responses = [
            '{"host":"example.com","error":"Invalid host: denied by allow-list"}',
            '{"host":"example.com","ok":true}',
            '{"host":"example.com","help":"Run DNS resolution","addresses":[]}',
            '{"host":"example.com","help":{"addresses":["93.184.216.34"]}}',
            '{"host":"example.com","status_code":200,"healthy":true}',
            '{"host":"example.com","status_code":400,"error":"Invalid host"}',
            '<form><input name="host" value="example.com"></form><p>DNS TLS connection check</p>',
            '{"host":"example.com","addresses":["93.184.216.34"],"error":"Imperva request blocked"}',
            '<p>example.com DNS checker: you need to enable JavaScript</p>',
            '{"ok":true,"service":"check-host"}',
        ]
        for response in responses:
            with self.subTest(response=response):
                record = observed(response_body=response)
                self.assertEqual(intel.observed_network_inputs(record), [])
                self.assertIn("url_fetch_parameter_not_observed",
                              intel.quality_gate(record, item())["missing"])
                self.assertIn("injection_processing_context_not_observed",
                              intel.quality_gate(record, item("WATCH_INJECTION"))["missing"])

    def test_names_research_notes_or_half_an_exchange_do_not_qualify(self):
        variants = [
            {"body": "", "body_parameters": ["host"]},
            {"source": "research.note"},
            {"request_evidence_path": ""},
            {"response_evidence_path": ""},
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertEqual(intel.observed_network_inputs(observed(**variant)), [])

    def test_wrong_method_location_or_value_cannot_reuse_processing_signal(self):
        record = observed()
        for changed in [{"method": "GET"}, {"request_body_template": "host=other.example"},
                        {"observed_body_parameters": []}]:
            with self.subTest(changed=changed):
                self.assertEqual(intel.observed_network_inputs({**record, **changed}), [])

    def test_security_probe_does_not_replace_observed_body(self):
        record = observed()
        before = json.dumps(record["request_provenance"], sort_keys=True)
        intel.attach_request_metadata(record, body="host=unobserved.example", role="security_probe")
        self.assertEqual(record["request_body_template"], "r=123&host=example.com&order_id=fixture")
        self.assertEqual(json.dumps(record["request_provenance"], sort_keys=True), before)

    def test_legacy_absolute_query_url_and_specialty_gates_remain(self):
        record = intel.build_record(
            program="fixture", host="fixture.test",
            endpoint="https://fixture.test/check?url=https://example.com/page",
            discovery_source="http.observe", observed_status=200,
            observed_parameters=["url"], content_type="application/json", http_verified=True)
        self.assertEqual(intel.observed_network_inputs(record)[0]["location"], "query")
        self.assertTrue(intel.quality_gate(record, item())["ok"])
        self.assertIn("auth_context_missing", intel.quality_gate(record, item("WATCH_IDOR_BAC"))["missing"])
        record["waf_blocked"] = True
        self.assertIn("waf_blocked_observation", intel.quality_gate(record, item())["missing"])

    def test_default_post_observation_requests_bounded_response_capture(self):
        result = {"exchanges": [], "request_count": 0,
                  "comparison_performed": False, "stop_reason": "fixture_no_transport"}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(intel.auth, "host_in_program_scope", return_value=True), \
                mock.patch.object(intel.coverage, "host_blocked", return_value=None), \
                mock.patch.object(intel.config, "REPORTS", Path(directory)), \
                mock.patch.object(intel.config, "ensure_dirs"), \
                mock.patch.object(intel.db, "db"), \
                mock.patch.object(http_policy, "observe", return_value=result) as transport:
            intel.observe_http("fixture", "fixture.test", "https://fixture.test/api/check-host.php",
                               method="POST", body="r=123&host=example.com&order_id=fixture",
                               content_type="application/x-www-form-urlencoded")
        self.assertTrue(transport.call_args.kwargs["capture_excerpt"])
        self.assertEqual(transport.call_args.kwargs["content_type"], "application/x-www-form-urlencoded")


class NetworkCandidateScopeTests(unittest.TestCase):
    def test_specialist_capacity_does_not_release_without_selected_observed_input(self):
        record = observed()
        ep = scoring._body_candidate_ep("fixture", record)
        trace = []
        gate = {"ok": True, "action": "hunt", "missing": [],
                "auth_level": "anonymous", "anonymous_eligible": True,
                "confidence": 0.9}

        def attach(item, **_kwargs):
            item = dict(item)
            item.update(priority=80, intel=record, quality_gate=dict(gate))
            return item, record

        with mock.patch.object(scoring.intel, "attach", side_effect=attach), \
             mock.patch.object(scoring, "_choose_test_parameter", return_value=""):
            rows = scoring._endpoint_items(
                ep, program="fixture", info={}, changes={},
                covered={"hosts": {}, "paths": set(), "path_rows": {}},
                seen_keys=set(), roles={"WATCH_SSRF"}, session_ready=False,
                auth_account="", auth_origin="", learning_snapshot={},
                min_priority=0, hunt_only=True, decision_trace=trace)

        self.assertEqual(rows, [])
        self.assertEqual(trace[0]["decision"], "hunt_capacity_gate_excluded")
        self.assertIn("observed_test_parameter_not_selected", trace[0]["gate_missing"])

    def test_hunt_capacity_keeps_quality_gated_candidate_below_rank_floor(self):
        record = observed()
        ep = scoring._body_candidate_ep("fixture", record)
        gate = {"ok": True, "action": "hunt", "missing": [],
                "auth_level": "anonymous", "anonymous_eligible": True,
                "confidence": 0.9}
        with mock.patch.object(scoring.intel, "quality_gate", return_value=gate):
            rows = scoring._endpoint_items(
                ep, program="fixture", info={}, changes={},
                covered={"hosts": {}, "paths": set(), "path_rows": {}},
                seen_keys=set(), roles={"WATCH_SSRF", "WATCH_INJECTION"},
                session_ready=False, auth_account="", auth_origin="",
                learning_snapshot={("fixture.test", "/api/check-host.php",
                                    "WATCH_SSRF"): -50},
                min_priority=45, hunt_only=True)
        self.assertEqual(len(rows), 1)
        self.assertLess(rows[0]["priority"], 45)
        self.assertTrue(rows[0]["quality_gate"]["ok"])
        self.assertEqual(rows[0]["quality_gate"]["action"], "hunt")

    def test_hunt_capacity_does_not_admit_enrichment_only_candidates(self):
        trace = []
        rows = scoring._endpoint_items(
            {"subdomain": "search.example.test", "path": "/search",
             "example_url": "https://search.example.test/search?q=watch",
             "params_from_crawl": ["q"], "hit_count": 2000},
            program="fixture", info={"title": "Search"}, changes={},
            covered={"hosts": {}, "paths": set(), "path_rows": {}},
            seen_keys=set(), roles={"WATCH_XSS"}, session_ready=False,
            auth_account="", auth_origin="", learning_snapshot={},
            min_priority=10, hunt_only=True, decision_trace=trace)
        self.assertEqual(rows, [])
        self.assertEqual(trace[0]["decision"], "hunt_capacity_gate_excluded")
        self.assertEqual(trace[0]["gate_action"], "enrichment")

    def test_form_checker_enters_ssrf_pool_without_implying_injection(self):
        record = observed()
        ep = scoring._body_candidate_ep("fixture", record)
        rows = scoring._endpoint_items(
            ep, program="fixture", info={}, changes={},
            covered={"hosts": {}, "paths": set(), "path_rows": {}}, seen_keys=set(),
            roles={"WATCH_SSRF", "WATCH_INJECTION"}, session_ready=False,
            auth_account="", auth_origin="", learning_snapshot={}, min_priority=0)
        self.assertEqual({row["category"] for row in rows}, {"WATCH_SSRF"})
        for row in rows:
            self.assertTrue(row["quality_gate"]["ok"])
            self.assertEqual((row["test_parameter"], row["test_method"], row["test_location"],
                              row["test_input_type"]), ("host", "POST", "body", "hostname"))
            self.assertFalse(row["requires_auth"])
            self.assertEqual(row["test_request_provenance"]["response_evidence"], [str(RESPONSE)])

    def test_method_location_and_behavior_keep_independent_dedup_scope(self):
        scope = {"method": "POST", "location": "body"}
        self.assertFalse(scoring._prior_matches_scope({"method": "GET", "location": "query"}, scope))
        self.assertTrue(scoring._prior_matches_scope({"method": "POST", "location": "body"}, scope))
        self.assertFalse(scoring._prior_matches_behavior({"behavior": "ssrf_redirect_control"},
                                                        "ssrf_hostname_control"))
        baseline = item(test_parameter="host", test_location="body")
        self.assertNotEqual(hypotheses.candidate_id(baseline),
                            hypotheses.candidate_id({**baseline, "test_location": "query"}))
        self.assertNotEqual(coverage.coverage_key("p", "h", "/check", "WATCH_SSRF", "host",
                                                 "ssrf_hostname_control", method="POST", location="body"),
                            coverage.coverage_key("p", "h", "/check", "WATCH_SSRF", "host",
                                                 "ssrf_hostname_control", method="GET", location="query"))

    def test_same_named_query_and_body_inputs_keep_distinct_coverage(self):
        record = observed()
        record["endpoint"] += "?host=example.com"
        intel.attach_request_metadata(
            record, body=record["request_body_template"],
            request_content_type=record["request_content_type"],
            response_body='{"host":"example.com","addresses":["93.184.216.34"]}',
            request_evidence=[str(REQUEST)], response_evidence=[str(RESPONSE)], role="baseline")
        candidate = item(intel=record)
        covered = {"scoped_behaviors": {
            ("fixture.test", "/api/check-host.php", "WATCH_SSRF", "host",
             "ssrf_hostname_control", "POST", "query"): {"tested": True}}}
        self.assertEqual(scoring._choose_test_parameter(candidate, "WATCH_SSRF", covered, []), "host")
        self.assertEqual(candidate["test_location"], "body")

    def test_task_creation_preserves_selected_request_metadata(self):
        candidate = item(test_parameter="host", test_method="POST", test_location="body",
                         test_input_type="hostname", priority=60, requires_auth=False,
                         test_behavior="ssrf_hostname_control", quality_gate={"ok": True},
                         test_request_provenance=observed()["request_provenance"])
        with mock.patch.object(scoring.tasks, "create", return_value=({}, True)) as create:
            scoring.create_task(candidate)
        metadata = create.call_args.kwargs["metadata"]
        self.assertEqual((metadata["test_method"], metadata["test_location"], metadata["test_input_type"]),
                         ("POST", "body", "hostname"))
        self.assertEqual(metadata["test_request_provenance"]["request_evidence"], [str(REQUEST)])


if __name__ == "__main__":
    unittest.main()
