"""Parameter-level evidence coverage and execution-dedup regressions."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bughunt import coverage, hypotheses, intel, scoring


def _item(**overrides) -> dict:
    item = {
        "program_name": "zz-param", "subdomain": "app.zz-param.test",
        "endpoint": "https://app.zz-param.test/search?term=watch&pFilter=x",
        "normalized_path": "/search", "category": "WATCH_INJECTION",
        "params": ["term", "pFilter"], "body_params": [], "methods": ["GET"],
    }
    item.update(overrides)
    return item


class ParameterIdentityTests(unittest.TestCase):
    def test_parameter_is_part_of_candidate_identity(self):
        term = hypotheses.candidate_id(_item(test_parameter="term"))
        pfilter = hypotheses.candidate_id(_item(test_parameter="pFilter"))
        self.assertNotEqual(term, pfilter)

    def test_payload_value_does_not_create_a_new_candidate(self):
        one = hypotheses.candidate_id(_item(
            endpoint="https://app.zz-param.test/search?term=watch", test_parameter="term"))
        two = hypotheses.candidate_id(_item(
            endpoint="https://app.zz-param.test/search?term=other", test_parameter="term"))
        self.assertEqual(one, two)

    def test_coverage_key_is_parameter_specific(self):
        a = coverage.coverage_key("p", "h", "/search", "WATCH_INJECTION", "term")
        b = coverage.coverage_key("p", "h", "/search", "WATCH_INJECTION", "pFilter")
        self.assertNotEqual(a, b)


class TestedParameterEvidenceTests(unittest.TestCase):
    def test_changed_request_parameter_is_inferred_from_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exchanges.log"
            path.write_text(
                "REQUEST: GET https://app.test/search?term=watch&pFilter=eyJhIjoxfQ%3D%3D\n"
                "STATUS: 200\n\n"
                "REQUEST: GET https://app.test/search?term=watch%27&pFilter=eyJhIjoxfQ%3D%3D\n"
                "STATUS: 200\n", encoding="utf-8")
            task = {
                "task_id": "T-param-1", "category": "WATCH_INJECTION",
                "endpoint": "https://app.test/search?term=watch&pFilter=eyJhIjoxfQ%3D%3D",
                "result": {"evidence": [str(path)], "details": {}},
            }
            self.assertEqual(coverage.tested_parameters(task), ["term"])

    def test_no_evidence_does_not_claim_crawl_parameters(self):
        task = {
            "task_id": "T-param-2", "category": "WATCH_INJECTION",
            "endpoint": "https://app.test/login?client_id=a&tab_id=b",
            "result": {}, "target_intel": {"observed_parameters": ["client_id", "tab_id"]},
        }
        self.assertEqual(coverage.tested_parameters(task), [])

    def test_search_parameter_fallback_for_legacy_injection_task(self):
        task = {
            "task_id": "T-param-3", "category": "WATCH_INJECTION",
            "endpoint": "https://app.test/catalog?sortBy=created&brandid=2",
            "result": {}, "target_intel": {},
        }
        self.assertEqual(coverage.tested_parameters(task), ["sortby"])


class ParameterDedupTests(unittest.TestCase):
    def test_unrelated_prior_parameter_does_not_block(self):
        prior = {"parameters": ["brandid"], "tested": True}
        self.assertFalse(scoring._prior_matches_parameter(prior, "term"))
        self.assertTrue(scoring._prior_matches_parameter(prior, "brandid"))

    def test_incomplete_legacy_scope_does_not_claim_every_input(self):
        prior = {"parameters": [], "tested": False, "evidence": []}
        self.assertFalse(scoring._prior_matches_parameter(prior, "term"))

    def test_tested_legacy_with_evidence_remains_conservative(self):
        prior = {"parameters": [], "tested": True,
                 "evidence": ["/tmp/evidence.txt"]}
        self.assertTrue(scoring._prior_matches_parameter(prior, "term"))

    def test_choose_skips_covered_and_tested_parameter(self):
        item = _item(intel={
            "endpoint": "https://app.zz-param.test/search?term=watch&pFilter=x",
            "observed_request_parameters": ["term", "pFilter"],
        })
        covered = {"parameters": {
            ("app.zz-param.test", "/search", "WATCH_INJECTION", "term"): {"task_id": "T1"},
        }}
        prior = [{"parameters": ["pFilter"], "tested": True}]
        # Both observed parameters are covered/prior-tested.  There is no new
        # input/behavior hypothesis, so return no test parameter.  Falling
        # back to "term" recreated the same test with a fresh evidence value
        # and was the root cause of the repeated partners.digicert.com tasks.
        self.assertEqual(
            scoring._choose_test_parameter(item, "WATCH_INJECTION", covered, prior),
            "")

    def test_insufficient_task_does_not_claim_other_observed_inputs(self):
        prior = {"parameter": "buid", "parameters": [], "tested": True,
                 "evidence": ["/tmp/e"], "coverage_eligible": False}
        self.assertTrue(scoring._prior_matches_parameter(prior, "buid"))
        self.assertFalse(scoring._prior_matches_parameter(prior, "localChannel"))

    def test_valid_negative_still_blocks_its_parameter(self):
        prior = {"parameter": "buid", "parameters": [], "tested": True,
                 "evidence": ["/tmp/e"], "coverage_eligible": True}
        self.assertTrue(scoring._prior_matches_parameter(prior, "buid"))

    def test_execution_dedup_allows_one_new_observation_after_insufficient(self):
        prior = [{"task_id": "T-insufficient", "status": "completed",
                  "tested": True, "coverage_eligible": False,
                  "conclusion": "TESTED_NEGATIVE",
                  "evidence_fingerprint": "old"}]
        item = {"program_name": "p", "subdomain": "h", "normalized_path": "/x",
                "endpoint": "https://h/x", "category": "WATCH_XSS",
                "intel": {"last_observed": "new", "observed_status": 200}}
        decision = scoring.execution_dedup_decision(prior, item)
        self.assertFalse(decision["blocked_automatic"])
        self.assertEqual(decision["reason"], "insufficient_new_evidence")

    def test_usable_params_reads_verified_intel_body_inputs(self):
        item = {"_observed_intel": {
            "observed_parameters": ["q"],
            "observed_body_parameters": ["country", "sortOrder"]}}
        params, body = scoring._usable_params(item)
        self.assertEqual(params, ["q"])
        self.assertIn("sortOrder", body)
        self.assertIn("country", body)

    def test_choose_returns_empty_for_repeated_xss_nonce_without_new_behavior(self):
        item = _item(
            category="WATCH_XSS",
            endpoint="https://partners.digicert.com/auth/saml2/idp/sso.ashx?SAMLRequest=new-nonce",
            normalized_path="/auth/saml2/idp/sso.ashx",
            params=["SAMLRequest"],
            intel={"endpoint": "https://partners.digicert.com/auth/saml2/idp/sso.ashx?SAMLRequest=new-nonce",
                   "observed_request_parameters": ["SAMLRequest"]})
        prior = [{
            "parameter": "SAMLRequest", "parameters": ["SAMLRequest"],
            "behavior": "xss_reflection", "method": "GET", "location": "query",
            "tested": False, "evidence": [], "status": "failed",
        }]
        self.assertEqual(
            scoring._choose_test_parameter(item, "WATCH_XSS", {}, prior), "")
        self.assertIsNotNone(scoring.execution_dedup_decision(prior, item))

    def test_choose_returns_the_uncovered_parameter(self):
        item = _item(intel={
            "endpoint": "https://app.zz-param.test/search?term=watch&pFilter=x",
            "observed_request_parameters": ["term", "pFilter"],
        })
        covered = {"parameters": {
            ("app.zz-param.test", "/search", "WATCH_INJECTION", "term"): {"task_id": "T1"},
        }}
        prior = []
        self.assertEqual(
            scoring._choose_test_parameter(item, "WATCH_INJECTION", covered, prior),
            "pFilter")


class BehaviorCoverageTests(unittest.TestCase):
    def test_behavior_changes_candidate_identity(self):
        quote = hypotheses.candidate_id(_item(test_parameter="brandid",
                                              test_behavior="injection_quote"))
        boolean = hypotheses.candidate_id(_item(test_parameter="brandid",
                                                 test_behavior="injection_boolean"))
        self.assertNotEqual(quote, boolean)

    def test_behavior_key_is_part_of_coverage_key(self):
        quote = coverage.coverage_key("p", "h", "/search", "WATCH_INJECTION",
                                      "brandid", "injection_quote")
        boolean = coverage.coverage_key("p", "h", "/search", "WATCH_INJECTION",
                                        "brandid", "injection_boolean")
        self.assertNotEqual(quote, boolean)

    def test_same_behavior_is_deduplicated_but_new_behavior_is_not(self):
        prior = {"parameters": ["brandid"], "behavior": "injection_quote",
                 "tested": True, "evidence": ["/tmp/e"]}
        self.assertTrue(scoring._prior_matches_behavior(prior, "injection_quote"))
        self.assertFalse(scoring._prior_matches_behavior(prior, "injection_boolean"))

    def test_generic_legacy_behavior_is_conservative(self):
        prior = {"parameters": ["brandid"], "behavior": "injection_generic",
                 "tested": True, "evidence": ["/tmp/e"]}
        self.assertTrue(scoring._prior_matches_behavior(prior, "injection_boolean"))

    def test_semantic_oracle_gate_blocks_search_injection(self):
        record = intel.build_record(
            program="p", host="app.test",
            endpoint="https://app.test/search?term=watch",
            discovery_source="http.observe", observed_status=200,
            observed_parameters=["term"], url_kind="observed",
            http_verified=True, confidence_score=0.9)
        record["known_functionality"] = "Search/catalog application interface"
        record["semantic_oracle"] = False
        gate = intel.quality_gate(record, _item())
        self.assertIn("semantic_processing_not_observed", gate["missing"])
        self.assertFalse(gate["ok"])


class BrowserBodyEvidenceTests(unittest.TestCase):
    def test_body_parameter_is_an_observed_input(self):
        record = intel.build_record(
            program="dell", host="app.test",
            endpoint="https://app.test/api/search", method="POST",
            discovery_source="browser.capture", observed_status=200,
            content_type="application/json", observed_parameters=[],
            observed_body_parameters=["filters", "query"], url_kind="observed",
            http_verified=True, confidence_score=0.9)
        record["known_functionality"] = "Search/catalog application interface"
        record["semantic_oracle"] = True
        self.assertEqual(record["observed_body_parameters"], ["filters", "query"])
        item = _item(test_parameter="filters")
        item.update({"vulnerability_hypothesis": "filter may reach an interpreter",
                     "baseline_plan": "record the unfiltered response",
                     "validation_criteria": "stable differential with the same body"})
        gate = intel.quality_gate(record, item)
        self.assertTrue(gate["ok"])

    def test_explicit_test_behavior_wins(self):
        task = {"category": "WATCH_INJECTION", "parameter": "filters",
                "test_behavior": "injection_json_filter",
                "result": {"details": {"test_coverage": "quote probe"}}}
        self.assertEqual(coverage.behavior_key(task), "injection_json_filter")


class WafPolicyDiscussionTests(unittest.TestCase):
    def test_policy_sentence_is_not_a_block(self):
        conclusion = coverage.conclusion_for(
            {}, status="completed",
            summary="WAF rule: BLOCKED_WAF only with sufficient signal, none present",
            audit={"tested_with_evidence": True},
            details={"conclusion": "TESTED_NEGATIVE"})
        self.assertEqual(conclusion, "TESTED_NEGATIVE")


if __name__ == "__main__":
    unittest.main()
