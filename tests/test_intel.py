"""Offline tests for target intelligence, priority weights and quality gates."""
from __future__ import annotations

import unittest

from bughunt import coverage, intel


class TargetIntelTests(unittest.TestCase):
    def _item(self, category="WATCH_SSRF"):
        return {
            "program_name": "zz-intel", "subdomain": "app.zz-intel.test",
            "endpoint": "https://app.zz-intel.test/auth?redirect_uri=https://app.zz-intel.test/cb",
            "path": "/auth", "category": category,
            "vulnerability_hypothesis": "redirect_uri may reach a server-side fetcher",
            "baseline_plan": "send the unmodified request first",
            "validation_criteria": "only a server-side callback hit confirms SSRF",
        }

    def test_observed_record_has_required_fields_and_high_confidence(self):
        record = intel.build_record(
            program="zz-intel", host="app.zz-intel.test",
            endpoint="https://app.zz-intel.test/auth?redirect_uri=x",
            discovery_source="watch.http", observed_status=200,
            content_type="text/html", observed_parameters=["redirect_uri"],
            title="Sign in", supporting_evidence=["http status 200"],
            url_kind="observed")
        for field in ("program", "host", "normalized_endpoint", "method",
                      "discovery_source", "last_observed", "observed_status",
                      "content_type", "observed_parameters",
                      "authentication_required", "authentication_origin",
                      "known_functionality", "supporting_evidence",
                      "confidence_score", "previously_tested_hypotheses"):
            self.assertIn(field, record)
        self.assertGreaterEqual(record["confidence_score"], 0.7)
        self.assertEqual(record["url_kind"], "observed")

    def test_inferred_or_404_target_cannot_pass_the_gate(self):
        inferred = intel.build_record(
            program="zz-intel", host="app.zz-intel.test",
            endpoint="https://app.zz-intel.test/guess", discovery_source="name",
            url_kind="inferred", confidence_score=0.2)
        gate = intel.quality_gate(inferred, self._item())
        self.assertFalse(gate["ok"])
        self.assertIn("endpoint_not_observed", gate["missing"])
        self.assertEqual(gate["action"], "enrichment")

        missing = intel.build_record(
            program="zz-intel", host="app.zz-intel.test",
            endpoint="https://app.zz-intel.test/missing", discovery_source="watch.http",
            observed_status=404, observed_parameters=["redirect_uri"],
            url_kind="observed", confidence_score=0.9)
        gate = intel.quality_gate(missing, self._item())
        self.assertFalse(gate["ok"])
        self.assertIn("endpoint_not_found", gate["missing"])

    def test_authenticated_target_without_session_is_deferred(self):
        record = intel.build_record(
            program="zz-intel", host="app.zz-intel.test",
            endpoint="https://app.zz-intel.test/api/user/1",
            discovery_source="watch.http", observed_status=200,
            content_type="application/json", observed_parameters=["user_id"],
            url_kind="observed", confidence_score=0.9,
            authentication_required=True)
        gate = intel.quality_gate(record, self._item("WATCH_IDOR_BAC"),
                                  session_ready=False, two_accounts=False)
        self.assertFalse(gate["ok"])
        self.assertEqual(gate["action"], "defer_auth")
        self.assertIn("auth_context_missing", gate["missing"])

    def test_weights_are_configurable_and_high_impact_scores_higher(self):
        item = self._item("WATCH_IDOR_BAC")
        record = intel.build_record(
            program="zz-intel", host="app.zz-intel.test",
            endpoint="https://app.zz-intel.test/api/user/1",
            discovery_source="openbot.browser", observed_status=200,
            content_type="application/json", observed_parameters=["user_id"],
            url_kind="observed", confidence_score=0.95,
            authentication_required=True)
        high = intel.score(record, "WATCH_IDOR_BAC", session_ready=True,
                           two_accounts=True)
        low = intel.score(record, "WATCH_XSS", session_ready=False,
                          two_accounts=False)
        self.assertGreater(high["score"], low["score"])
        self.assertEqual(set(high["components"]),
                         {"business_impact", "existence", "auth_context",
                          "testability", "freshness", "coverage"})
        custom = intel.score(record, "WATCH_IDOR_BAC", session_ready=True,
                             two_accounts=True,
                             weights={"business_impact": 100, "existence": 0,
                                      "auth_context": 0, "testability": 0,
                                      "freshness": 0, "coverage": 0})
        self.assertEqual(custom["score"], high["components"]["business_impact"])

    def test_result_contract_lists_missing_evidence_fields(self):
        missing = coverage.result_contract_missing({"observed_behavior": "x"})
        self.assertIn("baseline_request", missing)
        self.assertIn("test_request", missing)
        self.assertIn("conclusion", missing)
        complete = coverage.result_contract_missing({
            "baseline_request": "GET /", "test_request": "GET /?q=1",
            "actual_response": "HTTP 200", "expected_behavior": "encoded",
            "observed_behavior": "reflected", "test_coverage": "one parameter",
            "conclusion": "TESTED_NEGATIVE", "confidence": 0.7})
        self.assertEqual(complete, [])

    def test_inconclusive_history_is_not_scored_as_negative_coverage(self):
        self.assertEqual(intel._coverage_component([{
            "tested": True, "conclusion": "INCONCLUSIVE",
            "test_validity": "INCONCLUSIVE"}]), 65)
        self.assertEqual(intel._coverage_component([{
            "tested": True, "conclusion": "TESTED_NEGATIVE",
            "coverage_eligible": True, "test_validity": "VALID_NEGATIVE"}]), 40)
        self.assertEqual(intel._coverage_component([{
            "tested": False, "conclusion": "BLOCKED_AUTH",
            "test_validity": "BLOCKED_BEFORE_EVALUATION"}]), 75)


if __name__ == "__main__":
    unittest.main()
