"""A releasable security hypothesis needs measured discrimination, not a 200.

These regressions pin the historical failure: the Wien public form returned
HTTP 200 with an observed ``path`` input and was dispatched with
``quality_gate.ok=True`` even though no control/differential existed yet.
Ranking an interesting surface and releasing a test are separate decisions.
"""
from __future__ import annotations

import unittest

from bughunt import hypotheses


def _record(**overrides):
    record = {
        "program": "wien", "host": "mein.wien.gv.at",
        "observation_level": "http_verified", "observed_status": 200,
        "content_type": "text/html",
        "endpoint": ("https://mein.wien.gv.at/formularserver-mw/user/formular.aspx"
                     "?path=(mw%2fstandard)&pid=06a2e3ecbb6b4302b4f134a505de83b8"),
        "observed_parameters": ["path", "pid"],
        "observed_request_parameters": ["path", "pid"],
        "observed_body_parameters": [],
        "confidence_score": 0.88,
        "known_functionality": "Web page: Kontaktformular",
        "evidence_path": "/tmp/not-real-evidence.txt",
    }
    record.update(overrides)
    return record


def _item(category="WATCH_INJECTION", **overrides):
    item = {
        "program_name": "wien", "subdomain": "mein.wien.gv.at",
        "category": category, "test_parameter": "path",
        "test_location": "query", "test_method": "GET", "priority": 60,
        "endpoint": ("https://mein.wien.gv.at/formularserver-mw/user/formular.aspx"
                     "?path=(mw%2fstandard)"),
        "vulnerability_hypothesis": "the path selector may leave its namespace",
        "attack_preconditions": "anonymous public form is reachable",
        "proposed_safe_test": "record a baseline, then one control; stop after one probe",
        "expected_secure_behavior": "malformed input is rejected with a targeted validation error",
        "baseline_plan": "record the unmodified form, then one benign control",
        "validation_criteria": "targeted validation error and no interpreter error",
        "intel": _record(),
    }
    item.update(overrides)
    return item


class ProcessingControlTests(unittest.TestCase):
    def test_http_200_with_observed_input_is_not_releasable(self):
        item = _item()
        self.assertTrue(hypotheses.needs_processing_control(item))
        self.assertEqual(hypotheses.control_missing(item),
                         ["baseline_and_control_for_selected_input"])

    def test_measured_differential_releases_the_gate(self):
        item = _item(intel=_record(input_behavior_evidence=[{
            "parameter": "path", "location": "query", "method": "GET",
            "behavior": "input_fallback_or_rejection",
            "input_behavior_observed": True, "response_changed": True}]))
        self.assertFalse(hypotheses.needs_processing_control(item))

    def test_semantic_oracle_measured_releases_the_gate(self):
        self.assertFalse(hypotheses.needs_processing_control(
            _item(intel=_record(semantic_oracle=True))))

    def test_correlated_server_side_signal_is_an_ssrf_control(self):
        item = _item("WATCH_SSRF", intel=_record(
            observed_network_inputs=[{"name": "host", "input_type": "hostname",
                                      "processing_evidence": {"kind": "x"}}]))
        self.assertFalse(hypotheses.needs_processing_control(item))

    def test_categories_without_input_processing_claims_are_unaffected(self):
        for category in ("WATCH_IDOR_BAC", "WATCH_MASS_ASSIGNMENT",
                         "WATCH_BUSINESS_LOGIC", "WATCH_FILE_UPLOAD"):
            with self.subTest(category=category):
                self.assertFalse(hypotheses.needs_processing_control(
                    _item(category)))

    def test_discovery_and_test_tasks_are_not_gated(self):
        self.assertFalse(hypotheses.needs_processing_control(
            _item(created_by="workflow-discovery")))
        self.assertFalse(hypotheses.needs_processing_control(_item(test_mode=True)))
        self.assertFalse(hypotheses.needs_processing_control(
            _item(_weak_param_discovery=True)))


class DiscriminationContractTests(unittest.TestCase):
    def test_contract_reports_each_missing_fact_for_a_200_only_endpoint(self):
        contract = hypotheses.discrimination_contract(_item())
        self.assertIn("security_boundary", contract["missing"])
        self.assertFalse(contract["complete"])

    def test_release_decision_separates_ranking_from_sufficiency(self):
        decision = hypotheses.release_decision(_item())
        self.assertTrue(decision["rank_eligible"])
        self.assertFalse(decision["evidence_sufficient"])
        self.assertIn("baseline_and_control_for_selected_input", decision["missing"])

    def test_verified_input_requires_a_verified_exchange(self):
        item = _item(intel=_record(observation_level="crawl_reference"))
        fact = hypotheses.verified_input(item)
        self.assertFalse(fact["present"])

    def test_cross_account_boundary_needs_two_principals(self):
        one = hypotheses.security_boundary(_item())
        self.assertFalse(one["present"])
        two = hypotheses.security_boundary(_item(auth_level="two_principal",
                                                 owner_account="other"))
        self.assertTrue(two["present"])

    def test_execution_plan_needs_explicit_stop_and_budget(self):
        without_budget = hypotheses.execution_plan(_item())
        self.assertFalse(without_budget["present"])
        with_budget = hypotheses.execution_plan(
            _item(budget={"max_requests": 3}))
        self.assertTrue(with_budget["present"])

    def test_a_full_contract_is_complete(self):
        item = _item(
            auth_level="two_principal", owner_account="other",
            budget={"max_requests": 3},
            intel=_record(input_behavior_evidence=[{
                "parameter": "path", "location": "query", "method": "GET",
                "behavior": "input_fallback_or_rejection",
                "input_behavior_observed": True, "response_changed": True}]))
        contract = hypotheses.discrimination_contract(item)
        self.assertTrue(contract["complete"], contract["missing"])


if __name__ == "__main__":
    unittest.main()
