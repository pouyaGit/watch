"""A specialist Task is released only when it names the input it mutates.

Pins the 2026-11-12 duplicate: ``T-20261112-deeded`` was created minutes after
``T-20261112-eea54c`` on the same endpoint, with ``parameter=''`` and the
200-request default budget.  The research lane read ``doc['test_parameter']``
while ``bb research add`` stores the investigated input as ``doc['parameter']``,
so the declared input was dropped, the quality gate reopened on the retained
observation, and the brief said "Test parameter: endpoint-level".

These regressions are offline: they exercise the release decision and the
documented budget transforms, and never contact a target.
"""
from __future__ import annotations

import unittest

from bughunt import capacity, guard_server, hypotheses, scoring


def _research_doc(**overrides):
    doc = {
        "title": "SSL checker host-check SSRF",
        "topic": "SSRF",
        "program": "digicert",
        "host": "www.digicert.com",
        "endpoint": "https://www.digicert.com/api/check-host.php",
        "path": "/api/check-host.php",
        "category": "WATCH_SSRF",
        "parameter": "host",
        "confidence": 0.8,
        "created_at": "2026-11-05 11:57:35.787000",
    }
    doc.update(overrides)
    return doc


def _ssrf_item(parameter="host"):
    return {
        "program_name": "digicert", "subdomain": "www.digicert.com",
        "endpoint": "https://www.digicert.com/api/check-host.php",
        "path": "/api/check-host.php",
        "normalized_path": "/api/check-host.php",
        "category": "WATCH_SSRF", "test_parameter": parameter,
        "test_location": "body", "test_method": "POST",
        "test_behavior": "ssrf_hostname_control",
        "priority": 78, "params": [], "body_params": ["host", "order_id"],
        "tech": [], "evidence": [],
        "intel": {
            "observation_level": "http_verified", "observed_status": 200,
            "observed_parameters": [], "observed_body_parameters": ["host", "order_id"],
            "observed_network_inputs": [{"name": "host", "location": "body",
                                         "method": "POST", "input_type": "hostname"}],
        },
    }


class ResearchLanePreservesDeclaredInputTests(unittest.TestCase):
    def test_bb_research_add_records_parameter_as_parameter(self):
        # The CLI writes ``parameter``; the lane must read that field.
        doc = _research_doc()
        self.assertEqual(doc.get("parameter"), "host")
        self.assertIsNone(doc.get("test_parameter"))

    def test_release_rejects_a_probe_with_no_selected_input(self):
        gap = capacity.specialist_task_gap(_ssrf_item(parameter=""))
        self.assertIsNotNone(gap)
        self.assertEqual(gap["reason"], "observed_test_parameter_not_selected")
        self.assertEqual(gap["action"], "enrichment")

    def test_release_accepts_a_named_observed_input(self):
        self.assertIsNone(capacity.specialist_task_gap(_ssrf_item()))

    def test_authorization_classes_do_not_need_a_named_input(self):
        # IDOR/BOLA, business logic and upload are identified by their object or
        # state transition, not by one parameter.
        for category in ("WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC",
                         "WATCH_MASS_ASSIGNMENT", "WATCH_FILE_UPLOAD"):
            with self.subTest(category=category):
                item = {"category": category, "test_parameter": "",
                        "subdomain": "app.example.test",
                        "endpoint": "https://app.example.test/object/1"}
                self.assertIsNone(capacity.specialist_task_gap(item))

    def test_test_mode_and_non_security_work_are_unaffected(self):
        self.assertIsNone(capacity.specialist_task_gap(
            _ssrf_item(parameter=""), is_test=True))
        self.assertIsNone(capacity.specialist_task_gap(
            {"category": "WATCH_ENRICHMENT", "test_parameter": ""}))


class BudgetInheritanceTests(unittest.TestCase):
    def test_explicit_zero_survives_the_workflow_transform(self):
        # ``x or y`` widened an explicit 0 to the 200-request default.
        self.assertEqual(
            scoring._explicit_int(0, None, default=200), 0)
        self.assertEqual(
            scoring._explicit_int(None, 0, default=200), 0)

    def test_small_measured_budget_is_never_widened(self):
        self.assertEqual(
            scoring._explicit_int(None, 3, default=200), 3)
        self.assertEqual(
            scoring._explicit_int(3, 200, default=200), 3)

    def test_absent_budget_falls_back_to_the_default(self):
        self.assertEqual(scoring._explicit_int(None, None, default=200), 200)
        self.assertEqual(scoring._explicit_int("", "", default=45), 45)

    def test_guard_never_grants_a_request_above_an_explicit_zero(self):
        self.assertEqual(guard_server.budget_limit(
            {"budget": {"max_requests": 0}}, False), 0)

    def test_guard_caps_a_measured_budget_verbatim(self):
        self.assertEqual(guard_server.budget_limit(
            {"budget": {"max_requests": 3}}, False), 3)

    def test_guard_keeps_the_global_ceiling_for_large_values(self):
        self.assertLessEqual(guard_server.budget_limit(
            {"budget": {"max_requests": 100000}}, False),
            guard_server.TOTAL_LIMIT)


class DuplicateStrategyTests(unittest.TestCase):
    def test_same_experiment_on_the_same_input_is_one_strategy(self):
        first = _ssrf_item()
        repeat = _ssrf_item()
        self.assertEqual(hypotheses.strategy_identity(first),
                         hypotheses.strategy_identity(repeat))

    def test_a_different_input_is_a_different_experiment(self):
        self.assertNotEqual(hypotheses.strategy_identity(_ssrf_item("host")),
                            hypotheses.strategy_identity(_ssrf_item("order_id")))

    def test_absent_input_is_not_a_distinct_experiment(self):
        # An empty parameter is a *missing* selection, not a new strategy: it
        # must not license a second Task on a surface already executed for the
        # same named input.
        self.assertNotEqual(hypotheses.strategy_identity(_ssrf_item("")),
                            hypotheses.strategy_identity(_ssrf_item("host")))

    def test_repeat_without_new_evidence_is_blocked(self):
        prior = [{
            "task_id": "T-20261112-eea54c", "category": "WATCH_SSRF",
            "status": "completed", "tested": True,
            "coverage_eligible": False, "validity_status": "INCONCLUSIVE",
            "parameter": "host", "parameters": ["host", "order_id"],
            "behavior": "ssrf_hostname_control",
            "method": "POST", "location": "body",
            "strategy_id": hypotheses.strategy_identity(_ssrf_item()),
            "evidence_fingerprint": hypotheses.evidence_fingerprint(_ssrf_item()),
        }]
        decision = scoring.execution_dedup_decision(prior, _ssrf_item())
        self.assertTrue(decision["blocked_automatic"])
        self.assertEqual(decision["reason"], "strategy_already_executed")


class ControlScopeTests(unittest.TestCase):
    """A control measured on one input must not release a different input."""

    def _item(self, parameter):
        return {
            "program_name": "dell", "subdomain": "outlet.us.dell.com",
            "category": "WATCH_INJECTION",
            "endpoint": "https://outlet.us.dell.com/GDOOnline/api/Search/GetSearchResults",
            "test_parameter": parameter, "test_location": "body",
            "test_method": "POST",
            "intel": {
                "observation_level": "http_verified", "observed_status": 200,
                "observed_parameters": [],
                "observed_body_parameters": ["localChannel", "sortOrder"],
                "input_behavior_evidence": [{
                    "parameter": "localchannel", "location": "body",
                    "method": "POST", "behavior": "observed_input_differential",
                    "input_behavior_observed": True, "response_changed": True,
                }],
            },
        }

    def test_a_control_on_another_input_does_not_release_this_probe(self):
        item = self._item("sortorder")
        self.assertTrue(hypotheses.needs_processing_control(item))
        self.assertEqual(hypotheses.control_missing(item),
                         ["baseline_and_control_for_selected_input"])

    def test_a_control_on_the_selected_input_does_release_it(self):
        item = self._item("localchannel")
        self.assertFalse(hypotheses.needs_processing_control(item))

    def test_an_unattributable_legacy_control_still_counts(self):
        # A capture that records no parameter cannot be narrowed further, and
        # the conservative reading is that it describes the observed input.
        item = self._item("sortorder")
        item["intel"]["input_behavior_evidence"] = [{
            "behavior": "input_fallback_or_rejection",
            "input_behavior_observed": True, "response_changed": True}]
        self.assertFalse(hypotheses.needs_processing_control(item))


class ObservationFreshnessTests(unittest.TestCase):
    """A research note's embedded snapshot must not outrank the live record."""

    def test_a_newer_live_record_wins(self):
        stale = {"observed_status": 200, "authentication_required": False,
                 "last_observed": "2026-11-06 05:53:20.372000"}
        live = {"observed_status": 403, "authentication_required": True,
                "last_observed": "2026-11-08 06:44:37.532000"}
        self.assertTrue(scoring._newer_observation(live, stale))
        self.assertFalse(scoring._newer_observation(stale, live))

    def test_an_identical_timestamp_is_not_an_improvement(self):
        row = {"observed_status": 200, "last_observed": "2026-11-08 06:44:37.532000"}
        self.assertFalse(scoring._newer_observation(row, dict(row)))

    def test_a_missing_timestamp_cannot_claim_freshness(self):
        self.assertFalse(scoring._newer_observation(
            {"observed_status": 200}, {"observed_status": 403,
                                       "last_observed": "2026-11-08"}))

    def test_an_absent_current_record_is_replaced(self):
        self.assertTrue(scoring._newer_observation(
            {"observed_status": 403, "last_observed": "2026-11-08"}, None))
        self.assertFalse(scoring._newer_observation({}, None))


class BriefTests(unittest.TestCase):
    def test_brief_never_promises_an_endpoint_level_probe(self):
        brief = scoring.build_brief(_ssrf_item(parameter=""))
        self.assertNotIn("Test parameter: endpoint-level", brief)
        self.assertIn("NOT SELECTED", brief)

    def test_brief_names_the_selected_input(self):
        brief = scoring.build_brief(_ssrf_item())
        self.assertIn("Test parameter: host", brief)


if __name__ == "__main__":
    unittest.main()
