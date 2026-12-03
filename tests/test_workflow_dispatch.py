"""An eligible workflow must reach its specialist; an ineligible one must not.

These use a synthetic eligible ledger document and mock the Task layer, so no
target traffic, no production task and no finding is created.
"""
from __future__ import annotations

import unittest
from unittest import mock

from bughunt import capacity, workflows


def _document(**overrides):
    document = {
        "workflow_id": "wf_test_eligible",
        "program": "zz-workflow",
        "host": "app.zz-workflow.test",
        "account": "alice",
        "surface": "https://app.zz-workflow.test/account/roles?userId=1",
        "kind": "authorization_role_read",
        "security_boundary": "same primary account, different role assignment",
        "prior_outcome": "INCONCLUSIVE",
        "selectivity": {"score": 92, "reasons": ["resource:role_assignments"]},
        "principal": {"accounts": ["alice", "bob"], "verified": True},
        "requests": [{"method": "GET", "path": "/account/roles",
                      "query_inputs": ["userId"]}],
        "responses": [{"status": 200, "content_type": "application/json"}],
        "resources": [{"kind": "role_assignments", "ref": "rid_1",
                       "owner_field": "id"},
                      {"kind": "role_assignments", "ref": "rid_2",
                       "owner_field": "id"}],
        "outcome": {"state": "INCONCLUSIVE"},
    }
    document.update(overrides)
    return document


class EligibleWorkflowDispatchTests(unittest.TestCase):
    def test_item_is_built_only_from_observed_facts(self):
        item = workflows.hypothesis_item(_document())
        self.assertIsNotNone(item)
        self.assertEqual(item["program_name"], "zz-workflow")
        self.assertEqual(item["endpoint"],
                         "https://app.zz-workflow.test/account/roles?userId=1")
        self.assertEqual(item["path"], "/account/roles")
        self.assertEqual(item["test_parameter"], "userId")
        self.assertEqual(item["category"], "WATCH_IDOR_BAC")
        self.assertEqual(item["auth_level"], "two_principal")
        self.assertEqual(item["owner_account"], "bob")
        # The exact observed request path, never a generated sibling.
        self.assertNotIn("invented", item["endpoint"])

    def test_no_item_without_an_observed_request(self):
        self.assertIsNone(workflows.hypothesis_item(
            _document(requests=[])))

    def test_no_item_without_a_resource_kind(self):
        self.assertIsNone(workflows.hypothesis_item(
            _document(resources=[], kind="account_list")))

    def test_eligible_workflow_creates_a_specialist_task_once(self):
        with mock.patch.object(workflows, "entry_candidates",
                               return_value=[_document()]), \
                mock.patch("bughunt.workflows.db.tasks") as tasks, \
                mock.patch.object(capacity, "create_item",
                                  return_value={"ok": True,
                                                "task_id": "T-WF-1"}) as create, \
                mock.patch.object(workflows.db, "application_workflows") as ledger:
            tasks.return_value.find_one.return_value = None
            created = workflows.ensure_eligible_hypotheses(limit=1)
        self.assertEqual([row["task_id"] for row in created], ["T-WF-1"])
        self.assertEqual(create.call_args.args[0]["workflow_id"], "wf_test_eligible")
        ledger.return_value.update_one.assert_called_once()

    def test_same_workflow_revision_is_not_dispatched_twice(self):
        with mock.patch.object(workflows, "entry_candidates",
                               return_value=[_document()]), \
                mock.patch("bughunt.workflows.db.tasks") as tasks, \
                mock.patch.object(capacity, "create_item") as create:
            tasks.return_value.find_one.return_value = {"task_id": "T-WF-OLD"}
            created = workflows.ensure_eligible_hypotheses(limit=1)
        self.assertEqual(created, [])
        create.assert_not_called()

    def test_ineligible_item_becomes_discovery_not_a_test(self):
        with mock.patch.object(workflows, "entry_candidates",
                               return_value=[_document()]), \
                mock.patch("bughunt.workflows.db.tasks") as tasks, \
                mock.patch.object(capacity, "create_item", return_value={
                    "ok": False, "reason": "input_processing_not_measured",
                    "discovery_task_id": "T-DISC-1"}), \
                mock.patch.object(workflows.db, "application_workflows"):
            tasks.return_value.find_one.return_value = None
            created = workflows.ensure_eligible_hypotheses(limit=1)
        self.assertEqual(created[0]["task_id"], "T-DISC-1")
        self.assertTrue(created[0]["discovery"])

    def test_negative_outcome_is_not_reconverted(self):
        with mock.patch.object(workflows, "entry_candidates",
                               return_value=[_document(outcome={"state": "NEGATIVE"})]), \
                mock.patch.object(capacity, "create_item") as create:
            created = workflows.ensure_eligible_hypotheses(limit=1)
        self.assertEqual(created, [])
        create.assert_not_called()


class WorkflowQualityReportTests(unittest.TestCase):
    def test_report_counts_only_evidence_backed_facts(self):
        fake_workflows = mock.MagicMock()
        fake_workflows.find.return_value = [_document()]
        fake_tasks = mock.MagicMock()
        fake_tasks.find.return_value = [
            {"task_id": "T-A", "metadata": {"workflow_discovery": True}},
            {"task_id": "T-B", "result": {"test_validity": {
                "security_behavior_reached": True,
                "hypothesis_evaluated": True, "status": "VALID_NEGATIVE"}}},
        ]
        fake_findings = mock.MagicMock()
        fake_findings.find.return_value = []
        fake_db = mock.MagicMock()
        fake_db.__getitem__ = lambda self, name: fake_workflows
        with mock.patch("bughunt.workflows.db.db", return_value=fake_db), \
                mock.patch("bughunt.workflows.db.tasks", return_value=fake_tasks), \
                mock.patch("bughunt.workflows.db.findings", return_value=fake_findings), \
                mock.patch.object(workflows, "summary", return_value={
                    "importers": {"browser_capture": 1}, "outcomes": {},
                    "fresh_observations": 0}):
            report = workflows.quality_report()
        self.assertEqual(report["specialist_investigations"], 1)
        self.assertEqual(report["security_behavior_reached"], 1)
        self.assertEqual(report["valid_negatives"], 1)
        self.assertEqual(report["discovery_reads"], 1)
        self.assertEqual(report["independently_confirmed_findings"], 0)


class LiveObservationImporterTests(unittest.TestCase):
    def test_meaningful_application_surface_is_kept(self):
        self.assertTrue(workflows._live_surface_meaningful(
            {}, "/api/orders", ["order_id"], [], []))
        self.assertTrue(workflows._live_surface_meaningful(
            {}, "/shop", [], [{"parameter": "q"}], []))

    def test_docs_assets_oauth_and_shells_are_not_workflows(self):
        for path in ("/help/job-seekers/articles/{id}",
                     "/knowledge/digicert-root-certificates",
                     "/auth/realms/sr4/protocol/openid-connect/auth",
                     "/theme/image.php/norse/core/x/i/user",
                     "/dist/js/pages/address.service.mjs"):
            with self.subTest(path=path):
                self.assertFalse(workflows._live_surface_meaningful(
                    {}, path, [], [], []))

    def test_config_shell_without_behaviour_or_input_is_excluded(self):
        self.assertFalse(workflows._live_surface_meaningful(
            {}, "/imauth/api/v1/environment/config", [], [], []))

    def test_only_semantic_controls_justify_an_input_hypothesis(self):
        reflection_only = {"controls": [{
            "parameter": "q", "semantic_effect": "input_fallback_or_rejection",
            "response_changed": True}], "principal": {"authenticated": False}}
        self.assertIsNone(workflows._control_for(reflection_only, "q"))
        semantic = {"controls": [{
            "parameter": "artikel",
            "semantic_effect": "distinct_application_object",
            "response_changed": True}], "principal": {"authenticated": False}}
        self.assertIsNotNone(workflows._control_for(semantic, "artikel"))

    def test_anonymous_surface_without_semantic_control_yields_no_item(self):
        document = {
            "workflow_id": "wf_reflect", "program": "p", "host": "h",
            "surface": "https://h/suche?q=x", "kind": "observed_surface",
            "principal": {"authenticated": False, "verified": True},
            "requests": [{"method": "GET", "path": "/suche",
                          "query_inputs": ["q"]}],
            "responses": [{"status": 200}],
            "resources": [],
            "controls": [{"parameter": "q",
                          "semantic_effect": "input_fallback_or_rejection",
                          "response_changed": True}],
        }
        self.assertIsNone(workflows.hypothesis_item(document))

    def test_semantic_control_yields_an_anonymous_input_item(self):
        document = {
            "workflow_id": "wf_sem", "program": "wien", "host": "h",
            "surface": "https://h/start.aspx?Artikel=1", "kind": "observed_surface",
            "principal": {"authenticated": False, "verified": True},
            "requests": [{"method": "GET", "path": "/start.aspx",
                          "query_inputs": ["Artikel"]}],
            "responses": [{"status": 200}],
            "resources": [], "selectivity": {"score": 35},
            "controls": [{"parameter": "Artikel",
                          "semantic_effect": "distinct_application_object",
                          "response_changed": True, "evidence": ["/e"]}],
        }
        item = workflows.hypothesis_item(document)
        self.assertIsNotNone(item)
        self.assertEqual(item["category"], "WATCH_INJECTION")
        self.assertEqual(item["test_parameter"], "Artikel")
        self.assertFalse(item["requires_auth"])
        self.assertEqual(item["auth_level"], "anonymous")

    def test_live_observation_marked_fresh_only_inside_window(self):
        fresh = workflows._provenance({
            "importer": "live_observation", "evidence_level": "live_observation",
            "observed_at": workflows.db.iso(), "principal": {"basis": "x"}})
        self.assertTrue(fresh["is_fresh_observation"])
        old = workflows._provenance({
            "importer": "live_observation", "evidence_level": "live_observation",
            "observed_at": "2026-10-01T00:00:00+00:00", "principal": {"basis": "x"}})
        self.assertFalse(old["is_fresh_observation"])


class WorkflowExhaustionTests(unittest.TestCase):
    def test_exhausted_hypothesis_is_not_dispatched_from_the_workflow_lane(self):
        document = _document(surface="https://app.zz-workflow.test/account/roles")
        item = workflows.hypothesis_item(document)
        exhausted = {"blocked_automatic": True, "reason": "tested_with_evidence",
                     "task_ids": ["T-old"]}
        with mock.patch.object(workflows, "entry_candidates",
                               return_value=[document]), \
                mock.patch.object(workflows, "_exhausted", return_value=exhausted), \
                mock.patch.object(capacity, "create_item") as create, \
                mock.patch.object(workflows.db, "application_workflows"):
            created = workflows.ensure_eligible_hypotheses(limit=1)
        self.assertEqual(created, [])
        create.assert_not_called()
        self.assertIsNotNone(item)

    def test_unscoped_history_never_falls_back_to_other_parameters(self):
        # A row for a different parameter must not evidence this hypothesis.
        item = {"category": "WATCH_INJECTION", "test_parameter": "alpha",
                "test_behavior": "injection_quote", "test_method": "GET",
                "test_location": "query",
                "intel": {"evidence_path": "/e"}}
        document = {"program": "zz", "host": "h"}
        prior = {("h", "/p", "WATCH_INJECTION"): [{
            "task_id": "T-other", "parameter": "beta", "tested": True,
            "coverage_eligible": True, "behavior": "injection_json_quote",
            "method": "GET", "location": "query"}]}
        with mock.patch("bughunt.scoring._existing_task_index",
                        return_value=(set(), set(), prior)):
            decision = workflows._exhausted(document, {**item, "path": "/p"})
        self.assertFalse(decision["blocked_automatic"])


if __name__ == "__main__":
    unittest.main()
