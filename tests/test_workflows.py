from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import workflows

CAPTURE = """BROWSER_SURFACE https://example.test/myaccount/profile
final: https://example.test/myaccount/profile
status: 200
identity_match: true
API_REQUEST 1 GET /shopapi/getusercontext query_names=['_'] content_type=
API_REQUEST 2 GET /buyer/ma-payments/api/app/manifest query_names=[] content_type=
API_REQUEST 3 GET /buyer/ma-payments/api/ThreeDSSecure/getCreditCards query_names=[] content_type=
API_REQUEST 4 GET /buyer/ma-addresses/api/list query_names=[] content_type=
API_RESPONSE 1 status=200 GET /buyer/ma-addresses/api/list query_names=[] content_type=application/json shape={"type": "array", "count": 1, "item": {"id": "str", "ownerId": "str", "line1": "str"}}
API_RESPONSE 2 status=200 GET /shopapi/getusercontext query_names=['_'] content_type=application/json shape={"profileId": "str", "roleName": "str"}
API_RESPONSE 3 status=200 GET /buyer/ma-payments/api/app/manifest query_names=[] content_type=application/json shape={"type": "array", "count": 1, "item": {"html": "str", "selector": "str"}}
"""


class WorkflowCaptureTests(unittest.TestCase):
    def _capture(self, text: str, name: str = "20261104T160519-deadbe.txt"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name) / "example.test-tester"
        root.mkdir()
        path = root / name
        path.write_text(text)
        return path

    def test_pairs_by_method_and_path_not_completion_order(self):
        document = workflows.parse_capture(self._capture(CAPTURE))
        self.assertIsNotNone(document)
        self.assertTrue(document["identity_match"])
        requests = {(row["method"], row["path"]): row for row in document["requests"]}
        self.assertTrue(requests[("GET", "/shopapi/getusercontext")]["paired"])
        self.assertEqual(requests[("GET", "/shopapi/getusercontext")]["response_status"], 200)
        # The manifest response (ordinal 3) belongs to ordinal 2, not to
        # ordinal 3 which is the unpaired saved-card request.
        self.assertTrue(requests[("GET", "/buyer/ma-payments/api/app/manifest")]["paired"])
        self.assertFalse(requests[("GET", "/buyer/ma-payments/api/ThreeDSSecure/getCreditCards")]["paired"])

    def test_resource_requires_json_object_with_owner_field(self):
        document = workflows.parse_capture(self._capture(CAPTURE))
        kinds = {row["kind"] for row in document["resources"]}
        self.assertEqual(kinds, {"addresses"})
        address = document["resources"][0]
        self.assertIn("ownerId", address["owner_fields"])
        self.assertEqual(address["status"], 200)

    def test_no_unobserved_paths_are_invented(self):
        document = workflows.parse_capture(self._capture(CAPTURE))
        text = self._capture(CAPTURE).read_text()
        for request in document["requests"]:
            self.assertIn(request["path"], text)

    def test_missing_evidence_is_explicit(self):
        document = workflows.parse_capture(self._capture(CAPTURE))
        document["resources"] = []
        self.assertIn("owned_resource_missing", workflows._missing_evidence(document))
        document["resources"] = [{
            "kind": "addresses", "method": "GET", "path": "/x/{id}",
            "status": 200, "content_type": "application/json",
            "fields": ["id"], "owner_fields": [], "selector_inputs": []}]
        missing = workflows._missing_evidence(document)
        self.assertIn("explicit_owner_field_missing", missing)
        self.assertIn("selector_missing", missing)

    def test_unverified_capture_is_not_an_application_workflow(self):
        text = CAPTURE.replace("identity_match: true", "identity_match: false")
        document = workflows.parse_capture(self._capture(text))
        self.assertFalse(document["identity_match"])

    def test_merge_unions_sources_and_prefers_paired_request(self):
        first = workflows.parse_capture(self._capture(CAPTURE))
        second = workflows.parse_capture(self._capture(
            CAPTURE.replace("API_RESPONSE 2", "API_RESPONSE 9"), name="20261104T170000-feed00.txt"))
        merged = workflows._merge(first, second)
        self.assertEqual(len(merged["source_evidence"]), 2)
        self.assertTrue(all(isinstance(value, str) for value in merged["source_evidence"]))


class WorkflowDependencyTests(unittest.TestCase):
    def _document(self):
        return {
            "program": "p", "host": "h", "account": "a",
            "resources": [{"kind": "addresses", "owner_fields": ["ownerId"],
                           "selector_inputs": [], "path": "/x/{id}"}],
        }

    def test_host_cooldown_parks_workflow(self):
        with mock.patch.object(workflows.db, "utcnow") as now, \
                mock.patch("bughunt.coverage.host_blocked",
                           return_value={"until": "2026-11-13T08:10:39+00:00"}), \
                mock.patch("bughunt.readiness.session_readiness",
                           return_value={"state": "ACTIVE"}):
            now.return_value = workflows.datetime(2026, 11, 12, 9, 0, tzinfo=workflows.timezone.utc)
            dependency = workflows._dependency(self._document())
        self.assertEqual(dependency["kind"], "host_cooldown")

    def test_unusable_session_parks_workflow(self):
        with mock.patch("bughunt.coverage.host_blocked", return_value=None), \
                mock.patch("bughunt.readiness.session_readiness",
                           return_value={"state": "BLOCKED_BY_POLICY"}):
            dependency = workflows._dependency(self._document())
        self.assertEqual(dependency["kind"], "session_unusable")
        self.assertEqual(dependency["state"], "BLOCKED_BY_POLICY")

    def test_clear_dependency_is_eligible(self):
        with mock.patch("bughunt.coverage.host_blocked", return_value=None), \
                mock.patch("bughunt.readiness.session_readiness",
                           return_value={"state": "ACTIVE"}):
            dependency = workflows._dependency(self._document())
        self.assertEqual(dependency, {})


class WorkflowReconsiderationTests(unittest.TestCase):
    def test_next_surface_prefers_unpaired_resource_request(self):
        document = {"host": "h", "requests": [
            {"method": "GET", "path": "/buyer/ma-payments/api/app/manifest",
             "paired": True, "response_status": 200},
            {"method": "GET",
             "path": "/buyer/ma-payments/api/ThreeDSSecure/getCreditCards",
             "paired": False},
        ]}
        surface = workflows._next_surface(document)
        self.assertIsNotNone(surface)
        self.assertEqual(surface["path"], "/buyer/ma-payments/api/ThreeDSSecure/getCreditCards")
        self.assertEqual(surface["resource_kind"], "payment_methods")

    def test_next_surface_never_uses_placeholder_or_manifest(self):
        document = {"host": "h", "requests": [
            {"method": "GET", "path": "/x/{id}", "paired": False},
            {"method": "GET", "path": "/x/manifest", "paired": False},
            {"method": "GET", "path": "/x/orders", "paired": True,
             "response_status": 200},
        ]}
        self.assertIsNone(workflows._next_surface(document))

    def test_due_observation_respects_host_cooldown(self):
        document = {"workflow_id": "wf_x", "program": "dell", "host": "www.dell.com",
                    "account": "a", "surface": "s", "source_evidence": ["e"]}
        collection = mock.MagicMock()
        collection.find.return_value = [document]
        fake_db = mock.MagicMock()
        fake_db.__getitem__.return_value = collection
        with mock.patch("bughunt.workflows.db.db", return_value=fake_db), \
                mock.patch("bughunt.workflows._dependency",
                           return_value={"kind": "host_cooldown"}), \
                mock.patch("bughunt.tasks.create") as create:
            created = workflows.ensure_due_observations(limit=1)
        self.assertEqual(created, [])
        create.assert_not_called()


class WorkflowEvidenceIntegrationTests(unittest.TestCase):
    """Every importer must preserve provenance and never label history fresh."""

    def test_retained_digicert_matrix_is_historical_not_fresh(self):
        document = workflows.parse_digicert_matrix()
        if not document:
            self.skipTest("retained digicert matrix evidence is not present")
        self.assertEqual(document["evidence_level"], "retained_exchange")
        self.assertEqual(document["importer"], "digicert_matrix")
        self.assertEqual(len(document["resources"]), 2)
        cells = document["responses"][0]["cells"]
        self.assertEqual(len(cells), 4)
        for cell in cells:
            self.assertEqual(cell["status"], 200)
            self.assertTrue(cell["guard_request_ids"])
        provenance = workflows._provenance({**document, "importer": "digicert_matrix",
                                            "evidence_level": "retained_exchange"})
        self.assertFalse(provenance["is_fresh_observation"])
        self.assertTrue(provenance["historical"])
        self.assertTrue(provenance["observed_at"])

    def test_retained_wien_accounts_keeps_the_401_and_never_invents_objects(self):
        document = workflows.parse_wien_accounts()
        if not document:
            self.skipTest("retained wien account evidence is not present")
        self.assertEqual(document["resources"], [])
        self.assertEqual({row["status"] for row in document["responses"]}, {401})
        self.assertEqual(document["evidence_level"], "retained_exchange")

    def test_executed_wien_form_test_records_its_validity(self):
        document = workflows.parse_wien_form()
        if not document:
            self.skipTest("retained wien form evidence is not present")
        self.assertEqual(document["test"]["test_validity"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual({row["role"] for row in document["responses"]},
                         {"baseline", "control", "security_probe"})
        self.assertEqual(document["observed_alternate_inputs"]["path"],
                         ["(mw/standard)", "(mw/finanzen)"])

    def test_browser_capture_inside_window_is_the_only_fresh_source(self):
        fresh = workflows._provenance({
            "importer": "browser_capture", "evidence_level": "browser_capture",
            "captured_at": workflows.db.iso(), "source_evidence": ["x"]})
        self.assertTrue(fresh["is_fresh_observation"])
        historical = workflows._provenance({
            "importer": "browser_capture", "evidence_level": "browser_capture",
            "captured_at": "2026-11-04T16:05:19+00:00", "source_evidence": ["x"]})
        self.assertFalse(historical["is_fresh_observation"])

    def test_bootstrap_only_surface_ranks_below_a_real_object(self):
        bootstrap = {"requests": [
            {"method": "GET", "path": "/buyer/ma-payments/api/app/manifest"},
            {"method": "GET", "path": "/buyer/ma-payments/api/app/nginit"},
        ], "resources": []}
        object_workflow = {
            "requests": [{"method": "GET", "path": "/app/account/ui-api/v1/role"}],
            "resources": [{"kind": "user", "ref": "rid_1", "owner_field": "id"}],
            "principal": {"verified": True}}
        self.assertLess(workflows._selectivity(bootstrap)["score"],
                        workflows._selectivity(object_workflow)["score"])
        self.assertIn("bootstrap_or_config_surface",
                      workflows._selectivity(bootstrap)["reasons"])

    def test_role_boundary_resource_ranks_above_a_public_form(self):
        role = {"requests": [{"method": "GET",
                              "path": "/app/account/ui-api/v1/role"}],
                "resources": [{"kind": "role_assignments", "ref": "r1",
                               "owner_field": "id"}],
                "principal": {"verified": True}}
        public = {"requests": [{"method": "GET", "path": "/form.aspx"}],
                  "resources": [], "kind": "public_form",
                  "principal": {"verified": True}}
        self.assertGreater(workflows._selectivity(role)["score"],
                           workflows._selectivity(public)["score"])


class WorkflowFollowUpDisciplineTests(unittest.TestCase):
    def test_dependency_fingerprint_changes_only_when_a_value_changes(self):
        first = {"kind": "host_cooldown", "until": "2026-11-13T08:10:39+00:00"}
        same = {"kind": "host_cooldown", "until": "2026-11-13T08:10:39+00:00"}
        later = {"kind": "host_cooldown", "until": "2026-11-14T08:10:39+00:00"}
        self.assertEqual(workflows.dependency_fingerprint(first),
                         workflows.dependency_fingerprint(same))
        self.assertNotEqual(workflows.dependency_fingerprint(first),
                            workflows.dependency_fingerprint(later))

    def test_parked_state_keeps_since_when_dependency_is_unchanged(self):
        dependency = {"kind": "session_unusable", "state": "AUTH_REQUIRED"}
        existing = {"parked": workflows._parked_state(None, dependency)}
        again = workflows._parked_state(existing, dependency)
        self.assertEqual(again["since"], existing["parked"]["since"])
        changed = workflows._parked_state(
            existing, {"kind": "session_unusable", "state": "BLOCKED_BY_POLICY"})
        self.assertNotEqual(changed["fingerprint"], existing["parked"]["fingerprint"])

    def test_negative_outcome_is_never_replayed_unchanged(self):
        collection = mock.MagicMock()
        collection.find.return_value = [{
            "workflow_id": "wf_neg", "program": "p", "host": "h",
            "account": "", "surface": "s",
            "outcome": {"state": "NEGATIVE"},
            "requests": [{"method": "GET", "path": "/api/orders", "paired": False}],
        }]
        fake_db = mock.MagicMock()
        fake_db.__getitem__.return_value = collection
        with mock.patch("bughunt.workflows.db.db", return_value=fake_db), \
                mock.patch("bughunt.tasks.create") as create:
            created = workflows.ensure_due_observations(limit=1)
        self.assertEqual(created, [])
        create.assert_not_called()

    def test_outcomes_separate_negative_inconclusive_and_blocked(self):
        self.assertEqual(workflows._outcome(
            {"test": {"test_validity": "VALID_NEGATIVE"}})["state"], "NEGATIVE")
        self.assertEqual(workflows._outcome(
            {"test": {"test_validity": "INSUFFICIENT_EVIDENCE"}})["state"],
            "INCONCLUSIVE")
        self.assertEqual(workflows._outcome(
            {"prior_outcome": "BLOCKED"})["state"], "BLOCKED")
        self.assertEqual(workflows._outcome({})["state"], "UNTESTED")

    def test_only_two_principals_can_support_a_role_visibility_boundary(self):
        document = {"kind": "authorization_role_read", "program": "p",
                    "host": "h", "account": "a",
                    "principal": {"accounts": ["a"], "verified": True},
                    "resources": [{"kind": "user", "ref": "rid", "owner_field": "id"}]}
        with mock.patch("bughunt.coverage.host_blocked", return_value=None), \
                mock.patch("bughunt.readiness.session_readiness",
                           return_value={"state": "ACTIVE"}):
            dependency = workflows._dependency(document)
        self.assertEqual(dependency["kind"], "second_principal_missing")


if __name__ == "__main__":
    unittest.main()
