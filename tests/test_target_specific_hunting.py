"""Target-specific application understanding regressions.

These tests cover two defects exposed by the recovered Dell Broker evidence:

* MyAccount micro-frontend manifests were labelled as payment/object surfaces
  merely because ``ma-payments`` or a work/version segment appeared in the path.
* A typed 4xx validation response (RFC-9110 problem JSON, OpenAPI validation)
  was treated as an invalid endpoint, hiding real input-processing behaviour.

They also verify that ``bb research add`` links a program-specific research note
into EvoGraph.  The graph test uses a unique ``zz-research`` program and removes
every node/edge it creates; no target traffic is sent.
"""
from __future__ import annotations

import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from bughunt import auth, config, coverage, db, evograph, http_policy, intel


class FunctionalityClassificationTests(unittest.TestCase):
    def test_manifest_and_loader_are_micro_frontend_surfaces(self):
        cases = [
            "/buyer/mdcpcf/ma-addresses/api/app/manifest/en-US/work/04",
            "/buyer/mdcpcf/ma-payments/api/app/manifest/en-US/work/04",
            "/buyer/mdcpcf/ma-payments/api/app/nginit/en-us/work/04/",
            "/buyer/mdcpcf/ma-saved-items/api/loader",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(
                    intel._functionality("www.dell.com", path, []),
                    "Micro-frontend manifest/bootstrap surface")

    def test_payment_path_without_manifest_stays_business_workflow(self):
        self.assertEqual(
            intel._functionality("www.dell.com", "/buyer/ma-payments/checkout", []),
            "Business transaction workflow")


class ValidationEnvelopeTests(unittest.TestCase):
    def test_rfc9110_problem_json_is_application_validation(self):
        body = (
            '{"errors": {"view": ["The view field is required."]}, '
            '"type": "https://tools.ietf.org/html/rfc9110#section-15.5.1", '
            '"title": "One or more validation errors occurred.", "status": 400}')
        self.assertTrue(intel._application_validation_response(
            400, "application/json", body))

    def test_oas_validation_is_application_validation(self):
        body = '{"status": 400, "message": "Bad request - OAS validation failed"}'
        self.assertTrue(intel._application_validation_response(
            400, "application/json; charset=utf-8", body))

    def test_non_validation_4xx_and_html_are_not(self):
        self.assertFalse(intel._application_validation_response(
            400, "text/html", "<html>bad request</html>"))
        self.assertFalse(intel._application_validation_response(
            404, "application/json", '{"message": "Resource not found"}'))
        self.assertFalse(intel._application_validation_response(
            400, "application/json", '{"message": "Bad request"}'))
        self.assertFalse(intel._application_validation_response(
            200, "application/json", '{"errors": {"view": ["required"]}}'))


class ObserveValidationTests(unittest.TestCase):
    """A typed 400 must stay an observed input-processing surface."""

    PROGRAM = "zz-observe"
    HOST = "app.zz-observe.test"

    def tearDown(self):
        db.target_intel().delete_many({"program": self.PROGRAM})
        db.db()["http_observations"].delete_many({"program": self.PROGRAM})

    def test_typed_400_is_observed_not_endpoint_not_found(self):
        url = f"https://{self.HOST}/purchase/api/cart-bridge-context/v3/cart/en-ca"
        result = {
            "request_count": 1, "comparison_performed": False,
            "stop_reason": "http_error_4xx",
            "exchanges": [{
                "status": 400, "url": url, "title": "",
                "headers": {"Content-Type": "application/json; charset=utf-8"},
                "response_body": (
                    '{"errors": {"view": ["The view field is required."]}, '
                    '"title": "One or more validation errors occurred.", "status": 400}'),
                "diagnosis": {"kind": "HTTP_ERROR", "stop": True},
            }],
        }
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(config, "REPORTS", Path(tmp)), \
                mock.patch.object(http_policy, "observe", return_value=result), \
                mock.patch.object(http_policy, "evidence_text", return_value="fixture"), \
                mock.patch.object(auth, "host_in_program_scope", return_value=True), \
                mock.patch.object(coverage, "host_blocked", return_value=None):
            out = intel.observe_http(self.PROGRAM, self.HOST, url, task_id="zz")
        self.assertEqual(out["result"], "OBSERVED")
        record = db.target_intel().find_one(
            {"program": self.PROGRAM, "endpoint": url})
        self.assertTrue(record["endpoint_valid"])
        self.assertTrue(record["application_validation_response"])
        self.assertEqual(record["known_functionality"],
                         "Application API input validation surface")


class ResearchGraphTests(unittest.TestCase):
    PROGRAM = "zz-research"

    def setUp(self):
        self.cleanup()

    def tearDown(self):
        self.cleanup()

    def cleanup(self):
        db.db()["evograph_nodes"].delete_many({"program": self.PROGRAM})
        db.db()["evograph_edges"].delete_many({"program": self.PROGRAM})

    def test_research_note_is_linked_without_storing_urls_or_bodies(self):
        research_id = f"zz-{uuid.uuid4().hex[:8]}"
        result = evograph.record_research(
            self.PROGRAM, research_id, title="Origin trust pattern",
            topic="origin-validation", technology="SupportAssist",
            applicability="Only a similar origin check in the observed JS",
            confidence=0.6, host="app.zz-research.test",
            endpoint="https://app.zz-research.test/api/app/manifest",
            category="WATCH_XSS", source_count=2, agent="WATCH_SECURITY_RESEARCH")
        self.assertTrue(result.get("recorded"))
        node = db.db()["evograph_nodes"].find_one(
            {"program": self.PROGRAM, "node_type": "research",
             "research_id": research_id})
        self.assertIsNotNone(node)
        self.assertEqual(node["source_count"], 2)
        self.assertNotIn("sources", node)
        edges = list(db.db()["evograph_edges"].find(
            {"program": self.PROGRAM, "to": node["_id"],
             "relation": "HAS_RESEARCH"}))
        self.assertGreaterEqual(len(edges), 2)  # program + asset/endpoint


if __name__ == "__main__":
    unittest.main()
