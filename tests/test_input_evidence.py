"""Regression tests for observed URL inputs and search-surface evidence.

These cover the production gap where ``sysparm_url`` / ``fromURI`` /
``os_destination`` were real observed URL-bearing inputs but the SSRF gate only
recognised a short whitelist of names.  They also keep a relative redirect path
from being promoted to a server-side URL-fetch hypothesis, and let a verified
inventory/search route pass the injection existence gate.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bughunt import db, intel


def _attach_fresh_evidence(record: dict, *, body: str = '{"ok":true}',
                           status: int = 200) -> dict:
    """Give a synthetic record the exact same-surface evidence the gate needs."""
    path = Path(tempfile.mkdtemp()) / "evidence.txt"
    path.write_text(
        "OBSERVATION_ROLE: discovery\n"
        f"TIMESTAMP: {db.utcnow().isoformat()}\n"
        f"REQUEST: {record.get('method') or 'GET'} {record['endpoint']}\n"
        f"STATUS: {status}\n"
        f"HEADERS: {json.dumps({'content-type': record.get('content_type') or ''})}\n"
        f"BODY: {body}\n")
    record["evidence_path"] = str(path)
    record["baseline_observation"] = {
        "at": db.utcnow(), "evidence_path": str(path),
        "observed_status": status, "final_status": status,
        "content_type": record.get("content_type") or "",
    }
    return record


def _item(category: str) -> dict:
    return {
        "program_name": "zz-input", "subdomain": "app.zz-input.test",
        "endpoint": "https://app.zz-input.test/search?q=watch",
        "path": "/search", "category": category,
        "vulnerability_hypothesis": "the observed input may reach an unsafe sink",
        "baseline_plan": "record one baseline response for the same endpoint",
        "validation_criteria": "a paired differential with the same context proves the issue",
    }


class ObservedUrlInputTests(unittest.TestCase):
    def test_vendor_prefixed_and_camelcase_url_inputs(self):
        endpoint = ("https://mvs.example.test/auth_redirect.do?"
                    "sysparm_url=https%3A%2F%2Fexample.test%2Fcallback")
        self.assertEqual(intel.observed_url_parameters(endpoint), ["sysparm_url"])
        self.assertEqual(
            intel.observed_url_parameters(endpoint, require_absolute=True),
            ["sysparm_url"])

    def test_relative_redirect_is_not_an_absolute_url_input(self):
        endpoint = ("https://jira.example.test/login.jsp?"
                    "os_destination=%2Ffourohfour.action")
        self.assertEqual(intel.observed_url_parameters(endpoint), ["os_destination"])
        self.assertEqual(
            intel.observed_url_parameters(endpoint, require_absolute=True), [])

    def test_url_word_alone_or_truncated_value_is_not_enough(self):
        self.assertEqual(
            intel.observed_url_parameters("https://x.example.test/?urlversion=2"), [])
        self.assertEqual(
            intel.observed_url_parameters("https://x.example.test/?callURL=https"), [])

    def test_absolute_url_input_releases_ssrf_gate(self):
        endpoint = ("https://mvs.example.test/auth_redirect.do?"
                    "sysparm_url=https%3A%2F%2Fexample.test%2Fcb")
        record = intel.build_record(
            program="zz-input", host="mvs.example.test", endpoint=endpoint,
            discovery_source="http.observe", observed_status=200,
            observed_parameters=["sysparm_url"], content_type="text/html",
            url_kind="observed", http_verified=True, confidence_score=0.9)
        record = _attach_fresh_evidence(record)
        gate = intel.quality_gate(record, _item("WATCH_SSRF"))
        self.assertTrue(gate["ok"])
        self.assertNotIn("url_fetch_parameter_not_observed", gate["missing"])

    def test_relative_redirect_stays_out_of_ssrf_gate(self):
        endpoint = ("https://jira.example.test/login.jsp?"
                    "os_destination=%2Ffourohfour.action")
        record = intel.build_record(
            program="zz-input", host="jira.example.test", endpoint=endpoint,
            discovery_source="http.observe", observed_status=200,
            observed_parameters=["os_destination"], content_type="text/html",
            url_kind="observed", http_verified=True, confidence_score=0.9)
        gate = intel.quality_gate(record, _item("WATCH_SSRF"))
        self.assertFalse(gate["ok"])
        self.assertIn("url_fetch_parameter_not_observed", gate["missing"])


class BodyObservationTests(unittest.TestCase):
    PROGRAM = "zz-body-observe"
    HOST = "app.zz-body.test"

    def tearDown(self):
        from bughunt import db
        db.target_intel().delete_many({"program": self.PROGRAM})

    def test_json_body_keys_are_observed(self):
        self.assertEqual(
            intel._body_parameter_names('{"apiType":"approved","method":"POST","body":{"x":1}}'),
            ["apiType", "method", "body"])

    def test_post_body_survives_a_later_get_shell(self):
        from bughunt import db
        body = '{"apiType":"approved","method":"POST","body":{"q":"x"}}'
        record = intel.record_http_observation(
            self.PROGRAM, self.HOST, f"https://{self.HOST}/api/search",
            method="POST", status=200, content_type="application/json",
            final_status=200, endpoint_valid=True, body=body,
            evidence_path="/tmp/zz-body-evidence.txt")
        self.assertEqual(record["observed_body_parameters"],
                         ["apiType", "method", "body"])
        self.assertTrue(record["semantic_oracle"])
        # A GET probe of the same path must not erase the POST body schema.
        intel.record_http_observation(
            self.PROGRAM, self.HOST, f"https://{self.HOST}/api/search",
            method="GET", status=405, final_status=405,
            endpoint_valid=False)
        got = intel.get(self.PROGRAM, self.HOST, "/api/search")
        self.assertEqual(got["method"], "POST")
        self.assertEqual(got["observed_body_parameters"],
                         ["apiType", "method", "body"])
        self.assertTrue(got["semantic_oracle"])

    def test_client_side_shell_is_not_a_semantic_oracle(self):
        record = intel.record_http_observation(
            self.PROGRAM, self.HOST,
            f"https://{self.HOST}/search?term=monitor",
            method="GET", status=200, content_type="text/html",
            final_status=200, endpoint_valid=True,
            response_body="You need to enable JavaScript to run this app.",
            evidence_path="/tmp/zz-shell-evidence.txt")
        self.assertIs(record["semantic_oracle"], False)
        self.assertIn("client_side_shell=true", record["supporting_evidence"])
        gate = intel.quality_gate(record, _item("WATCH_INJECTION"))
        self.assertIn("semantic_processing_not_observed", gate["missing"])


class SearchSurfaceTests(unittest.TestCase):
    def test_verified_inventory_search_is_a_known_input_surface(self):
        endpoint = ("https://outlet.example.test/GDOOnline/Online/InventorySearch?"
                    "c=us&term=monitor")
        record = intel.build_record(
            program="zz-input", host="outlet.example.test", endpoint=endpoint,
            discovery_source="http.observe", observed_status=200,
            observed_parameters=["term"], content_type="text/html",
            url_kind="observed", http_verified=True, confidence_score=0.9)
        record = _attach_fresh_evidence(record)
        self.assertEqual(record["known_functionality"],
                         "Search/catalog application interface")
        gate = intel.quality_gate(record, _item("WATCH_INJECTION"))
        self.assertTrue(gate["ok"])

    def test_stale_unknown_does_not_override_observed_search_function(self):
        endpoint = ("https://outlet.example.test/GDOOnline/Online/InventorySearch?"
                    "c=us&term=monitor")
        base = intel.build_record(
            program="zz-input", host="outlet.example.test",
            endpoint="https://outlet.example.test/GDOOnline/Online/InventorySearch",
            discovery_source="watch.endpoints", url_kind="historical")
        behavior = {
            "endpoint": endpoint, "observed_status": 200, "final_status": 200,
            "observation_level": "http_verified", "discovery_source": "http.observe",
            "known_functionality": "unknown",
            "observed_parameters": ["term"], "confidence_score": 0.9,
        }
        merged = intel.merge_behavior(base, behavior)
        self.assertEqual(merged["endpoint"], endpoint)
        self.assertEqual(merged["known_functionality"],
                         "Search/catalog application interface")
        self.assertIn("term", merged["observed_parameters"])


if __name__ == "__main__":
    unittest.main()
