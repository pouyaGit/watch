"""Regression tests for evidence-based target selection.

These cover the two real failures that motivated the fix:
  * a host-level HTTP 200 was copied onto every crawled path, making
    ``/document/preview/{id}`` look like a verified endpoint;
  * x8 wordlist guesses were treated as observed parameters.
"""
from __future__ import annotations

import unittest

from bughunt import authorization, coverage, intel, pilot


def _item(category: str = "WATCH_XSS") -> dict:
    return {
        "program_name": "zz-quality", "subdomain": "app.zz-quality.test",
        "endpoint": "https://app.zz-quality.test/document/preview/12345",
        "path": "/document/preview/{id}", "category": category,
        "vulnerability_hypothesis": "the object may belong to another account",
        "baseline_plan": "read the owner object first",
        "validation_criteria": "only a cross-account object read confirms BOLA",
    }


class EndpointEvidenceTests(unittest.TestCase):
    def test_host_root_status_is_not_copied_to_a_subpath(self):
        ep = {
            "subdomain": "docs.zz-quality.test", "path": "/document/preview/{id}",
            "example_url": "https://docs.zz-quality.test/document/preview/12345",
            "hit_count": 12, "params_from_crawl": [], "last_update": "2026-11-01",
        }
        host_http = {"url": "https://docs.zz-quality.test:443",
                     "status_code": 200, "title": "Docs",
                     "headers": {"content-type": "text/html"}}
        record = intel.from_endpoint(ep, program="zz-quality", http_doc=host_http)
        self.assertIsNone(record["observed_status"])
        self.assertEqual(record["observation_level"], "crawl_reference")
        self.assertLess(record["confidence_score"], 0.7)
        gate = intel.quality_gate(record, _item("WATCH_IDOR_BAC"),
                                  session_ready=True, two_accounts=True)
        self.assertFalse(gate["ok"])
        self.assertEqual(gate["action"], "enrichment")

    def test_json_api_without_dom_context_is_not_an_xss_hunt(self):
        ep = {
            "subdomain": "api.zz-quality.test", "path": "/search",
            "example_url": "https://api.zz-quality.test/search?q=test",
            "hit_count": 20, "params_from_crawl": ["q"], "last_update": "2026-11-01",
        }
        record = intel.from_endpoint(ep, program="zz-quality")
        record.update({"observation_level": "http_verified",
                       "observed_status": 200,
                       "content_type": "application/json",
                       "known_functionality": "Application API endpoint",
                       "confidence_score": 0.9, "endpoint_valid": True})
        gate = intel.quality_gate(record, _item("WATCH_XSS"))
        self.assertIn("xss_execution_context_not_observed", gate["missing"])
        self.assertEqual(gate["action"], "enrichment")

    def test_html_page_with_reflection_context_can_still_be_an_xss_hunt(self):
        ep = {
            "subdomain": "www.zz-quality.test", "path": "/catalog",
            "example_url": "https://www.zz-quality.test/catalog?q=test",
            "hit_count": 20, "params_from_crawl": ["q"], "last_update": "2026-11-01",
        }
        record = intel.from_endpoint(ep, program="zz-quality")
        record.update({"observation_level": "http_verified",
                       "observed_status": 200,
                       "content_type": "text/html; charset=utf-8",
                       "known_functionality": "Search/catalog application interface",
                       "confidence_score": 0.9, "endpoint_valid": True})
        gate = intel.quality_gate(record, _item("WATCH_XSS"))
        self.assertNotIn("xss_execution_context_not_observed", gate["missing"])

    def test_unverified_auth_category_without_session_defers_instead_of_anonymous_discovery(self):
        ep = {
            "subdomain": "docs.zz-quality.test", "path": "/document/preview/{id}",
            "example_url": "https://docs.zz-quality.test/document/preview/12345",
            "hit_count": 12, "params_from_crawl": [], "last_update": "2026-11-01",
        }
        record = intel.from_endpoint(ep, program="zz-quality")
        gate = intel.quality_gate(record, _item("WATCH_IDOR_BAC"),
                                  session_ready=False, two_accounts=False)
        self.assertEqual(gate["action"], "defer_auth")
        self.assertFalse(gate["ok"])

    def test_anonymous_category_still_runs_without_a_session(self):
        ep = {
            "subdomain": "docs.zz-quality.test", "path": "/search",
            "example_url": "https://docs.zz-quality.test/search?q=test",
            "hit_count": 12, "params_from_crawl": ["q"], "last_update": "2026-11-01",
        }
        record = intel.from_endpoint(ep, program="zz-quality")
        gate = intel.quality_gate(record, _item("WATCH_XSS"),
                                  session_ready=False, two_accounts=False)
        self.assertNotEqual(gate["action"], "defer_auth")

    def test_x8_guessed_parameters_are_not_observed(self):
        ep = {
            "subdomain": "docs.zz-quality.test", "path": "/page",
            "example_url": "https://docs.zz-quality.test/page",
            "hit_count": 3, "params_from_crawl": [],
            "params": ["p4ssw0rD", "pageOwner"], "params_from_x8": ["pageOwner"],
            "last_update": "2026-11-01",
        }
        record = intel.from_endpoint(ep, program="zz-quality")
        self.assertEqual(record["observed_parameters"], [])
        gate = intel.quality_gate(record, _item("WATCH_XSS"))
        self.assertIn("input_not_observed", gate["missing"])

    def test_verified_object_without_concrete_identifier_is_gated(self):
        record = intel.build_record(
            program="zz-quality", host="app.zz-quality.test",
            endpoint="https://app.zz-quality.test/document/preview/{id}",
            discovery_source="http.observe", observed_status=200,
            content_type="application/json", url_kind="observed",
            http_verified=True, confidence_score=0.9)
        self.assertEqual(record["observed_object_ids"], [])
        gate = intel.quality_gate(record, _item("WATCH_IDOR_BAC"),
                                  session_ready=True, two_accounts=True)
        self.assertIn("object_identifier_not_observed", gate["missing"])

    def test_redirect_to_404_marks_endpoint_invalid(self):
        record = intel.build_record(
            program="zz-quality", host="app.zz-quality.test",
            endpoint="https://app.zz-quality.test/document/preview/12345",
            discovery_source="http.observe", observed_status=302,
            url_kind="observed", http_verified=True,
            final_status=404, endpoint_valid=False, confidence_score=0.9)
        self.assertLessEqual(record["confidence_score"], 0.25)
        gate = intel.quality_gate(record, _item("WATCH_IDOR_BAC"),
                                  session_ready=True, two_accounts=True)
        self.assertIn("endpoint_not_found", gate["missing"])

    def test_unverified_endpoint_cannot_rank_high(self):
        record = intel.build_record(
            program="zz-quality", host="app.zz-quality.test",
            endpoint="https://app.zz-quality.test/api/orders?order_id=1",
            discovery_source="watch.endpoints", observed_status=None,
            observed_parameters=["order_id"], url_kind="observed",
            confidence_score=0.6)
        scored = intel.score(record, "WATCH_IDOR_BAC",
                             session_ready=True, two_accounts=True)
        self.assertLessEqual(scored["score"], 55)


class PilotEligibilityTests(unittest.TestCase):
    def _row(self, **overrides):
        row = {
            "priority_components": {"business_impact": 80},
            "intel_confidence": 0.9,
            "quality_gate": {"ok": True, "action": "hunt"},
            "intel": {"url_kind": "observed", "observation_level": "http_verified",
                      "endpoint_valid": True, "observed_status": 200,
                      "confidence_score": 0.9},
        }
        row.update(overrides)
        return row

    def test_gate_failure_is_not_pilot_material(self):
        self.assertFalse(pilot._eligible(self._row(
            quality_gate={"ok": False, "action": "enrichment"})))

    def test_crawl_reference_is_not_pilot_material(self):
        self.assertFalse(pilot._eligible(self._row(
            intel={"url_kind": "observed", "observation_level": "crawl_reference",
                   "endpoint_valid": True, "observed_status": None,
                   "confidence_score": 0.6})))

    def test_low_value_docs_page_is_not_pilot_material(self):
        self.assertFalse(pilot._eligible(self._row(
            priority_components={"business_impact": 28})))

    def test_verified_api_target_is_pilot_material(self):
        self.assertTrue(pilot._eligible(self._row()))


class ConclusionTests(unittest.TestCase):
    def test_waf_block_is_not_a_negative_result(self):
        conclusion = coverage.conclusion_for(
            {}, status="completed",
            summary="هر دو درخواست را بلاک کرد؛ WAF اجازه نداد",
            audit={"tested_with_evidence": True},
            details={"conclusion": "TESTED_NEGATIVE"})
        self.assertEqual(conclusion, "BLOCKED_WAF")

    def test_real_negative_result_is_preserved(self):
        conclusion = coverage.conclusion_for(
            {}, status="completed",
            summary="external redirect rejected; legitimate control returned 200",
            audit={"tested_with_evidence": True},
            details={"conclusion": "TESTED_NEGATIVE"})
        self.assertEqual(conclusion, "TESTED_NEGATIVE")


class AuthorizationClassificationTests(unittest.TestCase):
    def test_missing_object_is_not_a_negative_security_result(self):
        verdict = authorization.classify(
            owner_status=200, other_status=404, owner_body={"id": 7},
            other_body=None, same_identity=False)
        self.assertEqual(verdict["result"], "ENDPOINT_NOT_FOUND")
        self.assertEqual(verdict["conclusion"], "ENDPOINT_NOT_FOUND")

    def test_failed_owner_control_is_not_a_negative_result(self):
        verdict = authorization.classify(
            owner_status=403, other_status=403, owner_body="denied",
            other_body="denied", same_identity=False)
        self.assertEqual(verdict["result"], "BLOCKED_AUTH")

    def test_waf_block_is_distinguished_from_authorization(self):
        verdict = authorization.classify(
            owner_status=200, other_status=403,
            owner_body={"id": 7}, other_body="Incapsula incident ID",
            same_identity=False)
        self.assertEqual(verdict["result"], "BLOCKED_WAF")
        self.assertEqual(verdict["conclusion"], "INCONCLUSIVE")

    def test_second_identity_401_is_authentication_block_not_negative(self):
        verdict = authorization.classify(
            owner_status=200, other_status=401, owner_body={"id": 7},
            other_body={"error": "unauthenticated"}, same_identity=False)
        self.assertEqual(verdict["result"], "BLOCKED_AUTH")
        self.assertEqual(verdict["conclusion"], "BLOCKED_AUTH")

    def test_200_without_identity_field_is_inconclusive(self):
        verdict = authorization.classify(
            owner_status=200, other_status=200, owner_body={"name": "A"},
            other_body={"name": "B"}, same_identity=False,
            identity_observed=False)
        self.assertEqual(verdict["result"], "INCONCLUSIVE")
        self.assertEqual(verdict["conclusion"], "INCONCLUSIVE")

    def test_same_identity_is_a_candidate_not_a_confirmation(self):
        verdict = authorization.classify(
            owner_status=200, other_status=200, owner_body={"id": 7},
            other_body={"id": 7}, same_identity=True)
        self.assertEqual(verdict["result"], "POSSIBLE_CROSS_ACCOUNT_ACCESS")
        self.assertEqual(verdict["conclusion"], "CANDIDATE")


if __name__ == "__main__":
    unittest.main()
