"""Edge denials must be classified from the retained body, not just literals.

Pins the 2026-11-13 finding: the retained `outlet.us.dell.com` 403 from
`/GDOOnline/api/Search/GetSearchResults` and `/gdoonline/api/cart` is an Akamai
edge denial.  Akamai encodes the marker as numeric entities
(``errors&#46;edgesuite&#46;net``, ``Reference&#32;&#35;``), so a literal
substring check missed it and the record was stored as
``authentication_required=true`` / ``waf_blocked=false`` — turning a CDN block
into an apparent application authorization boundary.

These regressions are offline: they classify retained text only.
"""
from __future__ import annotations

import json
import unittest

from bughunt import http_policy


AKAMAI_BODY = (
    '<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n'
    '<H1>Access Denied</H1>\n \n'
    "You don't have permission to access "
    '"http&#58;&#47;&#47;outlet&#46;us&#46;dell&#46;com&#47;GDOOnline&#47;'
    'api&#47;Search&#47;GetSearchResults" on this server.'
    '<P>Reference&#32;&#35;18&#46;9fcc1202&#46;1794120277&#46;8088ddf</P>\n'
    '<P>https&#58;&#47;&#47;errors&#46;edgesuite&#46;net&#47;18&#46;9fcc1202'
    '&#46;1794120277&#46;8088ddf</P>\n</BODY>\n</HTML>\n'
)


class EncodedEdgeDenialTests(unittest.TestCase):
    def test_entity_encoded_akamai_denial_is_a_waf_block(self):
        decision = http_policy.classify(
            403, {"Server": "AkamaiGHost", "Content-Type": "text/html"}, AKAMAI_BODY)
        self.assertEqual(decision["kind"], "BLOCKED_WAF")
        self.assertEqual(decision["vendor"], "akamai")
        self.assertIn("akamai_access_denied", decision["signals"])
        self.assertFalse(decision["application_reached"])
        self.assertTrue(decision["stop"])

    def test_the_literal_marker_really_is_absent(self):
        # Guards the regression itself: if this ever becomes a literal, the
        # decode step is no longer what makes the detection work.
        self.assertNotIn("errors.edgesuite.net", AKAMAI_BODY.lower())
        self.assertNotIn("reference #", AKAMAI_BODY.lower())

    def test_headers_may_arrive_as_the_retained_json_string(self):
        decision = http_policy.classify(
            403, json.dumps({"Server": "AkamaiGHost"}), AKAMAI_BODY)
        self.assertEqual(decision["kind"], "BLOCKED_WAF")
        self.assertEqual(decision["vendor"], "akamai")

    def test_malformed_header_string_does_not_raise(self):
        decision = http_policy.classify(403, "not json", AKAMAI_BODY)
        self.assertEqual(decision["kind"], "BLOCKED_WAF")

    def test_unrelated_403_is_still_unclassified(self):
        # Decoding must not turn every denial into a vendor block.
        decision = http_policy.classify(
            403, {"Content-Type": "text/html"}, "<title>Forbidden</title>")
        self.assertEqual(decision["kind"], "ACCESS_DENIED_UNCLASSIFIED")
        self.assertIsNone(decision["application_reached"])


class RealAuthDenialTests(unittest.TestCase):
    """A genuine application authorization failure must stay distinguishable."""

    def test_application_401_is_auth_denied(self):
        decision = http_policy.classify(
            401, {"Content-Type": "application/json"}, '{"error":"unauthorized"}')
        self.assertEqual(decision["kind"], "AUTH_DENIED")
        self.assertTrue(decision["application_reached"])

    def test_application_json_403_is_auth_denied(self):
        decision = http_policy.classify(
            403, {"Content-Type": "application/json"},
            '{"message":"Forbidden: permission denied"}')
        self.assertEqual(decision["kind"], "AUTH_DENIED")

    def test_a_successful_json_response_is_not_a_block(self):
        decision = http_policy.classify(
            200, {"Content-Type": "application/json"}, '{"total":27}')
        self.assertEqual(decision["kind"], "RESPONSE")
        self.assertFalse(decision["stop"])


class ExistingVendorDetectionTests(unittest.TestCase):
    def test_cloudflare_challenge_still_detected(self):
        decision = http_policy.classify(
            403, {"cf-mitigated": "challenge"}, "<title>Just a moment</title>")
        self.assertEqual(decision["kind"], "BLOCKED_WAF")
        self.assertEqual(decision["vendor"], "cloudflare")

    def test_imperva_incident_still_detected(self):
        decision = http_policy.classify(
            403, {}, "Request unsuccessful. Incapsula incident ID")
        self.assertEqual(decision["kind"], "BLOCKED_WAF")
        self.assertEqual(decision["vendor"], "imperva")

    def test_regular_429_is_rate_limited_not_waf(self):
        decision = http_policy.classify(429, {}, "slow down")
        self.assertEqual(decision["kind"], "RATE_LIMITED")


class ReclassifyGuardTests(unittest.TestCase):
    """A re-read of an artifact may correct a verdict, never casually discard one.

    These drive the real function against a temporary evidence root, so they
    assert behaviour rather than source text.
    """

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self._patched = []

    def tearDown(self):
        for patcher in self._patched:
            patcher.stop()
        self.temp.cleanup()

    def _artifact(self, name, body, complete):
        from pathlib import Path
        path = self.root / name
        path.write_text(
            "OBSERVATION_ROLE: baseline\n"
            f"REQUEST: GET https://unit.test/thing\n"
            f"STATUS: 403\n"
            'HEADERS: {"Server": "AkamaiGHost"}\n'
            f"BODY_COMPLETE: {'true' if complete else 'false'}\n"
            f"RESPONSE_BODY_JSON: {json.dumps(body)}\n")
        return str(path)

    def _record(self, evidence_path, kind):
        return {
            "intel_id": "unit-intel", "program": "unit", "host": "unit.test",
            "normalized_endpoint": "/thing", "observed_status": 403,
            "observation_level": "http_verified",
            "evidence_path": evidence_path, "blocking": {"kind": kind},
            "waf_blocked": kind == "BLOCKED_WAF",
            "authentication_required": kind != "BLOCKED_WAF",
        }

    def test_a_truncated_body_cannot_overturn_a_stored_block(self):
        from unittest import mock
        from bughunt import intel, db
        path = self._artifact("truncated.txt", "<html>nothing here</html>", False)
        record = self._record(path, "BLOCKED_WAF")
        patcher = mock.patch.object(db, "target_intel")
        patcher.start().return_value.find.return_value = [record]
        self._patched.append(patcher)
        result = intel.reclassify_retained(apply=False)
        self.assertEqual(result["changed"], 0)

    def test_a_complete_body_upgrades_an_unclassified_denial(self):
        from unittest import mock
        from bughunt import intel, db
        path = self._artifact("complete.txt", AKAMAI_BODY, True)
        record = self._record(path, "ACCESS_DENIED_UNCLASSIFIED")
        patcher = mock.patch.object(db, "target_intel")
        patcher.start().return_value.find.return_value = [record]
        self._patched.append(patcher)
        result = intel.reclassify_retained(apply=False)
        self.assertEqual(result["changed"], 1)
        self.assertEqual(result["changes"][0]["after"]["kind"], "BLOCKED_WAF")
        self.assertEqual(result["changes"][0]["after"]["vendor"], "akamai")

    def test_a_complete_body_does_not_strip_a_block_to_unclassified(self):
        from unittest import mock
        from bughunt import intel, db
        path = self._artifact("plain.txt", "<title>Forbidden</title>", True)
        record = self._record(path, "BLOCKED_WAF")
        patcher = mock.patch.object(db, "target_intel")
        patcher.start().return_value.find.return_value = [record]
        self._patched.append(patcher)
        result = intel.reclassify_retained(apply=False)
        self.assertEqual(result["changed"], 0)


class DetectionDirectionTests(unittest.TestCase):
    """Corrections only ever move a record toward the artifact's own evidence."""

    def test_akamai_denial_upgrades_unclassified_to_block(self):
        decision = http_policy.classify(
            403, {"Server": "AkamaiGHost"}, AKAMAI_BODY)
        self.assertEqual(decision["kind"], "BLOCKED_WAF")

    def test_an_application_response_is_never_a_block(self):
        decision = http_policy.classify(
            200, {"Content-Type": "application/json"}, '{"total":33,"totalPages":3}')
        self.assertEqual(decision["kind"], "RESPONSE")
        self.assertFalse(decision["stop"])


if __name__ == "__main__":
    unittest.main()
