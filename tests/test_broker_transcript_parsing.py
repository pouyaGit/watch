"""The Broker's authenticated transcript must be readable by the evidence parser.

Pins the 2026-11-13 discrepancy between two production reports.  On 2026-11-12
the authenticated Security Research Task ``T-20261112-b10fd9`` recorded a real
Dell ``getusercontext`` 200 whose artifact held the complete JSON
(``roleName=Buyer``, ``authenticatedStatus=Authenticated``,
``canAccessOrderHistory=false``, ``profileId``, ``customerSetId``).  The Broker
writes its own transcript shape: lowercase ``status:``/``headers:``/
``transport:``/``guard_admission:`` lines and the raw body after a blank line.
The parser only understood the intel observer shape
(``STATUS:``/``RESPONSE_BODY_JSON:``/``BODY_COMPLETE:``), so it returned an empty
body and an empty timestamp for every Broker artifact — and a later analysis
concluded the endpoint had no fresh evidence.

These regressions are offline: they parse retained text only.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bughunt import evidence


BROKER_BODY = {
    "firstName": "pouya", "lastName": "behnia", "roleName": "Buyer",
    "emailHash": "4853ee58c3b3e069661587a37ad102c1522845fde1f5c73c34c9e4b186be4789",
    "displayName": "pouya.behnia@gmail.com",
    "profileId": "7fecaeed-5bdb-454b-9fc8-1cf75cfb0335",
    "customerSetId": "stusa11000386",
    "roleId": "56392d64-4eba-47c2-8b7f-059b8b7e2a5e",
    "authenticatedStatus": "Authenticated", "isAuthenticated": True,
    "canAccessOrderHistory": False, "isB2BUser": False,
}
BROKER_JSON = json.dumps(BROKER_BODY)


def _broker_artifact(root: Path, *, status: int = 200, body: str = BROKER_JSON,
                     date: str = "Thu, 12 Nov 2026 07:54:12 GMT") -> str:
    path = root / "20261112T075412-57190b.txt"
    headers = json.dumps({
        "content-type": "application/json; charset=utf-8",
        "date": date,
        "content-length": str(len(body.encode("utf-8"))),
    }, sort_keys=True)
    path.write_text(
        "TASK: T-20261112-b10fd9\n"
        "AGENT: agent-b86be645-0dda-43ba-9f77-02ac21e554d9\n"
        "ROLE: WATCH_SECURITY_RESEARCH\n"
        "GET https://www.dell.com/shopapi/masthead/v2/unifiedmasthead/en-us/stp/getusercontext\n"
        f"status: {status}\n"
        'guard_admission: {"decision": "ADMITTED", "program": "dell"}\n'
        "transport: broker-dell-browser-context\n"
        "context_reused: True\n"
        "navigation_used: False\n"
        f"headers: {headers}\n\n"
        f"{body}")
    return str(path)


class BrokerTranscriptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_the_response_body_is_recovered(self):
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        self.assertTrue(row["response_body"])
        self.assertEqual(row["status"], 200)

    def test_the_reported_values_are_present_and_parseable(self):
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        parsed = json.loads(row["response_body"])
        self.assertEqual(parsed["roleName"], "Buyer")
        self.assertEqual(parsed["authenticatedStatus"], "Authenticated")
        self.assertIs(parsed["canAccessOrderHistory"], False)
        self.assertEqual(parsed["profileId"], "7fecaeed-5bdb-454b-9fc8-1cf75cfb0335")
        self.assertEqual(parsed["customerSetId"], "stusa11000386")

    def test_the_observation_time_comes_from_the_response_date(self):
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        self.assertEqual(row["at"], "2026-11-12 07:54:12")
        # And it must be a form the freshness check can actually parse.
        from datetime import datetime
        self.assertIsInstance(datetime.fromisoformat(row["at"]), datetime)

    def test_a_complete_json_body_is_marked_complete(self):
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        self.assertTrue(row["body_complete"])

    def test_headers_are_exposed_to_consumers(self):
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        headers = json.loads(row["headers"])
        self.assertIn("content-type", headers)

    def test_transport_is_recorded(self):
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        self.assertEqual(row["transport"], "broker-dell-browser-context")

    def test_the_broker_task_header_is_attributed(self):
        # The Broker writes ``TASK:`` on its first line; the intel observer
        # writes ``TASK_ID:``.  Both must reach the exchange's provenance.
        row = evidence.exchanges([_broker_artifact(self.root)])[0]
        self.assertEqual(row["task_id"], "T-20261112-b10fd9")

    def test_a_zero_status_transcript_is_not_a_response(self):
        # Two retained Dell identity transcripts recorded status 0 and an empty
        # body; they are not observations and must not become one.
        rows = evidence.exchanges([_broker_artifact(self.root, status=0, body="")])
        self.assertEqual(rows, [])

    def test_truncated_non_json_body_is_not_claimed_complete(self):
        body = '{"roleName": "Buyer", "truncat'
        row = evidence.exchanges([_broker_artifact(self.root, body=body)])[0]
        self.assertTrue(row["response_body"].startswith('{"roleName"'))
        self.assertFalse(row["body_complete"])


class IntelFormatStillWorksTests(unittest.TestCase):
    """The observer format must keep parsing exactly as before."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_intel_artifact_shape_is_unchanged(self):
        path = self.root / "intel.txt"
        path.write_text(
            "OBSERVATION_ROLE: baseline\n"
            "TASK_ID: T-UNIT-1\n"
            "TIMESTAMP: 2026-11-12T07:54:12.980658+00:00\n"
            "REQUEST: GET https://unit.test/thing\n"
            "STATUS: 200\n"
            'HEADERS: {"Content-Type": "application/json"}\n'
            "BODY_COMPLETE: true\n"
            f"RESPONSE_BODY_JSON: {json.dumps(BROKER_BODY)}\n")
        row = evidence.exchanges([str(path)])[0]
        self.assertEqual(row["status"], 200)
        self.assertEqual(row["at"], "2026-11-12T07:54:12.980658+00:00")
        # The intel shape decodes RESPONSE_BODY_JSON, so the body arrives as a
        # parsed object; the broker shape keeps the raw text.  Both are usable.
        body = row["response_body"]
        parsed = body if isinstance(body, dict) else json.loads(body)
        self.assertEqual(parsed["roleName"], "Buyer")
        self.assertTrue(row["body_complete"])

    def test_an_unlabelled_body_is_not_invented(self):
        # A transcript with neither the intel labels nor the broker transport
        # marker must not have its trailing text treated as a response body.
        path = self.root / "plain.txt"
        path.write_text("GET https://unit.test/thing\nSTATUS: 200\n\nhello world\n")
        row = evidence.exchanges([str(path)])[0]
        self.assertEqual(row["response_body"], "")


if __name__ == "__main__":
    unittest.main()
