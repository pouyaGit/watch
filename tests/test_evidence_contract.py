from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from bughunt import authorization, coverage, hypotheses, tasks


class EvidenceContractTests(unittest.TestCase):
    def test_stale_untested_default_cannot_mask_tested_conclusion(self):
        self.assertEqual(
            tasks._reconcile_validation_outcome(
                "UNTESTED", tested_with_evidence=True,
                conclusion="TESTED_NEGATIVE", blocked=coverage.BLOCKED_CONCLUSIONS),
            "TESTED_NEGATIVE")
        self.assertEqual(
            tasks._reconcile_validation_outcome(
                "UNTESTED", tested_with_evidence=True,
                conclusion="BLOCKED_WAF", blocked=coverage.BLOCKED_CONCLUSIONS),
            "BLOCKED_WAF")

    def test_status_without_request_is_not_tested(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.txt"
            path.write_text("status: 200\nopened page successfully\n")
            result = coverage.audit_evidence([str(path)])
        self.assertEqual(result["criterion"], coverage.NOT_TESTED)
        self.assertFalse(result["tested_with_evidence"])

    def test_request_and_response_are_tested(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.txt"
            path.write_text("GET https://example.test/api/1\nstatus: 403\n")
            result = coverage.audit_evidence([str(path)])
        self.assertEqual(result["criterion"], coverage.TESTED_WITH_EVIDENCE)
        self.assertEqual(result["request_count"], 1)

    def test_production_idor_contract_requires_all_fields(self):
        task = {
            "program_name": "digicert", "asset": "app.example",
            "endpoint": "https://app.example/api/user/1",
            "category": "WATCH_IDOR_BAC", "agent_role": "WATCH_IDOR_BAC",
            "auth_required": True, "created_by": "WATCH_PRIORITIZER",
            "hypothesis": {
                "vulnerability_hypothesis": "object may cross accounts",
                "attack_preconditions": "two accounts",
                "proposed_safe_test": "owner and other GET",
                "expected_secure_behavior": "403 or 404",
            },
            "authenticated_account": "pouyabehnia",
        }
        self.assertEqual(hypotheses.contract_missing(task), [])
        task["hypothesis"]["proposed_safe_test"] = ""
        self.assertIn("proposed_safe_test", hypotheses.contract_missing(task))


class AuthorizationComparisonTests(unittest.TestCase):
    def test_status_difference_is_not_a_finding(self):
        result=authorization.classify(owner_status=200,other_status=403,
            owner_body={'id':'B','owner_id':'B'},other_body={'error':'forbidden'},same_identity=False)
        self.assertEqual(result['result'],'NO_CROSS_ACCOUNT_ACCESS')
        self.assertNotEqual(result['conclusion'],'CANDIDATE')

    def test_unbound_comparison_never_calls_broker(self):
        with mock.patch.object(authorization.auth,'broker_call') as call:
            with self.assertRaisesRegex(PermissionError,'task_agent_delivery'):
                authorization._request('accounts.example.test','alice',
                    'https://app.example.test/object/1', task_id='',
                    agent_id='', delivery_id='', approval_sha256='')
            call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
