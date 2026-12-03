"""Regression tests for independent Anonymous / Single / Two-principal levels."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import db, intel, readiness
from bughunt import capacity, coverage


def _fresh(record: dict) -> dict:
    """Attach the same-surface response evidence the production gate requires."""
    path = Path(tempfile.mkdtemp()) / "evidence.txt"
    path.write_text(
        "OBSERVATION_ROLE: discovery\n"
        f"TIMESTAMP: {db.utcnow().isoformat()}\n"
        f"REQUEST: {record.get('method') or 'GET'} {record['endpoint']}\n"
        "STATUS: 200\n"
        f"HEADERS: {json.dumps({'content-type': record.get('content_type') or ''})}\n"
        'BODY: {"ok":true}\n')
    record["evidence_path"] = str(path)
    record["baseline_observation"] = {
        "at": db.utcnow(), "evidence_path": str(path),
        "observed_status": 200, "final_status": 200,
        "content_type": record.get("content_type") or "",
    }
    return record


def _record(**overrides):
    values = dict(
        program="zz-readiness", host="app.zz-readiness.test",
        endpoint="https://app.zz-readiness.test/api/orders/123456?order_id=123456",
        discovery_source="http.observe", observed_status=200,
        content_type="application/json", observed_parameters=["order_id"],
        url_kind="observed", http_verified=True, confidence_score=0.95,
        authentication_required=True,
        known_functionality="Object access / ownership boundary",
    )
    values.update(overrides)
    return _fresh(intel.build_record(**values))


def _item(category: str, endpoint: str = "https://app.zz-readiness.test/api/orders/123456"):
    return {
        "category": category,
        "endpoint": endpoint,
        "vulnerability_hypothesis": "A concrete test hypothesis.",
        "baseline_plan": "Read-only baseline.",
        "validation_criteria": "A specific, observable secure behavior.",
    }


class IndependentLevelGateTests(unittest.TestCase):
    def test_level1_anonymous_xss_is_never_blocked_by_missing_sessions(self):
        record = _record(
            endpoint="https://app.zz-readiness.test/search?q=marker",
            observed_parameters=["q"],
            content_type="text/html; charset=utf-8",
            authentication_required=False, known_functionality="Search application interface")
        gate = intel.quality_gate(record, _item("WATCH_XSS"), session_ready=False,
                                  two_accounts=False, resource_ready=False)
        self.assertTrue(gate["ok"], gate)
        self.assertEqual(gate["action"], "hunt")
        self.assertEqual(gate["auth_level"], "anonymous")

    def test_level2_one_session_starts_discovery_not_a_global_wait(self):
        gate = intel.quality_gate(_record(), _item("WATCH_IDOR_BAC"),
                                  session_ready=True, two_accounts=False,
                                  resource_ready=False)
        self.assertFalse(gate["ok"])
        self.assertEqual(gate["action"], "single_principal_discovery")
        self.assertIn("second_account_session_missing", gate["missing"])
        self.assertNotIn("auth_context_missing", gate["missing"])
        self.assertEqual(gate["auth_level"], "single_principal")

    def test_level3_requires_two_sessions_and_an_owned_resource(self):
        one = intel.quality_gate(_record(), _item("WATCH_IDOR_BAC"),
                                 session_ready=True, two_accounts=False,
                                 resource_ready=False)
        self.assertEqual(one["action"], "single_principal_discovery")

        two_without_resource = intel.quality_gate(
            _record(), _item("WATCH_IDOR_BAC"), session_ready=True,
            two_accounts=True, resource_ready=False)
        self.assertEqual(two_without_resource["action"],
                         "single_principal_discovery")
        self.assertIn("owned_resource_not_observed",
                      two_without_resource["missing"])

        two_with_resource = intel.quality_gate(
            _record(), _item("WATCH_IDOR_BAC"), session_ready=True,
            two_accounts=True, resource_ready=True)
        self.assertTrue(two_with_resource["ok"], two_with_resource)
        self.assertEqual(two_with_resource["action"], "hunt")
        self.assertEqual(two_with_resource["auth_level"], "two_principal")

    def test_no_session_blocks_only_the_authenticated_lane(self):
        gate = intel.quality_gate(_record(), _item("WATCH_IDOR_BAC"),
                                  session_ready=False, two_accounts=False,
                                  resource_ready=False)
        self.assertEqual(gate["action"], "defer_auth")
        self.assertIn("auth_context_missing", gate["missing"])


class ReadinessStateTests(unittest.TestCase):
    def test_state_names_are_distinct(self):
        self.assertNotEqual(readiness.NO_USABLE_SESSION,
                            readiness.SINGLE_PRINCIPAL_READY)
        self.assertNotEqual(readiness.SINGLE_PRINCIPAL_READY,
                            readiness.TWO_PRINCIPALS_READY)
        self.assertNotEqual(readiness.RESOURCE_NOT_OBSERVED,
                            readiness.OWNERSHIP_VERIFIED)

    def test_profile_identity_alone_is_not_resource_ownership(self):
        # The readiness module only counts the explicit same-object owner
        # correlation, never a bare principal/profile identifier.
        rows = [{
            "resource_ref": "rid_" + "1" * 32,
            "ownership_status": "authenticated_context_only",
        }]
        with mock.patch.object(readiness.db, "db", return_value={
                "resource_evidence": mock.Mock()}):
            collection = readiness.db.db()["resource_evidence"]
            collection.find.return_value.sort.return_value.limit.return_value = rows
            summary = readiness.resource_summary("dell")
        self.assertEqual(summary["observed_count"], 1)
        self.assertEqual(summary["owned_count"], 0)
        self.assertEqual(summary["state"], readiness.RESOURCE_NOT_OBSERVED)


class SinglePrincipalDiscoveryRoutingTests(unittest.TestCase):
    def _item(self):
        return {
            "program_name": "dell",
            "subdomain": "www.dell.com",
            "path": "/myaccount/en-us/orders",
            "endpoint": "https://www.dell.com/myaccount/en-us/orders",
            "category": "WATCH_IDOR_BAC",
            "priority": 45,
            "session_ready": True,
            "auth_account": "behnia",
            "auth_origin": "www.dell.com",
            "auth_level": "single_principal",
            "quality_gate": {
                "ok": False, "action": "single_principal_discovery",
                "missing": ["second_account_session_missing"],
                "auth_level": "single_principal",
            },
        }

    def test_one_session_creates_bounded_discovery_not_a_wait(self):
        item = self._item()
        with mock.patch.object(coverage, "covered", return_value=None), \
             mock.patch.object(coverage, "host_blocked", return_value=False), \
             mock.patch.object(capacity, "can_create",
                               return_value={"ok": True, "reason": "ok"}), \
             mock.patch.object(readiness, "session_snapshot", return_value={
                 "single_principal_ready": True,
                 "usable": [{"account": "behnia"}]}), \
             mock.patch.object(intel, "ensure_single_principal_discovery_task",
                               return_value="T-DISC-1") as ensure:
            result = capacity.create_item(item, verify_session=False)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["task_id"], "T-DISC-1")
        self.assertEqual(result["reason"], "single_principal_discovery_created")
        ensure.assert_called_once()

    def test_no_session_does_not_claim_discovery_started(self):
        item = self._item()
        item["session_ready"] = False
        with mock.patch.object(coverage, "covered", return_value=None), \
             mock.patch.object(coverage, "host_blocked", return_value=False), \
             mock.patch.object(capacity, "can_create",
                               return_value={"ok": True, "reason": "ok"}), \
             mock.patch.object(readiness, "session_snapshot", return_value={
                 "single_principal_ready": False, "usable": []}), \
             mock.patch.object(intel, "ensure_single_principal_discovery_task",
                               return_value=None) as ensure:
            result = capacity.create_item(item, verify_session=False)
        self.assertFalse(result["ok"])
        self.assertIsNone(result.get("task_id"))
        ensure.assert_called_once()


if __name__ == "__main__":
    unittest.main()
