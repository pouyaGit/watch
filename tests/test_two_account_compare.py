"""Task-bound two-account comparison policy and metadata regressions."""
from __future__ import annotations

import unittest
from unittest import mock

from bughunt import authorization, guard_server as gs, scoring

ORIGIN = "accounts.example.test"
HOST = "app.example.test"
URL = f"https://{HOST}/objects/42"
OWNER, OTHER = "alice", "bob"


class CompareBindingTests(unittest.TestCase):
    def identities(self, target, account=None):
        rows = {
            OWNER: {"origin": ORIGIN, "account": OWNER, "program": "fixture"},
            OTHER: {"origin": ORIGIN, "account": OTHER, "program": "fixture"},
        }
        return rows.get(account)

    def test_binding_returns_two_native_prepare_receipts(self):
        with mock.patch.object(authorization.auth, "resolve_identity",
                               side_effect=self.identities), \
             mock.patch.object(authorization.auth, "host_in_program_scope",
                               return_value=True), \
             mock.patch.object(authorization.auth, "session_active",
                               return_value=True), \
             mock.patch.object(authorization, "_request") as request:
            binding = authorization.compare_binding(
                target=ORIGIN, url=URL, owner_account=OWNER,
                other_account=OTHER, task_id="T-COMPARE", agent_id="agent",
                delivery_id="delivery")
        self.assertTrue(binding["ok"], binding)
        self.assertEqual(binding["request_count"], 0)
        self.assertEqual(len(binding["prepare_commands"]), 2)
        self.assertIn("--account alice", binding["prepare_commands"][0])
        self.assertIn("--account bob", binding["prepare_commands"][1])
        self.assertNotEqual(binding["owner_approval_sha256"],
                            binding["other_approval_sha256"])
        request.assert_not_called()

    def test_binding_requires_one_program_and_one_origin(self):
        def identities(target, account=None):
            return {"origin": ORIGIN if account == OWNER else "other.example.test",
                    "account": account, "program": "fixture"}
        with mock.patch.object(authorization.auth, "resolve_identity",
                               side_effect=identities), \
             mock.patch.object(authorization.auth, "host_in_program_scope",
                               return_value=True), \
             mock.patch.object(authorization.auth, "session_active",
                               return_value=True):
            binding = authorization.compare_binding(
                target=ORIGIN, url=URL, owner_account=OWNER,
                other_account=OTHER, task_id="T", agent_id="a",
                delivery_id="d")
        self.assertFalse(binding["ok"])
        self.assertEqual(binding["result"], "BLOCKED_AUTH")


class GuardComparisonPolicyTests(unittest.TestCase):
    def task(self, **overrides):
        task = {
            "task_id": "T-COMPARE", "category": "WATCH_IDOR_BAC",
            "method": "GET", "auth_account": OWNER, "owner_account": OTHER,
            "metadata": {"comparison_mode": "read_only_two_account",
                         "comparison_accounts": [OWNER, OTHER],
                         "comparison_other_account": OTHER},
        }
        task.update(overrides)
        return task

    def test_owner_and_recorded_peer_are_allowed(self):
        task = self.task()
        self.assertFalse(gs.comparison_account_allowed(task, OWNER))
        self.assertTrue(gs.comparison_account_allowed(task, OTHER))
        self.assertFalse(gs.comparison_account_allowed(self.task(
            metadata={}), OTHER))
        self.assertFalse(gs.comparison_account_allowed(self.task(
            category="WATCH_XSS"), OTHER))
        self.assertFalse(gs.comparison_account_allowed(self.task(
            method="POST"), OTHER))
        self.assertFalse(gs.comparison_account_allowed(self.task(
            owner_account="carol"), OTHER))
        self.assertFalse(gs.comparison_account_allowed(task, "carol"))


class ComparisonMetadataTests(unittest.TestCase):
    def test_two_principal_task_records_both_accounts(self):
        item = {
            "program_name": "fixture", "subdomain": HOST, "endpoint": URL,
            "path": "/objects/42", "category": "WATCH_IDOR_BAC",
            "priority": 90, "auth_level": "two_principal",
            "auth_account": OWNER, "owner_account": OTHER,
            "intel": {"method": "GET"}, "quality_gate": {"ok": True},
            "params": [], "body_params": [], "tech": [], "evidence": [],
        }
        with mock.patch("bughunt.scoring.tasks.create",
                        return_value=({}, True)) as create:
            scoring.create_task(item, auth_target=ORIGIN,
                                auth_account=OWNER)
        metadata = create.call_args.kwargs["metadata"]
        self.assertEqual(metadata["comparison_accounts"], [OWNER, OTHER])
        self.assertEqual(metadata["comparison_other_account"], OTHER)
        self.assertEqual(metadata["comparison_mode"], "read_only_two_account")
        self.assertEqual(metadata["comparison_resource"], URL)
        self.assertTrue(create.call_args.kwargs["auth_required"])


if __name__ == "__main__":
    unittest.main()
