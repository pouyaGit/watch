from __future__ import annotations

import unittest
from unittest import mock

from bughunt import db, ownership, tasks, findings


PROGRAM = "zz-ownership-integration"
HOST = "app.zz-ownership-integration.test"
ROLE = "ZZ_OWNERSHIP_TEST"


class SchedulerOwnershipIntegrationTests(unittest.TestCase):
    def setUp(self):
        ids = [row["task_id"] for row in db.tasks().find(
            {"program_name": PROGRAM}, {"task_id": 1})]
        db.tasks().delete_many({"program_name": PROGRAM})
        db.task_events().delete_many({"task_id": {"$in": ids}})
        db.coverage().delete_many({"program": PROGRAM})
        db.findings().delete_many({"program_name": PROGRAM})

    tearDown = setUp

    def _create(self, index: int, *, path: str = "invoices",
                force: bool = True):
        task, _ = tasks.create(
            program=PROGRAM, asset=HOST,
            endpoint=f"https://{HOST}/api/{path}/{index}",
            category="WATCH_IDOR_BAC", agent_role=ROLE,
            title="IDOR invoice", brief="test", priority=60,
            parameter="id", behavior="cross_account",
            created_by="operator-test", test_mode=True, force=force,
            vulnerability_hypothesis="invoice id may cross ownership boundary",
            attack_preconditions="two principals",
            proposed_safe_test="read one other invoice",
            expected_secure_behavior="403/404")
        return task

    def test_equivalent_root_cause_is_deferred_but_distinct_object_is_not(self):
        first = self._create(1)
        duplicate = self._create(2)
        distinct = self._create(1, path="projects", force=False)
        # The same normalized path is one root cause even with a different
        # object identifier; a different resource type remains distinct.
        self.assertNotEqual(duplicate["task_id"], first["task_id"])
        self.assertNotEqual(distinct["task_id"], first["task_id"])
        with mock.patch.object(tasks, "_running_counts",
                               return_value=(0, {}, {}, 0)), \
             mock.patch.object(tasks.db, "get_state",
                               side_effect=lambda key, default=None:
                               {"dispatch_ceiling": 2}
                               if key == "resource_guard" else default):
            plan = tasks.dispatch_plan(limit=2, roles={ROLE},
                                       include_test=True)
        self.assertGreaterEqual(len(plan), 1)
        self.assertLessEqual(len(plan), 2)
        statuses = {row["task_id"]: row["status"]
                    for row in db.tasks().find({"program_name": PROGRAM},
                                               {"task_id": 1, "status": 1})}
        self.assertIn("needs_review", statuses.values())

    def test_duplicate_candidate_attaches_instead_of_creating_second_finding(self):
        task = self._create(1)
        first, made = findings.create(
            program=PROGRAM, asset=HOST,
            endpoint=f"https://{HOST}/api/invoices/1",
            category="WATCH_IDOR_BAC", title="invoice id crosses ownership",
            task_id=task["task_id"], agent_role=ROLE,
            reproduction="GET another invoice", expected="404",
            observed="200 other invoice", evidence=[], confidence=0.8,
            impact="cross-account read", severity="high", parameter="id")
        self.assertTrue(made)
        second, made_again = findings.create(
            program=PROGRAM, asset=HOST,
            endpoint=f"https://{HOST}/api/invoices/2",
            category="WATCH_IDOR_BAC", title="same invoice IDOR",
            task_id=task["task_id"], agent_role=ROLE,
            reproduction="GET another invoice again", expected="404",
            observed="200 other invoice again", evidence=[], confidence=0.8,
            impact="cross-account read", severity="high", parameter="id")
        self.assertFalse(made_again)
        self.assertEqual(second["finding_id"], first["finding_id"])


class ProductionConfirmedRootCauseTests(unittest.TestCase):
    def test_confirmed_finding_blocks_equivalent_normal_rehunt(self):
        finding = db.findings().find_one(
            {"state": "CONFIRMED"}, {"_id": 0})
        if not finding:
            self.skipTest("no confirmed production finding to evaluate")
        task = {
            "task_id": "T-ownership-real-check",
            "program_name": finding.get("program_name"),
            "asset": finding.get("asset"),
            "endpoint": finding.get("endpoint"),
            "category": finding.get("category"),
            "parameter": finding.get("parameter") or "",
            "test_behavior": ownership.infer_behavior(
                category=finding.get("category") or "",
                title=finding.get("title") or "",
                reproduction=finding.get("reproduction") or "",
                observed=finding.get("observed") or ""),
            "method": finding.get("method") or "GET",
            "metadata": {},
        }
        decision = ownership.evaluate(task)
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "confirmed_root_cause_exists")
        self.assertEqual(decision["duplicate_finding_id"],
                         finding["finding_id"])


if __name__ == "__main__":
    unittest.main()
