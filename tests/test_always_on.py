"""Tests for always-on scheduling and removed daily task budgets.

These tests use only the agent-owned ``bughunt`` database with a dedicated
program name.  They never send traffic to a target and never touch Watch.
"""
from __future__ import annotations

import os
import unittest
from datetime import timedelta
from unittest import mock

from bughunt import capacity, coverage, db, tasks, tick


PROGRAM = "zz-always-on"
HOST = "app.zz-always-on.test"
ROLE = "ZZ_ALWAYS_ON_TEST"


class NoDailyTaskBudgetTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {
            "BUGHUNT_MAX_TASKS_PER_DAY": "0",
            "BUGHUNT_MAX_WORK_MINUTES_PER_DAY": "0",
            "BUGHUNT_MAX_TASKS_PER_HOST_PER_DAY": "0",
            "BUGHUNT_PROGRAM_DAILY_CAP_DEFAULT": "0",
            "BUGHUNT_PROGRAM_DAILY_CAPS": "",
            "BUGHUNT_READY_TARGET": "8",
            "BUGHUNT_BATCH_MAX": "8",
        })
        self.env.start()
        db.capacity_events().delete_many({"program": PROGRAM})

    def tearDown(self):
        self.env.stop()
        db.capacity_events().delete_many({"program": PROGRAM})

    def _event(self, index: int, host: str = HOST):
        db.capacity_events().insert_one({
            "event_id": f"T-ALWAYS-{index}", "at": db.utcnow(),
            "program": PROGRAM, "host": host, "kind": "hunt",
            "work_minutes": 45, "task_id": f"T-ALWAYS-{index}",
            "day": db.iso()[:10],
        })

    def test_global_and_per_program_caps_are_disabled(self):
        for index in range(120):
            self._event(index)
        # 120 executions in 24h exceed the old 80 global and 24 per-program
        # budgets. Admission must still be open.
        result = capacity.can_create(PROGRAM, HOST, 45)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["cap_mode"], "unlimited")
        self.assertEqual(capacity.program_caps(), {})

    def test_host_daily_cap_no_longer_blocks_the_second_hypothesis(self):
        for index in range(10):
            self._event(index, host=HOST)
        self.assertTrue(capacity.can_create(PROGRAM, HOST, 45)["ok"])

    def test_status_reports_unlimited_mode(self):
        with mock.patch.object(capacity.db, "program_names", return_value=[PROGRAM]):
            state = capacity.status()
        self.assertIsNone(state["global"]["cap_tasks"])
        self.assertEqual(state["global"]["cap_mode"], "unlimited")
        self.assertIsNone(state["programs"][PROGRAM]["cap_tasks"])


class ContinuousRefillTests(unittest.TestCase):
    def _item(self, index: int):
        path = f"/api/item{index}"
        return {
            "program_name": PROGRAM, "subdomain": f"h{index}.zz-always-on.test",
            "path": path, "normalized_path": coverage.normalize_path(path),
            "category": "WATCH_XSS", "priority": 60, "requires_auth": False,
            "endpoint": f"https://h{index}.zz-always-on.test{path}",
            "params": ["q"], "body_params": [], "tech": [], "evidence": [],
            "auth_account": "", "auth_origin": "",
        }

    def test_refill_works_after_the_queue_is_drained_twice(self):
        first = [self._item(0), self._item(1), self._item(2)]
        second = [self._item(3), self._item(4), self._item(5)]
        expected_hosts = [item["subdomain"] for item in first[:2] + second[:2]]
        created_ids = []

        def create(item, **_kwargs):
            created_ids.append(item["subdomain"])
            return {"ok": True, "task_id": f"T-REFILL-{len(created_ids)}"}

        with mock.patch.object(capacity.db, "get_state", return_value=False), \
             mock.patch.object(capacity.db, "program_names", return_value=[PROGRAM]), \
             mock.patch.object(capacity.db, "acquire_lock", return_value="lock"), \
             mock.patch.object(capacity.db, "release_lock", return_value=None), \
             mock.patch.object(capacity, "_ready_count", return_value=0), \
             mock.patch.object(capacity, "ready_target", return_value=2), \
             mock.patch.object(capacity, "batch_max", return_value=2), \
             mock.patch.object(capacity, "global_cap", return_value=0), \
             mock.patch.object(capacity, "program_caps", return_value={}), \
             mock.patch.object(capacity.openbot, "memory_level", return_value="ok"), \
             mock.patch.object(capacity.openbot, "live_agents",
                               return_value=[{"id": "agent-x"}]), \
             mock.patch.object(capacity.openbot, "resolve",
                               return_value={"agent_id": "agent-x"}), \
             mock.patch.object(capacity.scoring, "prioritise",
                               side_effect=[{"ranked": first},
                                            {"ranked": second}]), \
             mock.patch.object(capacity, "create_item", side_effect=create):
            one = capacity.replenish(programs_list=[PROGRAM])
            two = capacity.replenish(programs_list=[PROGRAM])
        self.assertEqual(len(one["created"]), 2)
        self.assertEqual(len(two["created"]), 2)
        self.assertEqual(created_ids, expected_hosts)
        self.assertEqual(one["cap_mode"], "unlimited")

    def test_low_memory_throttles_but_does_not_stop_refill(self):
        items = [self._item(10), self._item(11), self._item(12)]
        created: list[str] = []

        def create(_item, **_kwargs):
            created.append(_item["subdomain"])
            return {"ok": True, "task_id": f"T-LOW-{len(created)}"}

        with mock.patch.object(capacity.db, "get_state", return_value=False), \
             mock.patch.object(capacity.db, "program_names", return_value=[PROGRAM]), \
             mock.patch.object(capacity.db, "acquire_lock", return_value="lock"), \
             mock.patch.object(capacity.db, "release_lock", return_value=None), \
             mock.patch.object(capacity, "_ready_count", return_value=0), \
             mock.patch.object(capacity, "ready_target", return_value=8), \
             mock.patch.object(capacity, "batch_max", return_value=8), \
             mock.patch.object(capacity, "global_cap", return_value=0), \
             mock.patch.object(capacity, "program_caps", return_value={}), \
             mock.patch.object(capacity.openbot, "memory_level", return_value="low"), \
             mock.patch.object(capacity.openbot, "live_agents",
                               return_value=[{"id": "agent-x"}]), \
             mock.patch.object(capacity.openbot, "resolve",
                               return_value={"agent_id": "agent-x"}), \
             mock.patch.object(capacity.scoring, "prioritise",
                               return_value={"ranked": items}), \
             mock.patch.object(capacity, "create_item", side_effect=create):
            result = capacity.replenish(programs_list=[PROGRAM])
        self.assertEqual(result["memory_level"], "low")
        self.assertEqual(len(result["created"]), 2)
        self.assertEqual(result["cap_mode"], "unlimited")

    def test_two_workers_can_use_one_program_without_a_third(self):
        second_role = ROLE + "_2"
        for index, role in enumerate((ROLE, second_role, ROLE)):
            tasks.create(
                program=PROGRAM, asset=HOST,
                endpoint=f"https://{HOST}/two-worker-{index}",
                category="WATCH_XSS", agent_role=role,
                title="two worker", brief="test", priority=70 - index,
                created_by="WATCH_PRIORITIZER", test_mode=True,
                vulnerability_hypothesis="reflected input may execute",
                attack_preconditions="parameter is reflected",
                proposed_safe_test="send a harmless marker",
                expected_secure_behavior="marker is encoded")
        try:
            with mock.patch.object(tasks, "_running_counts",
                                   return_value=(0, {}, {}, 0)), \
                 mock.patch.object(tasks.db, "get_state", side_effect=lambda key, default=None:
                                   {"dispatch_ceiling": 2} if key == "resource_guard" else default), \
                 mock.patch.object(tasks.ownership, "evaluate",
                                   return_value={"allowed": True, "reason": "test"}), \
                 mock.patch("bughunt.intel.ensure_task_intel",
                            side_effect=lambda row: {**row, "quality_gate_passed": True,
                                                     "quality_gate": {"ok": True, "missing": []}}):
                plan = tasks.dispatch_plan(limit=2, roles={ROLE, second_role})
            self.assertEqual(len(plan), 2)
            self.assertEqual(db.tasks().count_documents(
                {"program_name": PROGRAM, "agent_role": {"$in": [ROLE, second_role]},
                 "status": "queued"}), 1)
        finally:
            ids = [row["task_id"] for row in db.tasks().find(
                {"program_name": PROGRAM}, {"task_id": 1})]
            db.tasks().delete_many({"task_id": {"$in": ids}})
            db.task_events().delete_many({"task_id": {"$in": ids}})


class IndependentHypothesisTests(unittest.TestCase):
    def setUp(self):
        db.coverage().delete_many({"program": PROGRAM})

    def tearDown(self):
        db.coverage().delete_many({"program": PROGRAM})

    def test_one_category_does_not_cover_another(self):
        task = {"task_id": "T-HYP-1", "program_name": PROGRAM, "asset": HOST,
                "endpoint": f"https://{HOST}/api/user/1",
                "category": "WATCH_XSS"}
        coverage.record(task, tested=True, outcome="tested",
                        validity={"status": "VALID_NEGATIVE",
                                  "coverage_eligible": True,
                                  "coverage_outcome": "tested"})
        path = coverage.normalize_path("/api/user/1")
        self.assertIsNotNone(coverage.covered(PROGRAM, HOST, path, "WATCH_XSS"))
        self.assertIsNone(coverage.covered(PROGRAM, HOST, path, "WATCH_IDOR_BAC"))
        self.assertIsNone(coverage.covered(PROGRAM, HOST, path,
                                           "WATCH_BUSINESS_LOGIC"))


class ResearchFeedTests(unittest.TestCase):
    def test_research_task_is_queued_only_when_none_is_open(self):
        fake_collection = mock.Mock()
        fake_collection.find_one.return_value = None
        fake_tasks_module = mock.Mock()
        fake_tasks_module.create.return_value = (
            {"task_id": "T-RESEARCH-TEST", "status": "queued"}, True)
        with mock.patch.object(tick.db, "get_state", return_value=False), \
             mock.patch.object(tick.db, "program_names", return_value=["digicert"]), \
             mock.patch.object(tick.db, "tasks", return_value=fake_collection), \
             mock.patch.object(tick, "tasks", fake_tasks_module):
            made = tick.ensure_research_task(force=True)
        self.assertEqual(made["task_id"], "T-RESEARCH-TEST")
        fake_tasks_module.create.assert_called_once()
        brief = fake_tasks_module.create.call_args.kwargs["brief"]
        self.assertIn("bb research add", brief)
        self.assertIn("--program", brief)

    def test_open_research_task_prevents_a_duplicate(self):
        fake_collection = mock.Mock()
        fake_collection.find_one.return_value = {"task_id": "T-OPEN",
                                                 "status": "running"}
        with mock.patch.object(tick.db, "get_state", return_value=False), \
             mock.patch.object(tick.db, "tasks", return_value=fake_collection):
            self.assertIsNone(tick.ensure_research_task())


if __name__ == "__main__":
    unittest.main()
