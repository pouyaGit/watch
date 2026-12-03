"""Regression tests for Scheduler -> Coordinator -> native Agent delivery.

These use synthetic Task documents in the normal bughunt database, a mocked
OpenBot transport and no target traffic. They cover the production failure
where an authenticated Task could not be selected by the Scheduler and a
direct-chat self-claim produced a running Task with no native delivery.
"""
from __future__ import annotations

import unittest
from unittest import mock

from bughunt import auth, cli, db, interactive, openbot, tasks, tick

PROGRAM = "zz-native-delivery-repair.test"
ASSET = "app.zz-native-delivery-repair.test"
ORIGIN = "accounts.zz-native-delivery-repair.test"
ACCOUNT = "fixture-owner"
ROLE = "ZZ_NATIVE_DELIVERY_TEST"
AGENT = "agent-fixture-native-delivery"
OTHER_AGENT = "agent-fixture-other"


class SchedulerNativeDeliveryTests(unittest.TestCase):
    def setUp(self):
        self._clean()
        self.task, _ = tasks.create(
            program=PROGRAM, asset=ASSET,
            endpoint=f"https://{ASSET}/api/v1/ca?sort=status",
            category="WATCH_DISCOVERY", agent_role=ROLE,
            title="Synthetic authenticated access verification",
            brief="One read-only GET; synthetic local fixture only.",
            priority=50, auth_required=True,
            auth_target=ORIGIN, auth_account=ACCOUNT,
            quality_gate_passed=True, created_by="operator-test",
            test_mode=True, max_requests=1, timeout_minutes=15,
            metadata={"kind": "owner_access_verification",
                      "security_finding": False},
            force=True)
        self.task_id = self.task["task_id"]

    def tearDown(self):
        self._clean()

    def _clean(self):
        ids = [row["task_id"] for row in db.tasks().find(
            {"program_name": PROGRAM}, {"task_id": 1})]
        db.tasks().delete_many({"program_name": PROGRAM})
        if ids:
            db.task_events().delete_many({"task_id": {"$in": ids}})
        db.coverage().delete_many({"program": PROGRAM})
        db.findings().delete_many({"program_name": PROGRAM})

    def _lease(self, *, session_active: bool = True,
               include_test: bool = True):
        resolved = {"agent_id": AGENT, "name": "Synthetic IDOR Hunter",
                    "allow_automation": True}
        with mock.patch.object(tasks.db, "acquire_lock", return_value="test-lock"), \
             mock.patch.object(tasks.db, "release_lock"), \
             mock.patch.object(tasks, "_running_counts",
                               return_value=(0, {}, {}, 0)), \
             mock.patch.object(tasks.db, "get_state",
                               side_effect=lambda key, default=None:
                               {"dispatch_ceiling": 2}
                               if key == "resource_guard" else default), \
             mock.patch.object(auth, "session_active",
                               return_value=session_active), \
             mock.patch.object(auth, "host_in_program_scope",
                               return_value=True), \
             mock.patch.object(openbot, "resolve", return_value=resolved):
            return tasks.dispatch_plan(limit=1, roles={ROLE},
                                       include_test=include_test)

    def _deliver(self, plan, *, delivery_id: str = "delivery-fixture-native",
                 allow_automation: bool = True):
        resolved = {"agent_id": AGENT, "name": "Synthetic IDOR Hunter",
                    "allow_automation": allow_automation}
        with mock.patch.object(openbot, "resolve", return_value=resolved), \
             mock.patch.object(openbot, "send_message",
                               return_value={"deliveries": [{"id": delivery_id}]}) as sent:
            entries = tick.deliver_plan(plan, auto_send=True)
        return entries, sent

    def _claim(self, agent_id: str = AGENT,
               delivery_active: bool = True):
        with mock.patch.object(openbot, "delivery_is_active_for_agent",
                               return_value=delivery_active):
            return tasks.claim(self.task_id, agent_id)

    def _auth_execution(self, *, delivery_active: bool = True):
        who = {"agent_id": AGENT, "role": ROLE}
        with mock.patch.object(interactive, "actor", return_value=who), \
             mock.patch.object(openbot, "delivery_is_active_for_agent",
                               return_value=delivery_active):
            return cli._auth_execution(self.task_id)

    def _events(self):
        return [row["kind"] for row in db.task_events().find(
            {"task_id": self.task_id}, {"kind": 1}).sort("at", 1)]

    def test_scheduler_dispatches_authenticated_task_and_binding_succeeds(self):
        plan = self._lease()
        self.assertEqual([row["task_id"] for row in plan], [self.task_id])
        leased = tasks.get(self.task_id)
        self.assertEqual(leased["status"], "assigned")
        self.assertEqual(leased["agent_id"], AGENT)
        self.assertIsNone(leased["delivery_id"])

        entries, sent = self._deliver(plan)
        self.assertEqual(entries[0]["delivery_id"], "delivery-fixture-native")
        self.assertEqual(entries[0]["delivered_by"], "scheduler")
        self.assertEqual(sent.call_count, 1)
        delivered = tasks.get(self.task_id)
        self.assertEqual(delivered["agent_id"], AGENT)
        self.assertEqual(delivered["delivery_id"], "delivery-fixture-native")

        claimed = self._claim()
        self.assertEqual(claimed["status"], "running")
        self.assertEqual(claimed["agent_id"], AGENT)
        who = self._auth_execution()
        self.assertEqual(who, {"task_id": self.task_id, "agent_id": AGENT,
                               "delivery_id": "delivery-fixture-native"})
        events = self._events()
        self.assertIn("dispatched", events)
        self.assertIn("delegated", events)
        self.assertIn("started", events)

    def test_direct_chat_self_claim_without_delivery_denied(self):
        result = self._claim()
        self.assertIsNone(result)
        task = tasks.get(self.task_id)
        self.assertEqual(task["status"], "queued")
        self.assertIsNone(task["agent_id"])
        self.assertIsNone(task["delivery_id"])
        self.assertIn("claim_denied_delivery_required", self._events())
        with self.assertRaises(SystemExit) as error:
            self._auth_execution()
        self.assertEqual(str(error.exception),
                         "running_task_owned_by_native_agent_required")

    def test_wrong_agent_cannot_claim_scheduler_delivery(self):
        plan = self._lease()
        self._deliver(plan)
        result = self._claim(OTHER_AGENT)
        self.assertIsNone(result)
        task = tasks.get(self.task_id)
        self.assertEqual(task["status"], "assigned")
        self.assertEqual(task["agent_id"], AGENT)
        self.assertIn("claim_denied_wrong_agent", self._events())

    def test_stale_delivery_denied_at_claim_and_auth_execution(self):
        plan = self._lease()
        self._deliver(plan)
        result = self._claim(delivery_active=False)
        self.assertIsNone(result)
        task = tasks.get(self.task_id)
        self.assertEqual(task["status"], "assigned")
        self.assertIn("claim_denied_stale_delivery", self._events())

        # Legacy/bad state: a running Task whose delivery is no longer live.
        db.tasks().update_one(
            {"task_id": self.task_id},
            {"$set": {"status": "running", "agent_id": AGENT,
                      "delivery_id": "delivery-fixture-native"}})
        with self.assertRaises(SystemExit) as error:
            self._auth_execution(delivery_active=False)
        self.assertEqual(str(error.exception), "native_task_delivery_not_active")

    def test_replayed_claim_and_completed_or_failed_task_denied(self):
        plan = self._lease()
        self._deliver(plan)
        self.assertIsNotNone(self._claim())
        # A second claim is a replay and cannot start the same Task twice.
        self.assertIsNone(self._claim())
        self.assertEqual(tasks.get(self.task_id)["status"], "running")
        for terminal in ("completed", "failed"):
            db.tasks().update_one(
                {"task_id": self.task_id}, {"$set": {"status": terminal}})
            self.assertIsNone(self._claim())
            with self.assertRaises(SystemExit) as error:
                self._auth_execution()
            self.assertEqual(str(error.exception),
                             "running_task_owned_by_native_agent_required")

    def test_authenticated_task_without_live_session_is_deferred(self):
        plan = self._lease(session_active=False)
        self.assertEqual(plan, [])
        task = tasks.get(self.task_id)
        self.assertEqual(task["status"], "queued")
        self.assertEqual(
            (task.get("dispatch_auth_admission") or {}).get("reason"),
            "auth_session_unavailable")
        events = db.task_events().find(
            {"task_id": self.task_id, "kind": "dispatch_deferred"},
            {"detail": 1})
        self.assertTrue(any(
            row["detail"].get("reason") == "auth_session_unavailable"
            for row in events))

    def test_dispatched_task_reaches_describe_binding_without_sending(self):
        plan = self._lease()
        self._deliver(plan)
        self.assertIsNotNone(self._claim())
        parser = cli.build_parser()
        args = parser.parse_args([
            "auth", "request", "--task-id", self.task_id,
            "--target", ORIGIN, "--account", ACCOUNT, "--method", "GET",
            "--url", self.task["endpoint"], "--describe-binding"])
        who = {"agent_id": AGENT, "role": ROLE}
        with mock.patch.object(interactive, "actor", return_value=who), \
             mock.patch.object(openbot, "delivery_is_active_for_agent",
                               return_value=True), \
             mock.patch.object(cli, "_print") as output, \
             mock.patch.object(auth, "broker_call") as broker_call:
            cli.cmd_auth(args)
        broker_call.assert_not_called()
        result = output.call_args.args[0]
        self.assertEqual(result["target_request_sent"], False)
        self.assertTrue(result["request_digest"])
        self.assertIn("--prepare", result["prepare_command"])
        self.assertIn(self.task["endpoint"], result["prepare_command"])

    def test_no_send_means_no_ownership_is_recorded(self):
        plan = self._lease()
        with mock.patch.object(openbot, "resolve",
                               return_value={"agent_id": AGENT,
                                             "name": "Synthetic IDOR Hunter",
                                             "allow_automation": False}), \
             mock.patch.object(openbot, "send_message") as sent:
            entries = tick.deliver_plan(plan, auto_send=True)
        sent.assert_not_called()
        self.assertIsNone(entries[0]["delivery_id"])
        task = tasks.get(self.task_id)
        self.assertEqual(task["status"], "assigned")
        self.assertIsNone(task["delivery_id"])
        self.assertIsNone(self._claim())


if __name__ == "__main__":
    unittest.main()
