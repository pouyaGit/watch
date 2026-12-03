"""Offline deferred-checker readiness, fairness and Broker-only CLI checks."""
from contextlib import ExitStack
from types import SimpleNamespace
from unittest import TestCase, mock

from bughunt import auth, checker_baseline, cli, coverage, db, interactive, tasks


def checker_task():
    return {"task_id": checker_baseline.TASK_ID, "asset": checker_baseline.HOST,
            "target": checker_baseline.HOST, "program_name": "digicert",
            "endpoint": checker_baseline.URL, "method": "POST",
            "category": "WATCH_ENRICHMENT", "agent_role": "WATCH_PRIORITIZER",
            "status": "queued", "metadata": {},
            "budget": {"max_requests": 1, "timeout_minutes": 15}}


def admission(*blockers):
    return {"ready": not blockers, "reason": blockers[0] if blockers else "ready",
            "blockers": list(blockers), "retry_at": None, "request_count": 0,
            "checks": {"metadata_complete": "missing_observed_order_id" not in blockers}}


def healthy_broker():
    return {"status": "ok", "capabilities": {"checker_baseline_v1": checker_baseline.VERSION}}


class CheckerReadinessTests(TestCase):
    def test_broker_capability_must_be_deployed(self):
        with mock.patch.object(checker_baseline, "readiness", return_value=admission()):
            result = tasks.checker_readiness(checker_task(), broker_health={"status": "ok"})
        self.assertFalse(result["ready"])
        self.assertIn("broker_execution_unavailable", result["blockers"])
        self.assertEqual(result["request_count"], 0)

    def test_bad_checker_metadata_defers_without_breaking_scheduler(self):
        with mock.patch.object(checker_baseline, "readiness", side_effect=ValueError("bad metadata")):
            result = tasks.checker_readiness(checker_task(), broker_health=healthy_broker())
        self.assertEqual(result["blockers"], ["checker_readiness_unavailable"])
        self.assertFalse(result["ready"])

    def test_same_deferred_reason_does_not_create_repeated_events(self):
        task = checker_task()
        state = admission("missing_observed_order_id")
        collection = mock.Mock()
        collection.update_one.return_value.modified_count = 1
        with mock.patch.object(db, "tasks", return_value=collection), mock.patch.object(db, "event") as event:
            tasks._record_checker_readiness(task, state)
            saved = collection.update_one.call_args.args[1]["$set"]["metadata.checker_readiness"]
            task["metadata"]["checker_readiness"] = saved
            tasks._record_checker_readiness(task, state)
        collection.update_one.assert_called_once()
        event.assert_called_once()
        self.assertEqual(event.call_args.args[1], "discovery_deferred")
        update = collection.update_one.call_args.args[1]
        self.assertNotIn("$inc", update)
        self.assertNotIn("status", update["$set"])


class DeferredDispatchTests(TestCase):
    def plan(self, readiness):
        checker = checker_task()
        other = {**checker_task(), "task_id": "other", "program_name": "wien",
                 "asset": "other.test", "endpoint": "https://other.test/status",
                 "agent_role": "WATCH_OTHER"}
        collection = mock.Mock()
        collection.find.return_value.sort.return_value.limit.return_value = [checker, other]
        collection.find_one_and_update.side_effect = lambda query, update, **kwargs: {
            **(checker if query["task_id"] == checker["task_id"] else other), **update["$set"]}
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(db, "tasks", return_value=collection))
            stack.enter_context(mock.patch.object(db, "event"))
            stack.enter_context(mock.patch.object(db, "get_state", return_value={} ))
            stack.enter_context(mock.patch.object(tasks, "_running_counts", return_value=(0, {}, {}, 0)))
            stack.enter_context(mock.patch.object(tasks, "_record_checker_readiness"))
            stack.enter_context(mock.patch.object(auth, "broker_call", return_value=healthy_broker()))
            stack.enter_context(mock.patch.object(auth, "host_in_program_scope", return_value=True))
            stack.enter_context(mock.patch.object(checker_baseline, "readiness", return_value=readiness))
            stack.enter_context(mock.patch.object(coverage, "host_blocked", return_value=None))
            plan = tasks._dispatch_plan_locked(limit=2)
        return plan, collection

    def test_expired_cooldown_does_not_dispatch_missing_request_inputs(self):
        plan, collection = self.plan(admission("missing_observed_order_id"))
        self.assertEqual([row["task_id"] for row in plan], ["other"])
        self.assertEqual(collection.find_one_and_update.call_count, 1)

    def test_renewed_denial_still_defers_checker_and_preserves_other_work(self):
        plan, _ = self.plan(admission("active_host_cooldown"))
        self.assertEqual([row["task_id"] for row in plan], ["other"])

    def test_complete_ready_checker_can_use_existing_dispatcher(self):
        plan, _ = self.plan(admission())
        self.assertEqual({row["task_id"] for row in plan}, {checker_baseline.TASK_ID, "other"})
        self.assertTrue(all(row["status"] == "assigned" for row in plan))


class UnsentClaimTests(TestCase):
    def test_unsent_running_claim_returns_to_queue_without_retry_consumption(self):
        task = {**checker_task(), "status": "running", "agent_id": "assigned-agent", "attempts": 1}
        collection = mock.Mock()
        collection.update_one.return_value.modified_count = 1
        with mock.patch.object(db, "tasks", return_value=collection), mock.patch.object(db, "event"):
            returned = tasks.defer_checker(task, "assigned-agent", admission("active_host_cooldown"))
        self.assertTrue(returned)
        query, update = collection.update_one.call_args.args
        self.assertEqual(query["checker_baseline_attempt"], {"$exists": False})
        self.assertEqual(update["$set"]["status"], "queued")
        self.assertEqual(update["$set"]["attempts"], 0)
        self.assertNotIn("$inc", update)
        self.assertFalse(any(key.startswith("budget.") for key in update["$set"]))

    def test_consumed_or_wrong_actor_request_cannot_return_claim(self):
        base = {**checker_task(), "status": "running", "agent_id": "assigned-agent", "attempts": 1}
        with mock.patch.object(db, "tasks") as collection:
            self.assertFalse(tasks.defer_checker({**base, "checker_baseline_attempt": {"state": "reserved"}},
                                                "assigned-agent", admission("bad")))
            self.assertFalse(tasks.defer_checker(base, "other-agent", admission("bad")))
        collection.assert_not_called()


class CheckerCliTests(TestCase):
    def test_execute_calls_only_task_bound_broker_route(self):
        args = SimpleNamespace(action="run", task_id=checker_baseline.TASK_ID)
        with mock.patch.object(tasks, "get", return_value=checker_task()), \
                mock.patch.object(interactive, "actor", return_value={"agent_id": "assigned-agent"}), \
                mock.patch.object(auth, "broker_call", return_value={"result": "NOT_SENT"}) as broker, \
                mock.patch.object(cli, "_print"):
            cli.cmd_checker_baseline(args)
        broker.assert_called_once_with("/v1/checker-baseline", "POST", {
            "task_id": checker_baseline.TASK_ID, "agent_id": "assigned-agent"}, timeout=45)

    def test_readiness_is_read_only_and_does_not_claim(self):
        args = SimpleNamespace(action="readiness", task_id=checker_baseline.TASK_ID)
        with mock.patch.object(tasks, "get", return_value=checker_task()), \
                mock.patch.object(tasks, "checker_readiness", return_value=admission("active_host_cooldown")), \
                mock.patch.object(tasks, "claim") as claim, mock.patch.object(cli, "_print"):
            cli.cmd_checker_baseline(args)
        claim.assert_not_called()

    def test_cli_has_no_arbitrary_url_body_or_account_arguments(self):
        parser = cli.build_parser()
        args = parser.parse_args(["checker-baseline", "run", checker_baseline.TASK_ID])
        self.assertEqual(args.func, cli.cmd_checker_baseline)
        for name in ("url", "body", "account", "headers", "method"):
            self.assertFalse(hasattr(args, name))
