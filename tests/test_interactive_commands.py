"""Interactive commands must not turn status/chat text into login approval."""
import json
import unittest
from datetime import datetime, timezone, timedelta
from unittest import mock

from bughunt import interactive as api


class InteractiveSafetyTests(unittest.TestCase):
    def test_supported_explicit_owner_approvals(self):
        for text in ["با حساب totti وارد Dell شو.", "login to Dell with account totti",
                     "/login www.dell.com totti"]:
            self.assertTrue(api.explicit_login(text, "www.dell.com", "totti"), text)

    def test_status_negations_examples_and_wrong_accounts_are_not_approval(self):
        for text in ["وضعیت حساب Dell totti را بررسی کن", "Do not login to Dell with account totti",
                     "Do not /login www.dell.com totti", "Example: /login www.dell.com totti",
                     "login to Dell with account someoneelse", "login to evil.example with account totti",
                     '"با حساب totti وارد Dell شو."', "بررسی کن آیا با حساب totti وارد Dell شو مجاز است"]:
            self.assertFalse(api.explicit_login(text, "www.dell.com", "totti"), text)

    def request(self, text="Check account status", age=0, source="user"):
        return {"message_id": "owner-msg", "created_at": (
            datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat(),
            "message_json": json.dumps({"text": text, "source": source})}

    def test_native_user_receipt_is_required(self):
        with mock.patch.object(api.openbot, "_query", return_value=[]):
            with self.assertRaises(api.Refused):
                api.receipt("agent-test")

    def test_agent_message_cannot_approve(self):
        with mock.patch.object(api.openbot, "_query", side_effect=[
            [self.request()], [{"sender_kind": "agent", "sender_agent_id": "other"}]]):
            with self.assertRaises(api.Refused):
                api.receipt("agent-test")

    def test_routine_cannot_approve(self):
        with mock.patch.object(api.openbot, "_query", side_effect=[
            [self.request()], [], [{"run_id": "routine-run"}]]):
            with self.assertRaises(api.Refused):
                api.receipt("agent-test")

    def test_stale_message_cannot_approve(self):
        with mock.patch.object(api.openbot, "_query", side_effect=[
            [self.request(age=1900)], [], []]):
            with self.assertRaises(api.Refused):
                api.receipt("agent-test")

    def test_task_packet_reuses_existing_work(self):
        with mock.patch.object(api.openbot, "_query", side_effect=[
            [self.request(text="TASK T-20261103-abc [WATCH_XSS]")], [], []]):
            with self.assertRaises(api.Refused):
                api.receipt("agent-test")

    def test_wrong_message_id_cannot_approve(self):
        with mock.patch.object(api.openbot, "_query", return_value=[self.request()]):
            with self.assertRaises(api.Refused):
                api.receipt("agent-test", "different-request")

    def test_wrong_role_cannot_start_login(self):
        with mock.patch.object(api.openbot, "resolve", return_value={"agent_id": "auth-agent"}), \
                mock.patch("bughunt.login.start") as start:
            with self.assertRaises(api.Refused):
                api.approved_login("xss-agent", "msg", "www.dell.com", "totti")
            start.assert_not_called()

    def test_status_request_cannot_start_login_even_from_auth_agent(self):
        with mock.patch.object(api.openbot, "resolve", return_value={"agent_id": "auth-agent"}), \
                mock.patch.object(api, "receipt", return_value={"text": "check Dell totti status"}), \
                mock.patch.object(api.auth, "resolve_identity", return_value={"origin": "www.dell.com", "account": "totti"}), \
                mock.patch("bughunt.login.start") as start:
            with self.assertRaises(api.Refused):
                api.approved_login("auth-agent", "msg", "www.dell.com", "totti")
            start.assert_not_called()

    def test_agent_identity_is_required(self):
        with self.assertRaises(api.Refused):
            api.actor("/opt/watch/bug-hunters")

    def test_unknown_agent_is_refused(self):
        with mock.patch.object(api.openbot, "mapping", return_value={}):
            with self.assertRaises(api.Refused):
                api.actor("/Agents/agent-00000000-0000-0000-0000-000000000000")

    def test_no_arbitrary_execution_kind(self):
        with self.assertRaises(api.Refused):
            api.begin({"role": "WATCH_XSS"}, {}, kind="shell", title="anything")

    def test_no_synthetic_validation_record(self):
        with self.assertRaises(api.Refused):
            api.begin({"role": "WATCH_VALIDATOR"}, {}, kind="validation", title="review")

    def test_approved_login_is_bound_to_verified_native_owner_request(self):
        receipts = mock.Mock()
        with mock.patch.object(api.openbot, "resolve", return_value={"agent_id": "auth-agent"}), \
                mock.patch.object(api, "receipt", return_value={"text": "با حساب totti وارد Dell شو."}) as receipt, \
                mock.patch.object(api.auth, "resolve_identity", return_value={"origin": "www.dell.com", "account": "totti"}), \
                mock.patch.object(api.openbot, "agent_has_active_turn", return_value=True), \
                mock.patch.object(api.auth, "session_active", return_value=False), \
                mock.patch.object(api.db, "db", return_value={"interactive_login_receipts": receipts}), \
                mock.patch("bughunt.login.start", return_value={"attempt_id": "LA-test", "task_id": "T-test"}) as start:
            r = api.approved_login("auth-agent", "native-message", "www.dell.com", "totti")
            receipt.assert_called_once_with("auth-agent", "native-message")
            start.assert_called_once_with(target="www.dell.com", account="totti",
                                          requested_by="owner-chat:native-message", approved=True)
            self.assertEqual(r["attempt_id"], "LA-test")

    def test_same_owner_request_is_not_replayed(self):
        from pymongo.errors import DuplicateKeyError
        receipts = mock.Mock()
        receipts.insert_one.side_effect = DuplicateKeyError("duplicate")
        receipts.find_one.return_value = {"attempt_id": "LA-original", "task_id": "T-original"}
        with mock.patch.object(api.openbot, "resolve", return_value={"agent_id": "auth-agent"}), \
                mock.patch.object(api, "receipt", return_value={"text": "/login www.dell.com totti"}), \
                mock.patch.object(api.auth, "resolve_identity", return_value={"origin": "www.dell.com", "account": "totti"}), \
                mock.patch.object(api.openbot, "agent_has_active_turn", return_value=True), \
                mock.patch.object(api.auth, "session_active", return_value=False), \
                mock.patch.object(api.db, "db", return_value={"interactive_login_receipts": receipts}), \
                mock.patch("bughunt.login.start") as start:
            r = api.approved_login("auth-agent", "native-message", "www.dell.com", "totti")
            self.assertEqual(r["attempt_id"], "LA-original")
            start.assert_not_called()

    def test_internal_cooldown_receipt_records_reason_and_expiry_without_attempt(self):
        from datetime import timedelta
        from bughunt import login
        receipts = mock.Mock()
        retry_at = datetime.now(timezone.utc) + timedelta(seconds=52)
        refusal = login.LoginRefused(
            "retry after operational cooldown", retry_after=52,
            code="login_failure_backoff", next_attempt_at=retry_at)
        with mock.patch.object(api.openbot, "resolve", return_value={"agent_id": "auth-agent"}), \
                mock.patch.object(api, "receipt", return_value={"text": "با حساب totti وارد Dell شو."}), \
                mock.patch.object(api.auth, "resolve_identity", return_value={"origin": "www.dell.com", "account": "totti"}), \
                mock.patch.object(api.openbot, "agent_has_active_turn", return_value=True), \
                mock.patch.object(api.auth, "session_active", return_value=False), \
                mock.patch.object(api.db, "db", return_value={"interactive_login_receipts": receipts}), \
                mock.patch("bughunt.login.start", side_effect=refusal) as start, \
                mock.patch.object(api.tasks, "create") as create_task:
            with self.assertRaises(login.LoginRefused):
                api.approved_login("auth-agent", "native-message", "www.dell.com", "totti")
        start.assert_called_once()
        create_task.assert_not_called()
        update = receipts.update_one.call_args.args[1]["$set"]
        self.assertEqual(update["classification"], "BROKER_COOLDOWN")
        self.assertEqual(update["reason_code"], "login_failure_backoff")
        self.assertEqual(update["retry_after_seconds"], 52)
        self.assertEqual(update["next_attempt_at"], retry_at)
        self.assertNotIn("attempt_id", update)

    def test_invalid_watch_candidate_reference_is_not_created(self):
        self.assertIsNone(api.candidate("watch:not-an-object-id"))

    def test_native_command_preserves_agent_identity_in_task_results(self):
        from types import SimpleNamespace
        from bughunt import cli
        with mock.patch.object(api, "actor", return_value={"agent_id": "native-agent"}), \
                mock.patch.dict("os.environ", {}, clear=True):
            self.assertEqual(cli._executing_agent(SimpleNamespace(agent=None), {}), "native-agent")

    def test_operator_command_keeps_the_dispatch_identity(self):
        from types import SimpleNamespace
        from bughunt import cli
        with mock.patch.object(api, "actor", side_effect=api.Refused("not an agent workspace")), \
                mock.patch.dict("os.environ", {}, clear=True):
            self.assertEqual(cli._executing_agent(SimpleNamespace(agent=None),
                                                   {"agent_id": "leased-agent"}), "leased-agent")

    def test_broker_failure_is_saved_as_failed_not_success_or_orphaned_work(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        task = {"task_id": "T-test", "agent_role": "WATCH_AUTH_SESSION", "status": "queued",
                "metadata": {"mode": "interactive", "kind": "auth-status", "request_agent_id": "native-agent"}}
        with TemporaryDirectory() as folder, \
                mock.patch.object(api.config, "REPORTS", Path(folder)), \
                mock.patch.object(api.tasks, "get", return_value=task), \
                mock.patch.object(api.tasks, "complete", return_value={"status": "failed"}) as finish:
            result = api.save_output("T-test", {"role": "WATCH_AUTH_SESSION", "agent_id": "native-agent"},
                                     {"error": "broker unreachable"})
            self.assertEqual(result["status"], "failed")
            self.assertEqual(finish.call_args.kwargs["status"], "failed")
            self.assertTrue(Path(result["output_reference"]).is_file())


if __name__ == "__main__":
    unittest.main()
