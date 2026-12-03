from __future__ import annotations

import builtins
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from bughunt import context_guard, lab_hold, lab_scope, tasks


class HoldStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = {}

    def tearDown(self):
        self.tmp.cleanup()

    def _set_state(self, key, value):
        self.state[key] = value

    def _get_state(self, key, default=None):
        return self.state.get(key, default)

    def test_hold_is_independent_of_pause_and_cooldown(self):
        import bughunt.db as real_db
        with patch.object(real_db, "get_state", side_effect=self._get_state), \
             patch.object(real_db, "set_state", side_effect=self._set_state), \
             patch.object(real_db, "iso", return_value="now"), \
             patch.object(real_db, "event", return_value=None), \
             patch.object(lab_hold, "HOLD_DIR", Path(self.tmp.name)), \
             patch.object(lab_hold, "RELEASE_DIR", Path(self.tmp.name)), \
             patch.object(context_guard, "require_lab_context", return_value={}), \
             patch.object(lab_hold, "_context", return_value="api-blind-lab"):
            doc = lab_hold.set_hold(context="api-blind-lab", reason="stop",
                                    source="test", source_message_ids=["m1"])
            self.assertTrue(lab_hold.active())
            self.assertIn("operator hold", lab_hold.problem("HTTP request") or "")
            # A pause/cooldown/worker change cannot clear it.
            self.state["paused"] = False
            self.assertTrue(lab_hold.active())
            # Wrong token is refused.
            (Path(self.tmp.name) / "api-blind-lab.release").write_text("wrong")
            self.assertFalse(lab_hold.release_authorized())
            # Correct root-owned token is required.
            token = doc["release_token"]
            release = Path(self.tmp.name) / "api-blind-lab.release"
            release.write_text(token)
            os.chmod(release, 0o600)
            self.assertTrue(lab_hold.release_authorized())
            out = lab_hold.release(actor="test", source="test", authorized=False)
            self.assertTrue(out["released"])
            self.assertFalse(lab_hold.active())


class ScopeHoldTests(unittest.TestCase):
    def test_scope_rejects_target_operations_under_hold(self):
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(lab_scope, "hold_problem", return_value="operator hold active"):
            self.assertIn("operator hold", lab_scope.task_spec_problem(
                lab_scope.PROGRAM, lab_scope.HOST, lab_scope.BASE_URL) or "")
            self.assertIn("operator hold", lab_scope.url_problem(
                lab_scope.BASE_URL, task_id="T") or "")
            self.assertFalse(lab_scope.reserve("T"))
            self.assertIsNone(lab_scope.task_for("T"))


class PacketTests(unittest.TestCase):
    def test_last_note_is_delivered_in_packet(self):
        task = {
            "task_id": "T-TEST", "agent_role": "WATCH_VALIDATOR",
            "category": "VALIDATION", "program_name": "api-blind-lab",
            "asset": "watch-api-lab", "endpoint": "http://watch-api-lab:80/x",
            "lab_context": "api-blind-lab", "brief": "brief",
            "last_note": "OPERATOR NOTE: do not run until released",
            "budget": {"max_requests": 6},
        }
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(lab_scope, "CONTEXT", "api-blind-lab"), \
             patch.object(lab_scope, "PROGRAM", "api-blind-lab"), \
             patch.object(lab_scope, "HOST", "watch-api-lab"), \
             patch.object(lab_scope, "IP", "172.29.119.250"), \
             patch.object(lab_scope, "PORT", 80), \
             patch.object(lab_scope, "BASE_URL", "http://watch-api-lab:80"):
            packet = tasks.agent_packet(task)
        self.assertIn("OPERATOR NOTE", packet)
        self.assertIn("do not run until released", packet)


class AccountingTests(unittest.TestCase):
    def test_refund_does_not_charge_a_dead_frontend(self):
        from bughunt import guard_server as gs
        tmp = tempfile.TemporaryDirectory()
        ledger = gs.Ledger(Path(tmp.name) / "ledger.sqlite3")
        try:
            ok, _, rid = ledger.reserve(
                task_id="T-TEST", program="api-blind-lab",
                host="watch-api-lab", limit=5, method="GET",
                url="http://watch-api-lab/", kind="http", agent="agent")
            self.assertTrue(ok)
            self.assertEqual(ledger.usage("T-TEST")["used"], 1)
            self.assertTrue(ledger.refund(rid, "T-TEST", "watch-api-lab",
                                          "frontend stopped"))
            usage = ledger.usage("T-TEST")
            self.assertEqual(usage["used"], 0)
            self.assertEqual(usage["refunded"], 1)
        finally:
            ledger.con.close()
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()


class CoverageHoldTests(unittest.TestCase):
    def test_lab_access_denied_does_not_create_host_cooldown(self):
        from bughunt import coverage
        rows = []

        class Collection:
            def update_one(self, query, update, upsert=False):
                rows.append((query, update))

        class Database:
            def __getitem__(self, name):
                return Collection()

        task = {"task_id": "T-LAB", "program_name": "api-blind-lab",
                "asset": "watch-api-lab", "endpoint": "http://watch-api-lab/x",
                "category": "WATCH_INJECTION", "result": {"evidence": []}}
        with patch.object(coverage, "db") as db, \
             patch.object(lab_scope, "enabled", return_value=True):
            db.coverage.return_value = Collection()
            db.utcnow.return_value = datetime.now(timezone.utc)
            coverage.record(task, tested=False, outcome="access_denied")
        host_rows = [row for row in rows if row[0].get("path") == "*"]
        self.assertEqual(host_rows, [])


class GuardHoldTests(unittest.TestCase):
    def test_guard_denies_held_lab_before_connect(self):
        os.environ.setdefault("WATCH_GUARD_STATE", tempfile.mkdtemp(prefix="guard-test-"))
        from bughunt import guard_server as gs

        class Stores:
            def lab_task(self, task_id):
                return {"task_id": task_id, "program_name": "api-blind-lab",
                        "agent_role": "WATCH_INJECTION", "budget": {"max_requests": 5},
                        "_guard_lab_context": "api-blind-lab"}

            def hold(self, context):
                return {"active": True, "reason": "owner stop"}

            def prod_task(self, task_id):
                return None

            def scope_ok(self, program, host):
                return True

        profile = {"context": "api-blind-lab", "program": "api-blind-lab",
                   "host": "watch-api-lab", "ip": "172.29.119.250",
                   "port": 80, "pin_problem": None}
        with patch.object(gs, "STORES", Stores()), \
             patch.dict(gs.LAB_PROFILES, {"api-blind-lab": profile}, clear=False):
            task, reason, lab = gs.check_url(
                "http://watch-api-lab/", "T-LAB", "WATCH_INJECTION")
        self.assertIsNone(task)
        self.assertTrue(lab)
        self.assertIn("operator hold", reason)

    def test_scope_pin_mismatch_fails_closed(self):
        os.environ.setdefault("WATCH_GUARD_STATE", tempfile.mkdtemp(prefix="guard-test-"))
        from bughunt import guard_server as gs

        class Stores:
            def lab_task(self, task_id):
                return {"task_id": task_id, "program_name": "api-blind-lab",
                        "agent_role": "WATCH_INJECTION", "budget": {"max_requests": 5},
                        "_guard_lab_context": "api-blind-lab"}

            def hold(self, context):
                return None

            def prod_task(self, task_id):
                return None

            def scope_ok(self, program, host):
                return True

        profile = {"context": "api-blind-lab", "program": "api-blind-lab",
                   "host": "watch-api-lab", "ip": "172.29.119.251",
                   "port": 80, "pin_problem": "scope pin mismatch"}
        with patch.object(gs, "STORES", Stores()), \
             patch.dict(gs.LAB_PROFILES, {"api-blind-lab": profile}, clear=False):
            task, reason, lab = gs.check_url(
                "http://watch-api-lab/", "T-LAB", "WATCH_INJECTION")
        self.assertIsNone(task)
        self.assertIn("scope pin", reason)


class ClaimHoldTests(unittest.TestCase):
    def test_claim_is_refused_under_hold(self):
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(lab_scope, "hold_problem", return_value="operator hold"), \
             patch.object(tasks.db, "event") as event, \
             patch.object(tasks.db, "tasks") as collection:
            self.assertIsNone(tasks.claim("T-LAB", "agent"))
            collection.return_value.find_one_and_update.assert_not_called()
            event.assert_called_once()


class RequestAccountingTests(unittest.TestCase):
    def test_agent_count_is_reconciled_not_overwritten(self):
        from bughunt import guard
        with patch.object(guard, "usage", return_value={
                "used": 3, "limit": 10, "admitted": 3,
                "denied": 0, "refunded": 1}):
            out = tasks.request_accounting("T-LAB", {"request_count": 2})
        self.assertEqual(out["guard_used"], 3)
        self.assertEqual(out["agent_reported"], 2)
        self.assertEqual(out["delta"], 1)
        self.assertEqual(out["authority"], "watch-guard-sqlite")


class DispatchHoldTests(unittest.TestCase):
    def test_scheduler_plan_is_empty_under_hold(self):
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(lab_scope, "hold_problem", return_value="operator hold"):
            self.assertEqual(tasks._dispatch_plan_locked(limit=2), [])
