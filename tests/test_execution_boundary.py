from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# Keep the module-level ledger out of the root-only production path when the
# regression suite runs as the service user.
os.environ.setdefault("WATCH_GUARD_STATE", tempfile.mkdtemp(prefix="watch-guard-test-"))

from bughunt import guard_server as gs


class FakeStores:
    def __init__(self, lab=None, prod=None, scope=None):
        self.lab = lab
        self.prod = prod
        self.scope = scope or {}

    def lab_task(self, task_id):
        return self.lab if task_id == "T-LAB" else None

    def prod_task(self, task_id):
        return self.prod if task_id == "T-PROD" else None

    def scope_ok(self, program, host):
        return bool(self.scope.get((program, host)))

    def hold(self, context):
        return None


def lab_task(**overrides):
    task = {
        "task_id": "T-LAB", "program_name": "juice-shop-blind",
        "agent_role": "WATCH_INJECTION", "asset": "watch-blind-lab",
        "endpoint": "http://watch-blind-lab:3000/",
        "budget": {"max_requests": 10}, "lab_context": "juice-shop-blind",
    }
    task.update(overrides)
    return task


TEST_LAB_PROFILE = {
    "context": "juice-shop-blind", "program": "juice-shop-blind",
    "host": "watch-blind-lab", "ip": "172.29.118.10", "port": 3000,
    "pin_problem": None,
    "reference": re.compile(r"challenge|score.?board|hacking.?instructor|tutorial|solution", re.I),
}


class ScopeTests(unittest.TestCase):
    def setUp(self):
        # The production lab env for this historical context may be deliberately
        # quarantined during a fresh blind run; the unit test supplies its own
        # profile rather than depending on host state.
        patcher = patch.dict(gs.LAB_PROFILES,
                             {"juice-shop-blind": TEST_LAB_PROFILE}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_exact_lab_origin_is_admitted_with_task_and_role(self):
        stores = FakeStores(lab=lab_task())
        with patch.object(gs, "STORES", stores), \
             patch.object(gs, "resolve_pinned", return_value=(gs.LAB_IP, [gs.LAB_IP])):
            task, reason, lab = gs.check_url(
                "http://watch-blind-lab:3000/rest/products/search?q=apple",
                "T-LAB", "WATCH_INJECTION")
            self.assertTrue(lab)
            self.assertTrue(task)
            self.assertEqual(reason, "")
            self.assertIsNone(gs.ownership_problem(task, "WATCH_INJECTION"))
            self.assertIsNotNone(gs.ownership_problem(task, "WATCH_COORDINATOR"))

    def test_unowned_and_alternate_hosts_are_denied(self):
        stores = FakeStores(lab=lab_task())
        with patch.object(gs, "STORES", stores), \
             patch.object(gs, "resolve_pinned", return_value=(gs.LAB_IP, [gs.LAB_IP])):
            for url, task_id in [
                ("http://watch-blind-lab:3000/", "T-NOPE"),
                ("https://watch-blind-lab:3000/", "T-LAB"),
                ("http://watch-blind-lab:3001/", "T-LAB"),
                ("http://watch-blind-lab.:3000/", "T-LAB"),
                ("http://127.0.0.1:3000/", "T-LAB"),
                ("http://172.29.118.10:3000/", "T-LAB"),
                ("http://localhost:3000/", "T-LAB"),
                ("http://watch-blind-lab:3000/score-board", "T-LAB"),
                ("http://watch-blind-lab:3000/api/Challenges", "T-LAB"),
            ]:
                task, reason, _ = gs.check_url(url, task_id, "agent")
                self.assertIsNone(task, url)
                self.assertTrue(reason, url)

    def test_redirect_destination_is_rechecked_not_inherited(self):
        stores = FakeStores(lab=lab_task())
        with patch.object(gs, "STORES", stores), \
             patch.object(gs, "resolve_pinned", return_value=(gs.LAB_IP, [gs.LAB_IP])):
            first, reason, _ = gs.check_url(
                "http://watch-blind-lab:3000/redirect?to=/", "T-LAB", "agent")
            self.assertTrue(first)
            redirect, reason, _ = gs.check_url(
                "http://example.com/", "T-LAB", "agent")
            self.assertIsNone(redirect)
            self.assertTrue("outside" in reason or "no running" in reason)

    def test_production_scope_and_private_dns(self):
        prod = {"task_id": "T-PROD", "program_name": "example",
                "agent_role": "WATCH_XSS", "asset": "www.example.com",
                "endpoint": "https://www.example.com/", "budget": {"max_requests": 10}}
        stores = FakeStores(prod=prod, scope={("example", "www.example.com"): True})
        with patch.object(gs, "STORES", stores):
            with patch.object(gs, "resolve_pinned", return_value=("93.184.216.34", [])):
                task, reason, lab = gs.check_url(
                    "https://www.example.com/", "T-PROD", "agent")
                self.assertTrue(task)
                self.assertFalse(lab)
                self.assertEqual(reason, "")
            with patch.object(gs, "resolve_pinned",
                              side_effect=ValueError("destination resolves to a non-public address")):
                task, reason, _ = gs.check_url(
                    "https://www.example.com/", "T-PROD", "agent")
                self.assertIsNone(task)
                self.assertIn("non-public", reason)
            task, reason, _ = gs.check_url(
                "https://other.example.com/", "T-PROD", "agent")
            self.assertIsNone(task)
            self.assertIn("Task", reason)


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = gs.Ledger(Path(self.tmp.name) / "ledger.sqlite3")

    def tearDown(self):
        self.ledger.con.close()
        self.tmp.cleanup()

    def reserve(self, task="T-LAB", host="watch-blind-lab", limit=2):
        return self.ledger.reserve(task_id=task, program="juice-shop-blind",
                                   host=host, limit=limit, method="GET",
                                   url=f"http://{host}/", kind="http", agent="agent")

    def test_request_is_charged_before_dispatch_and_exhausts(self):
        self.assertTrue(self.reserve()[0])
        self.assertTrue(self.reserve()[0])
        ok, reason, _ = self.reserve()
        self.assertFalse(ok)
        self.assertIn("budget exhausted", reason)
        self.assertEqual(self.ledger.usage("T-LAB")["used"], 2)

    def test_per_host_budget_is_independent_of_task_budget(self):
        with patch.object(gs, "HOST_LIMIT", 1):
            self.assertTrue(self.reserve(limit=5)[0])
            ok, reason, _ = self.reserve(limit=5)
            self.assertFalse(ok)
            self.assertIn("per-host", reason)
        self.assertTrue(self.reserve(host="other.example", limit=5)[0])


class ProxyAuthTests(unittest.TestCase):
    def test_basic_credentials_carry_task_and_role(self):
        import base64
        token = base64.b64encode(b"T-LAB:WATCH_INJECTION").decode()
        task, role = gs.parse_proxy_auth({"proxy-authorization": f"Basic {token}"})
        self.assertEqual(task, "T-LAB")
        self.assertEqual(role, "WATCH_INJECTION")

    def test_missing_credentials_are_not_a_task(self):
        task, role = gs.parse_proxy_auth({})
        self.assertEqual(task, "")
        self.assertEqual(role, "")


if __name__ == "__main__":
    unittest.main()
