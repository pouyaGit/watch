from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bughunt import guard_server as gs


class RefundPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = gs.Ledger(Path(self.tmp.name) / "ledger.sqlite3")

    def tearDown(self):
        self.ledger.con.close()
        self.tmp.cleanup()

    def _reserve(self, task="T-REFUND"):
        ok, _, rid = self.ledger.reserve(
            task_id=task, program="lab", host="watch-juice-fresh",
            limit=5, method="POST", url="http://watch-juice-fresh:3000/x",
            kind="http", agent="agent")
        self.assertTrue(ok)
        return rid

    def test_pre_delivery_stages_are_refundable(self):
        self.assertTrue(gs.refundable_http_failure("prepare"))
        self.assertTrue(gs.refundable_http_failure("connect"))

    def test_ambiguous_or_delivered_stages_are_consumed(self):
        for stage in ("connected", "send", "receive", ""):
            self.assertFalse(gs.refundable_http_failure(stage), stage)

    def test_refund_releases_one_request_only_once(self):
        rid = self._reserve()
        self.assertEqual(self.ledger.usage("T-REFUND")["used"], 1)
        self.assertTrue(self.ledger.refund(rid, "T-REFUND",
                                           "watch-juice-fresh", "connect refused"))
        self.assertEqual(self.ledger.usage("T-REFUND")["used"], 0)
        self.assertFalse(self.ledger.refund(rid, "T-REFUND",
                                            "watch-juice-fresh", "again"))
        self.assertEqual(self.ledger.usage("T-REFUND")["refunded"], 1)

    def test_connect_refund_only_before_target_connection(self):
        self.assertTrue(gs.refundable_connect_failure(0, False))
        self.assertFalse(gs.refundable_connect_failure(0, True))
        self.assertFalse(gs.refundable_connect_failure(10, False))


if __name__ == "__main__":
    unittest.main()
