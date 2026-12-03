import unittest
from unittest import mock

from bughunt import capacity, intel


class SpecialistQueueIsolationTests(unittest.TestCase):
    def test_enrichment_does_not_consume_specialist_ready_target(self):
        tasks = mock.Mock()
        tasks.count_documents.return_value = 2
        with mock.patch.object(capacity.db, "tasks", return_value=tasks):
            self.assertEqual(capacity._ready_count(), 2)
        query = tasks.count_documents.call_args.args[0]
        self.assertEqual(query["status"], "queued")
        self.assertEqual(set(query["category"]["$in"]), set(intel.SECURITY_CATEGORIES))
        self.assertTrue(query["quality_gate_passed"])
        self.assertEqual(query["test_mode"], {"$ne": True})


if __name__ == "__main__":
    unittest.main()
