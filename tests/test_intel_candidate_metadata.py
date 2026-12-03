import unittest
from unittest import mock

from bughunt import hypotheses, intel


class FakeTasks:
    def find(self, *args, **kwargs):
        cursor = mock.Mock()
        cursor.sort.return_value.limit.return_value = []
        return cursor

    def count_documents(self, query):
        return 0


class IntelCandidateMetadataTests(unittest.TestCase):
    def test_enrichment_task_keeps_the_candidate_that_triggered_it(self):
        item = {
            "program_name": "dell",
            "subdomain": "www.dell.com",
            "endpoint": "https://www.dell.com/cart/items",
            "path": "/cart/items",
            "category": "WATCH_BUSINESS_LOGIC",
            "candidate_id": "C-44444444444444444444",
            "quality_gate": {
                "ok": False,
                "action": "enrichment",
                "missing": ["endpoint_not_verified"],
            },
        }
        with mock.patch.object(intel.coverage, "host_blocked", return_value=False), \
             mock.patch.object(intel, "_noise_path", return_value=False), \
             mock.patch.object(intel.db, "tasks", return_value=FakeTasks()), \
             mock.patch("bughunt.tasks.create",
                        return_value=({"task_id": "T-20261104-abcdef"}, True)) as create:
            task_id = intel.ensure_enrichment_task(item)

        self.assertEqual(task_id, "T-20261104-abcdef")
        self.assertEqual(create.call_args.kwargs["metadata"]["candidate_id"],
                         "C-44444444444444444444")
        self.assertEqual(create.call_args.kwargs["metadata"]["discovery_for"],
                         "WATCH_BUSINESS_LOGIC")
        # Discovery belongs to the specialist that owns the hypothesis; routing
        # every discovery task to WATCH_PRIORITIZER capped the whole pipeline at
        # one dispatch per tick because the dispatcher runs one task per agent.
        self.assertEqual(create.call_args.kwargs["agent_role"],
                         "WATCH_BUSINESS_LOGIC")

    def test_generic_enrichment_falls_back_to_prioritizer(self):
        item = {
            "program_name": "dell", "subdomain": "www.dell.com",
            "endpoint": "https://www.dell.com/unknown", "path": "/unknown",
            "category": "WATCH_ENRICHMENT",
            "quality_gate": {"ok": False, "action": "enrichment"},
        }
        with mock.patch.object(intel.coverage, "host_blocked", return_value=False), \
             mock.patch.object(intel, "_noise_path", return_value=False), \
             mock.patch.object(intel.db, "tasks", return_value=FakeTasks()), \
             mock.patch("bughunt.tasks.create",
                        return_value=({"task_id": "T-20261104-abcdef"}, True)) as create:
            intel.ensure_enrichment_task(item)
        self.assertEqual(create.call_args.kwargs["agent_role"], "WATCH_PRIORITIZER")

    def test_enrichment_candidate_id_is_stable_when_not_precomputed(self):
        item = {
            "program_name": "dell",
            "subdomain": "www.dell.com",
            "endpoint": "https://www.dell.com/cart/items",
            "path": "/cart/items",
            "category": "WATCH_BUSINESS_LOGIC",
            "quality_gate": {"ok": False, "action": "enrichment"},
        }
        with mock.patch.object(intel.coverage, "host_blocked", return_value=False), \
             mock.patch.object(intel, "_noise_path", return_value=False), \
             mock.patch.object(intel.db, "tasks", return_value=FakeTasks()), \
             mock.patch("bughunt.tasks.create",
                        return_value=({"task_id": "T-20261104-abcdef"}, True)) as create:
            intel.ensure_enrichment_task(item)
        self.assertEqual(create.call_args.kwargs["metadata"]["candidate_id"],
                         hypotheses.candidate_id(item))


if __name__ == "__main__":
    unittest.main()
