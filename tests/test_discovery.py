from __future__ import annotations

import unittest
from unittest import mock

from bughunt import discovery


class DiscoveryVocabularyTests(unittest.TestCase):
    def test_neutral_vocabulary_has_no_benchmark_names(self):
        joined = " ".join(discovery.NEUTRAL_RESOURCES +
                          discovery.NEUTRAL_SUBRESOURCES).lower()
        for forbidden in ("orbitdesk", "orbit", "invoice/2", "import/1",
                          "internal/config", "9001"):
            self.assertNotIn(forbidden, joined)

    def test_api_family_prefix(self):
        self.assertEqual(discovery._api_prefix("/api/projects/1/import"),
                         ("/api", ["projects", "1", "import"]))
        self.assertEqual(discovery._api_prefix("/api/v1/users/2"),
                         ("/api/v1", ["users", "2"]))
        self.assertIsNone(discovery._api_prefix("/about"))


class DiscoveryCandidateTests(unittest.TestCase):
    def _family(self):
        return {
            "program": "p", "host": "h", "prefix": "/api",
            "records": [
                {"host": "h", "normalized_endpoint": "/api/projects",
                 "endpoint": "https://h/api/projects", "method": "GET",
                 "methods": ["GET"], "observed_parameters": [],
                 "observed_body_parameters": [], "content_type": "application/json",
                 "observed_object_ids": ["1", "2"],
                 "observation_level": "http_verified", "endpoint_valid": True},
                {"host": "h", "normalized_endpoint": "/api/projects/1/import",
                 "endpoint": "https://h/api/projects/1/import",
                 "method": "POST", "methods": ["POST"],
                 "observed_body_parameters": ["url"],
                 "content_type": "application/json",
                 "observed_object_ids": ["1"],
                 "observation_level": "http_verified", "endpoint_valid": True},
            ],
            "paths": [
                {"host": "h", "path": "/api/invoices/2", "source": "urls",
                 "sources": ["katana"], "hit_count": 4, "params": []},
            ],
            "methods": ["GET", "POST"],
            "object_ids": ["1", "2"],
        }

    def test_plan_is_bounded_and_evidence_derived(self):
        family = self._family()
        with mock.patch.object(discovery, "_known_paths", return_value=set()):
            rows = discovery.candidates_for_family(family, limit=12)
        self.assertLessEqual(len(rows), 12)
        self.assertTrue(all(row["method"] == "GET" for row in rows))
        paths = {row["path"] for row in rows}
        self.assertIn("/api/invoices/2", paths)  # historical recon path
        self.assertNotIn("/api/projects/1/import", paths)  # known POST shell
        self.assertTrue(any(row["source"] == "historical" for row in rows))

    def test_known_paths_are_not_probed_again(self):
        family = self._family()
        known = {discovery.coverage.normalize_path("/api/invoices/2")}
        with mock.patch.object(discovery, "_known_paths", return_value=known):
            rows = discovery.candidates_for_family(family, limit=12)
        self.assertNotIn("/api/invoices/2", {row["path"] for row in rows})

    def test_discovery_task_creation_respects_scope_and_cooldown(self):
        plan_item = {
            "program": "p", "host": "h", "prefix": "/api",
            "requires_auth": False, "methods": ["GET"],
            "observed_count": 2, "historical_count": 1,
            "observed_resources": ["projects"],
            "evidence": ["browser.capture:https://h/api/projects"],
            "candidates": [{"path": "/api/invoices", "url": "https://h/api/invoices",
                            "method": "GET", "reason": "sibling", "evidence": [],
                            "confidence": 0.4, "source": "sibling"}],
        }
        created = []
        with mock.patch.object(discovery.db, "get_state", return_value={}), \
             mock.patch.object(discovery.db, "program_names", return_value=["p"]), \
             mock.patch.object(discovery, "plan",
                               return_value={"plans": [plan_item]}), \
             mock.patch.object(discovery.auth, "host_in_program_scope",
                               return_value=False), \
             mock.patch.object(discovery.tasks, "create",
                               side_effect=lambda **kw: created.append(kw)):
            result = discovery.ensure_discovery_tasks(limit=1)
        self.assertEqual(result, [])
        self.assertEqual(created, [])

    def test_discovery_task_creation_has_budget_and_read_only_role(self):
        plan_item = {
            "program": "p", "host": "h", "prefix": "/api",
            "requires_auth": False, "methods": ["GET"],
            "observed_count": 2, "historical_count": 1,
            "observed_resources": ["projects"],
            "evidence": ["browser.capture:https://h/api/projects"],
            "candidates": [{"path": "/api/invoices", "url": "https://h/api/invoices",
                            "method": "GET", "reason": "sibling", "evidence": [],
                            "confidence": 0.4, "source": "sibling"}],
        }
        created = []

        class Tasks:
            def count_documents(self, *args, **kwargs):
                return 0

            def find_one(self, *args, **kwargs):
                return None

            def update_one(self, *args, **kwargs):
                return None

        def create(**kw):
            created.append(kw)
            return {"task_id": "T-DISC"}, True

        with mock.patch.object(discovery.db, "get_state", return_value={}), \
             mock.patch.object(discovery.db, "program_names", return_value=["p"]), \
             mock.patch.object(discovery.db, "tasks", return_value=Tasks()), \
             mock.patch.object(discovery.db, "event"), \
             mock.patch.object(discovery, "plan",
                               return_value={"plans": [plan_item]}), \
             mock.patch.object(discovery.auth, "host_in_program_scope",
                               return_value=True), \
             mock.patch.object(discovery.coverage, "host_blocked",
                               return_value=None), \
             mock.patch.object(discovery, "_discovery_role",
                               return_value="WATCH_INJECTION"), \
             mock.patch.object(discovery.tasks, "create", side_effect=create):
            result = discovery.ensure_discovery_tasks(limit=1)
        self.assertEqual(result[0]["task_id"], "T-DISC")
        self.assertEqual(created[0]["category"], "WATCH_DISCOVERY")
        self.assertLessEqual(created[0]["max_requests"], 24)
        self.assertIn("FEATURE_NOT_DISCOVERED", created[0]["brief"])


if __name__ == "__main__":
    unittest.main()
