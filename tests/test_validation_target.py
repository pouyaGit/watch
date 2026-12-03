from __future__ import annotations

import unittest
from unittest.mock import patch

from bughunt import db, findings, lab_scope, tasks


class ValidationTargetTests(unittest.TestCase):
    def test_full_url_asset_is_normalized_to_host_and_endpoint(self):
        asset, endpoint = findings._normalize_validation_target({
            "asset": "http://watch-orbit-lab:3000",
            "endpoint": "/search?q=test",
        })
        self.assertEqual(asset, "watch-orbit-lab")
        self.assertEqual(endpoint, "http://watch-orbit-lab:3000/search?q=test")

    def test_method_prefix_is_removed_from_endpoint(self):
        asset, endpoint = findings._normalize_validation_target({
            "asset": "watch-orbit-lab",
            "endpoint": "PUT http://watch-orbit-lab:3000/api/profile",
        })
        self.assertEqual(asset, "watch-orbit-lab")
        self.assertEqual(endpoint, "http://watch-orbit-lab:3000/api/profile")

    def test_lab_bare_host_uses_configured_exact_origin(self):
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(lab_scope, "HOST", "watch-orbit-lab"), \
             patch.object(lab_scope, "BASE_URL", "http://watch-orbit-lab:3000"):
            asset, endpoint = findings._normalize_validation_target({
                "asset": "watch-orbit-lab",
                "endpoint": "/api/profile",
            })
        self.assertEqual(asset, "watch-orbit-lab")
        self.assertEqual(endpoint, "http://watch-orbit-lab:3000/api/profile")

    def test_one_bad_finding_does_not_abort_validation_queue(self):
        bad = {
            "finding_id": "F-BAD", "program_name": "lab", "asset": "http://lab:3000",
            "endpoint": "/search", "category": "XSS", "state": "CANDIDATE",
            "reproduction": "x", "expected": "x", "observed": "x", "evidence": [],
            "hypothesis": {}, "request_count": 1, "source_test_validity": "unknown",
        }
        good = {
            "finding_id": "F-GOOD", "program_name": "lab", "asset": "lab",
            "endpoint": "http://lab:3000/api/profile", "category": "MASS_ASSIGNMENT",
            "state": "CANDIDATE", "reproduction": "x", "expected": "x",
            "observed": "x", "evidence": [], "hypothesis": {},
            "request_count": 1, "source_test_validity": "unknown",
        }

        class Findings:
            def find(self, *args, **kwargs):
                return [bad, good]

        class Tasks:
            def find_one(self, *args, **kwargs):
                return None

        def fake_create(**kwargs):
            if kwargs.get("finding_id") == "F-BAD":
                raise ValueError("lab Task must use the configured Program and exact host")
            return {"task_id": "T-GOOD"}, True

        with patch.object(db, "findings", return_value=Findings()), \
             patch.object(db, "tasks", return_value=Tasks()), \
             patch.object(db, "finding_event") as event, \
             patch.object(tasks, "create", side_effect=fake_create):
            created = findings.ensure_validation_tasks()
        self.assertEqual(created, 1)
        event.assert_called_once()
        self.assertEqual(event.call_args.args[1], "validation_task_creation_failed")

    def test_lab_validation_inherits_reporter_identity_context(self):
        finding = {
            "finding_id": "F-CTX", "program_name": "lab", "asset": "watch-orbit-lab",
            "endpoint": "http://watch-orbit-lab:3000/api/profile",
            "category": "MASS_ASSIGNMENT", "state": "CANDIDATE",
            "reproduction": "x", "expected": "x", "observed": "x", "evidence": [],
            "hypothesis": {}, "request_count": 1, "source_test_validity": "unknown",
            "task_id": "T-SOURCE",
        }
        captured = {}

        class Findings:
            def find(self, *args, **kwargs):
                return [finding]

        class TaskCollection:
            def find_one(self, *args, **kwargs):
                return None

        def fake_create(**kwargs):
            captured.update(kwargs)
            return {"task_id": "T-VAL"}, True

        with patch.object(db, "findings", return_value=Findings()), \
             patch.object(db, "tasks", return_value=TaskCollection()), \
             patch.object(db, "finding_event"), \
             patch.object(tasks, "get",
                          return_value={"brief": "Lab-only disposable account: demo@orbitdesk.lab / Demo!"}), \
             patch.object(tasks, "create", side_effect=fake_create), \
             patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(lab_scope, "HOST", "watch-orbit-lab"), \
             patch.object(lab_scope, "BASE_URL", "http://watch-orbit-lab:3000"):
            self.assertEqual(findings.ensure_validation_tasks(), 1)
        self.assertIn("Lab-only disposable account", captured["brief"])


if __name__ == "__main__":
    unittest.main()
