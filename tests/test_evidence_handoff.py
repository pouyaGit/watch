"""Evidence references must point at real, shared artifacts."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import tasks


class CliJsonInputTests(unittest.TestCase):
    def test_long_inline_json_is_not_treated_as_a_path(self):
        from bughunt import cli
        import json
        payload = {"observed_behavior": "x" * 5000, "conclusion": "NOT_SENT"}
        self.assertEqual(cli._load_json(json.dumps(payload)), payload)


class PrematureCompletionTests(unittest.TestCase):
    def test_immediate_done_without_evidence_is_premature(self):
        from datetime import datetime, timedelta
        now = datetime(2026, 11, 5, 15, 20, 22, 340000)
        task = {"task_id": "T-dispatch-test",
                "assigned_at": now - timedelta(seconds=0.01),
                "category": "WATCH_ENRICHMENT", "test_mode": False}
        with mock.patch.object(tasks.db, "task_events") as events:
            events.return_value.find_one.return_value = {"_id": 1}
            self.assertTrue(tasks._premature_empty_completion(
                task, status="completed", summary="done", evidence=[], details={}, now=now))

    def test_done_with_evidence_is_not_premature(self):
        from datetime import datetime, timedelta
        now = datetime(2026, 11, 5, 15, 20, 22, 340000)
        task = {"task_id": "T-dispatch-test",
                "assigned_at": now - timedelta(seconds=5),
                "category": "WATCH_ENRICHMENT", "test_mode": False}
        self.assertFalse(tasks._premature_empty_completion(
            task, status="completed", summary="done",
            evidence=["/tmp/exchanges.log"], details={}, now=now))

    def test_slow_empty_result_is_left_for_review(self):
        from datetime import datetime, timedelta
        now = datetime(2026, 11, 5, 15, 20, 22, 340000)
        task = {"task_id": "T-dispatch-test",
                "assigned_at": now - timedelta(seconds=121),
                "category": "WATCH_ENRICHMENT", "test_mode": False}
        self.assertFalse(tasks._premature_empty_completion(
            task, status="completed", summary="done", evidence=[], details={}, now=now))

    def test_manual_task_without_dispatch_is_not_requeued(self):
        from datetime import datetime, timedelta
        now = datetime(2026, 11, 5, 15, 20, 22, 340000)
        task = {"task_id": "T-manual-test",
                "assigned_at": now - timedelta(seconds=0.01),
                "category": "WATCH_ENRICHMENT", "test_mode": False}
        with mock.patch.object(tasks.db, "task_events") as events:
            events.return_value.find_one.return_value = None
            self.assertFalse(tasks._premature_empty_completion(
                task, status="completed", summary="done", evidence=[], details={}, now=now))


class EvidenceHandoffTests(unittest.TestCase):
    def test_external_agent_artifact_is_copied_to_canonical_task_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            workspace = Path(tmp) / "workspace"
            workspace.mkdir(parents=True)
            source = workspace / "exchanges.log"
            source.write_text("REQUEST: GET https://app.test/x\nSTATUS: 200\n", encoding="utf-8")
            with mock.patch.object(tasks.config, "REPORTS", reports):
                paths, missing, copied = tasks.normalize_evidence_paths(
                    "T-handoff-1", [str(source)])
            self.assertEqual(missing, [])
            self.assertEqual(len(paths), 1)
            self.assertEqual(Path(paths[0]), reports / "evidence" / "T-handoff-1" / "exchanges.log")
            self.assertTrue(Path(paths[0]).is_file())
            self.assertEqual(len(copied), 1)
            self.assertTrue(source.exists(), "historical evidence must not be removed")

    def test_missing_reference_is_not_reported_as_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            with mock.patch.object(tasks.config, "REPORTS", reports):
                paths, missing, copied = tasks.normalize_evidence_paths(
                    "T-handoff-2", ["/opt/watch/reports/bug-hunters/evidence/does-not-exist.md"])
            self.assertEqual(paths, [])
            self.assertEqual(copied, [])
            self.assertEqual(len(missing), 1)

    def test_existing_canonical_path_is_not_copied_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            canonical = reports / "evidence" / "T-handoff-3" / "notes.md"
            canonical.parent.mkdir(parents=True)
            canonical.write_text("REQUEST: GET https://app.test/x\nSTATUS: 200\n", encoding="utf-8")
            with mock.patch.object(tasks.config, "REPORTS", reports):
                paths, missing, copied = tasks.normalize_evidence_paths(
                    "T-handoff-3", [str(canonical)])
            self.assertEqual(paths, [str(canonical.resolve())])
            self.assertEqual(missing, [])
            self.assertEqual(copied, [])


if __name__ == "__main__":
    unittest.main()
