from __future__ import annotations

import unittest

from bughunt import coverage, validity


class FeatureNotDiscoveredTests(unittest.TestCase):
    def test_is_a_valid_conclusion_but_not_coverage(self):
        self.assertIn("FEATURE_NOT_DISCOVERED", coverage.CONCLUSIONS)
        decision = validity.classify(
            {"task_id": "T-1", "category": "WATCH_SSRF",
             "program_name": "p", "asset": "h",
             "endpoint": "https://h/api/import"},
            details={"conclusion": "FEATURE_NOT_DISCOVERED",
                     "observed_behavior": "bounded discovery found no URL-fetch feature",
                     "test_coverage": "12 read-only candidate GETs",
                     "confidence": 0.6},
            audit={"tested_with_evidence": True, "files": 1},
            conclusion="FEATURE_NOT_DISCOVERED")
        self.assertFalse(decision["coverage_eligible"])
        self.assertFalse(decision["meaningful_negative"])
        self.assertEqual(decision["coverage_outcome"], "feature_not_discovered")

    def test_feature_not_discovered_is_not_negative_coverage(self):
        task = {"task_id": "T-2", "program_name": "p", "asset": "h",
                "endpoint": "https://h/api/import", "category": "WATCH_SSRF",
                "parameter": "url", "test_behavior": "server_side_fetch",
                "method": "POST"}
        coverage.record(task, tested=True, outcome="feature_not_discovered")
        row = coverage.db.coverage().find_one(
            {"program": "p", "host": "h",
             "path": coverage.normalize_path("/api/import"),
             "category": "WATCH_SSRF"})
        self.assertIsNotNone(row)
        self.assertNotIn(row.get("outcome"), {"tested", "valid_negative"})
        coverage.db.coverage().delete_one({"key": row["key"]})

    def test_discovery_task_cannot_default_to_tested_negative(self):
        decision = coverage.conclusion_for(
            {"task_id": "T-3", "category": "WATCH_DISCOVERY"},
            status="completed", summary="12 GET candidates returned 404",
            audit={"tested_with_evidence": True}, details={})
        self.assertEqual(decision, "INCONCLUSIVE")
        decision = coverage.conclusion_for(
            {"task_id": "T-4", "category": "WATCH_DISCOVERY"},
            status="completed", summary="probe", details={"conclusion":
                                                          "TESTED_NEGATIVE"},
            audit={"tested_with_evidence": True})
        self.assertEqual(decision, "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
