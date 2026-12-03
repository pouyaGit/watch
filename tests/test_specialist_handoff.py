from __future__ import annotations

import unittest
from unittest.mock import patch

from bughunt import findings


class HandoffTests(unittest.TestCase):
    def finding(self, category="SQL_INJECTION"):
        return {
            "finding_id": "F-TEST-1", "program_name": "example",
            "asset": "www.example.com", "endpoint": "https://www.example.com/search?q=x",
            "category": category, "title": "test candidate", "evidence": ["/tmp/ev.txt"],
        }

    def test_production_sql_injection_routes_to_existing_injection_hunter(self):
        captured = {}

        def create(**kwargs):
            captured.update(kwargs)
            return {"task_id": "T-HANDOFF"}, True

        with patch.object(findings, "lab_scope", create=True) as lab, \
             patch.object(findings.db, "tasks") as tasks_col, \
             patch.object(findings.db, "finding_event"), \
             patch.object(findings.tasks, "create", side_effect=create), \
             patch("bughunt.auth.host_in_program_scope", return_value=True):
            lab.enabled.return_value = False
            tasks_col.return_value.find_one.return_value = None
            result = findings._handoff_specialist_candidate(
                self.finding(), {"task_id": "T-SOURCE",
                                 "agent_role": "WATCH_COORDINATOR"})
        self.assertEqual(result, "T-HANDOFF")
        self.assertEqual(captured["agent_role"], "WATCH_INJECTION")
        self.assertEqual(captured["created_by"], "specialist-handoff")
        self.assertEqual(captured["endpoint"], "https://www.example.com/search?q=x")
        self.assertTrue(captured["metadata"]["specialist_handoff"])

    def test_owner_specialist_does_not_get_duplicate_handoff(self):
        self.assertIsNone(findings._handoff_specialist_candidate(
            self.finding(), {"task_id": "T-SOURCE",
                             "agent_role": "WATCH_INJECTION"}))

    def test_categories_map_to_existing_specialists(self):
        for category, role in [("XSS", "WATCH_XSS"),
                               ("SSRF", "WATCH_SSRF"),
                               ("IDOR", "WATCH_IDOR_BAC"),
                               ("WATCH_BUSINESS_LOGIC", "WATCH_BUSINESS_LOGIC"),
                               ("MASS_ASSIGNMENT", "WATCH_MASS_ASSIGNMENT"),
                               ("FILE_UPLOAD", "WATCH_FILE_UPLOAD")]:
            self.assertEqual(findings._specialist_for(category), role, category)

    def test_lab_stays_in_lab_namespace(self):
        captured = {}

        def create(**kwargs):
            captured.update(kwargs)
            return {"task_id": "T-LAB-HANDOFF"}, True

        from bughunt import lab_scope as real_lab
        with patch.object(real_lab, "enabled", return_value=True), \
             patch.object(real_lab, "CONTEXT", "juice-shop-blind"), \
             patch.object(real_lab, "PROGRAM", "juice-shop-blind"), \
             patch.object(real_lab, "HOST", "watch-blind-lab"), \
             patch.object(real_lab, "BASE_URL", "http://watch-blind-lab:3000"), \
             patch.object(findings.db, "tasks") as tasks_col, \
             patch.object(findings.db, "finding_event"), \
             patch.object(findings.tasks, "create", side_effect=create):
            tasks_col.return_value.find_one.return_value = None
            result = findings._handoff_specialist_candidate(
                self.finding(), {"task_id": "T-SOURCE",
                                 "agent_role": "WATCH_COORDINATOR",
                                 "lab_context": "juice-shop-blind"})
        self.assertEqual(result, "T-LAB-HANDOFF")
        self.assertEqual(captured["endpoint"], "http://watch-blind-lab:3000/")


if __name__ == "__main__":
    unittest.main()
