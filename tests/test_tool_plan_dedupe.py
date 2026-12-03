from __future__ import annotations

import unittest
from unittest.mock import patch

from bughunt import tooling


class ToolPlanDedupeTests(unittest.TestCase):
    def test_same_surface_with_different_query_does_not_duplicate(self):
        class Tasks:
            def find(self, query, projection=None):
                return [
                    {"endpoint": "http://lab/search?q=one",
                     "metadata": {}},
                    {"endpoint": "http://lab/search?q=two",
                     "metadata": {"tool_path": "/search"}},
                ]

        with patch.object(tooling.db, "tasks", return_value=Tasks()):
            self.assertTrue(tooling._tool_plan_exists(
                "lab", "lab", "dalfox", "/search"))
            self.assertFalse(tooling._tool_plan_exists(
                "lab", "lab", "dalfox", "/other"))


if __name__ == "__main__":
    unittest.main()
