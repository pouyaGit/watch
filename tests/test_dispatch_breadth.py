"""Ranked-window breadth regressions for the always-on dispatcher."""
from __future__ import annotations

import unittest

from bughunt import scoring


def _item(host: str, path: str, priority: int) -> dict:
    return {
        "program_name": "zz-breadth",
        "subdomain": host,
        "endpoint": f"https://{host}{path}",
        "normalized_path": path,
        "category": "WATCH_XSS",
        "priority": priority,
        "session_ready": False,
    }


class RankedWindowBreadthTests(unittest.TestCase):
    def test_one_host_cannot_fill_the_whole_ranked_window(self):
        rows = [_item("hot.zz-breadth.test", f"/p{i}", 90 - i) for i in range(20)]
        rows += [_item(f"h{i}.zz-breadth.test", "/x", 50 - i) for i in range(12)]
        out = scoring._limit_per_host(rows, limit=12, per_host=4)
        hosts = [row["subdomain"] for row in out]
        self.assertEqual(len(out), 12)
        self.assertEqual(hosts.count("hot.zz-breadth.test"), 4)
        self.assertGreater(len({row["subdomain"] for row in out}), 1)

    def test_a_single_host_cannot_create_an_unbounded_window(self):
        rows = [_item("hot.zz-breadth.test", f"/p{i}", 90 - i) for i in range(20)]
        self.assertEqual(len(scoring._limit_per_host(rows, limit=12, per_host=4)), 4)

    def test_high_priority_order_is_preserved_within_a_host(self):
        rows = [_item("hot.zz-breadth.test", "/a", 90),
                _item("hot.zz-breadth.test", "/b", 80),
                _item("hot.zz-breadth.test", "/c", 70)]
        out = scoring._limit_per_host(rows, limit=2, per_host=2)
        self.assertEqual([row["normalized_path"] for row in out], ["/a", "/b"])

    def test_small_pool_is_not_padded_with_duplicates(self):
        rows = [_item("only.zz-breadth.test", "/a", 90)]
        self.assertEqual(len(scoring._limit_per_host(rows, limit=8)), 1)


if __name__ == "__main__":
    unittest.main()
