"""Exact-host scope rulings must survive Scheduler re-validation."""
from __future__ import annotations

import unittest

from bughunt import auth


class ScopeExclusionTests(unittest.TestCase):
    def setUp(self):
        self.rows = [{
            "program": "digicert",
            "host": "partners.digicert.com",
            "status": "SCOPE_CONFLICT",
            "blocked": True,
            "reason": "watch scopes/ooscopes disagree",
            "evidence": ["T-20261105-12dd46"],
        }]

    def test_exact_host_is_excluded(self):
        self.assertIsNotNone(auth.host_excluded(
            "digicert", "partners.digicert.com", self.rows))

    def test_similar_name_is_not_excluded(self):
        self.assertIsNone(auth.host_excluded(
            "digicert", "partner.digicert.com", self.rows))
        self.assertIsNone(auth.host_excluded(
            "digicert", "partners.digicert.com.evil.test", self.rows))

    def test_other_program_is_not_excluded(self):
        self.assertIsNone(auth.host_excluded(
            "dell", "partners.digicert.com", self.rows))


if __name__ == "__main__":
    unittest.main()
