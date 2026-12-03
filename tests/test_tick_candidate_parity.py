import unittest

from bughunt.tick import _candidate_gate_differences


class TickCandidateParityTests(unittest.TestCase):
    def test_records_candidate_id_for_hunt_gate_disagreement(self):
        differences = _candidate_gate_differences({
            "parity": {
                "gate_released_ids": [],
                "scheduler_selected_ids": ["C-11111111111111111111"],
            },
            "candidate_audit": [{
                "candidate_id": "C-11111111111111111111",
                "program": "dell",
                "host": "www.dell.com",
                "path": "/fetch",
                "category": "WATCH_SSRF",
                "gate_ok": False,
                "gate_action": "hunt",
                "gate_missing": [],
            }],
        })
        self.assertEqual(len(differences), 1)
        self.assertEqual(differences[0]["candidate_id"],
                         "C-11111111111111111111")
        self.assertEqual(differences[0]["classification"],
                         "scheduler_selected_without_gate_release")

    def test_records_non_hunt_selection_as_candidate_level_difference(self):
        differences = _candidate_gate_differences({
            "parity": {
                "gate_released_ids": [],
                "scheduler_selected_ids": ["C-22222222222222222222"],
            },
            "candidate_audit": [{
                "candidate_id": "C-22222222222222222222",
                "gate_action": "enrichment",
                "gate_ok": False,
                "gate_missing": ["endpoint_not_verified"],
            }],
            "candidate_skips": {},
        })
        self.assertEqual(differences[0]["classification"],
                         "selected_for_enrichment")
        self.assertEqual(differences[0]["gate_missing"],
                         ["endpoint_not_verified"])

    def test_no_difference_returns_empty_list(self):
        self.assertEqual(_candidate_gate_differences({
            "parity": {
                "gate_released_ids": ["C-33333333333333333333"],
                "scheduler_selected_ids": ["C-33333333333333333333"],
            },
        }), [])


if __name__ == "__main__":
    unittest.main()
