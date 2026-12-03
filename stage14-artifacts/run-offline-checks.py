"""Relevant Stage 14 regressions; no production database or target traffic."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

names = [
    "tests.test_browser_body_intake", "tests.test_browser_capture_runtime",
    "tests.test_evidence_contract", "tests.test_evidence_integrity",
    "tests.test_http_waf_policy.DiagnosisTests",
    "tests.test_http_waf_policy.ContractTests",
    "tests.test_input_evidence.ObservedUrlInputTests",
    "tests.test_input_evidence.SearchSurfaceTests", "tests.test_intel",
    "tests.test_intel_candidate_metadata", "tests.test_parameter_coverage",
    "tests.test_target_quality", "tests.test_test_validity.SpecialtyValidityTests",
    "tests.test_test_validity.QualityGatePairingTests",
    "tests.test_tick_candidate_parity", "tests.test_stage14_admission",
    "tests.test_network_input_metadata",
    "tests.test_checker_baseline", "tests.test_checker_dispatch",
]
suite = unittest.defaultTestLoader.loadTestsFromNames(names)
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
