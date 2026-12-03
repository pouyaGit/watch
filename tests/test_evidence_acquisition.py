"""The control-gap lane must be acquirable, not a permanent parked state.

Two independent deadlocks are pinned here:

1. ``hypotheses.needs_processing_control`` refuses a specialist dispatch until
   the selected input has a measured control, but ``intel.needs_input_behavior``
   did not recognise the release gate's own reason strings.  Discovery was
   therefore never created for the gap and the candidate was parked forever.

2. A ``CANDIDATE`` conclusion used to return ``CREDIBLE_CANDIDATE`` before any
   evidence was inspected, so a task whose retained bodies were empty was
   counted as "security behaviour reached".  T-20261110-c55964 is the concrete
   case: its own Validator said INCONCLUSIVE.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bughunt import hypotheses, intel, validity


def _record(**overrides):
    record = {
        "program": "wien", "host": "mein.wien.gv.at",
        "observation_level": "http_verified", "observed_status": 200,
        "content_type": "text/html", "endpoint": "https://h/form.aspx?path=x",
        "normalized_endpoint": "/form.aspx", "method": "GET",
        "observed_parameters": ["path"], "observed_request_parameters": ["path"],
        "observed_body_parameters": [], "confidence_score": 0.88,
        "known_functionality": "Web page: form", "evidence_path": "/e",
    }
    record.update(overrides)
    return record


class ControlGapIsAcquirableTests(unittest.TestCase):
    def _item(self, record, **overrides):
        item = {
            "program_name": "wien", "subdomain": "mein.wien.gv.at",
            "category": "WATCH_INJECTION", "endpoint": "https://h/form.aspx?path=x",
            "path": "/form.aspx", "test_parameter": "path",
            "test_location": "query", "test_method": "GET", "intel": record,
            "priority": 60, "candidate_id": "C-gap",
        }
        item.update(overrides)
        return item

    def test_release_gate_reason_is_recognised_as_an_acquirable_gap(self):
        record = _record(input_behavior_evidence=[])
        item = self._item(record)
        missing = hypotheses.control_missing(item)
        self.assertEqual(missing, ["baseline_and_control_for_selected_input"])
        gate = {"ok": False, "action": "enrichment", "missing": missing}
        self.assertTrue(intel.needs_input_behavior(record, gate, "WATCH_INJECTION"))
        self.assertIn("baseline_and_control_for_selected_input",
                      intel.INPUT_EVIDENCE_GAPS)

    def test_gap_creates_a_bounded_evidence_acquisition_task(self):
        record = _record(input_behavior_evidence=[])
        item = self._item(record,
                          quality_gate={"ok": False, "action": "enrichment",
                                        "missing": [
                                            "baseline_and_control_for_selected_input"]})
        class _Cursor:
            def sort(self, *_args, **_kwargs):
                return self

            def limit(self, *_args, **_kwargs):
                return self

            def __iter__(self):
                return iter(())

        class _EmptyTasks:
            def find(self, *_args, **_kwargs):
                return _Cursor()

            def count_documents(self, *_args, **_kwargs):
                return 0

        with mock.patch.object(intel, "_noise_path", return_value=False), \
                mock.patch("bughunt.coverage.host_blocked", return_value=None), \
                mock.patch.object(intel.db, "tasks",
                                  return_value=_EmptyTasks()), \
                mock.patch("bughunt.tasks.create",
                           return_value=({"task_id": "T-acq"}, True)) as create:
            task_id = intel.ensure_enrichment_task(item, action="enrichment")
        self.assertEqual(task_id, "T-acq")
        metadata = create.call_args.kwargs["metadata"]
        self.assertEqual(metadata["discovery_goal"], "input_behavior")
        self.assertEqual(metadata["workflow_stage"], "BOUNDED_EVIDENCE_ACQUISITION")
        self.assertTrue(metadata["acquires_control"])
        self.assertIn("INPUT BEHAVIOR STEP", create.call_args.kwargs["brief"])

    def test_a_measured_control_closes_the_gap(self):
        record = _record(input_behavior_evidence=[{
            "parameter": "path", "location": "query", "method": "GET",
            "behavior": "input_fallback_or_rejection",
            "input_behavior_observed": True, "response_changed": True}])
        self.assertEqual(hypotheses.control_missing(self._item(record)), [])
        gate = {"ok": False, "action": "enrichment", "missing": []}
        self.assertFalse(intel.needs_input_behavior(record, gate, "WATCH_INJECTION"))

    def test_workflow_stages_are_declared_in_order(self):
        self.assertEqual(list(intel.WORKFLOW_STAGES), [
            "OBSERVED_SURFACE", "MISSING_CONTROL",
            "BOUNDED_EVIDENCE_ACQUISITION", "CONTROL_OBSERVED",
            "SECURITY_HYPOTHESIS", "SPECIALIST_TEST", "VALIDATOR"])


class CandidateClaimEvidenceTests(unittest.TestCase):
    def _task(self, paths, category="WATCH_IDOR_BAC", conclusion="CANDIDATE"):
        return {"task_id": "T-cand", "program_name": "zz", "asset": "a.test",
                "endpoint": "https://a.test/api/x", "category": category,
                "result": {"evidence": paths, "conclusion": conclusion}}

    def test_candidate_with_empty_retained_bodies_is_insufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.txt"
            path.write_text("GET https://a.test/api/x\nstatus: 200\n")
            result = validity.classify(self._task([str(path)]),
                                       audit={"tested_with_evidence": True},
                                       conclusion="CANDIDATE")
        self.assertEqual(result["status"], validity.INSUFFICIENT)
        self.assertFalse(result["security_behavior_reached"])
        self.assertFalse(result["candidate"])

    def test_candidate_with_two_measured_exchanges_is_credible(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for role in ("baseline", "security_probe"):
                path = Path(directory) / f"{role}.txt"
                path.write_text(
                    f"OBSERVATION_ROLE: {role}\n"
                    "REQUEST: GET https://a.test/api/x\nSTATUS: 200\n"
                    'BODY: {"role": "Administrator", "id": 7}\n')
                paths.append(str(path))
            result = validity.classify(self._task(paths),
                                       audit={"tested_with_evidence": True},
                                       conclusion="CANDIDATE")
        self.assertTrue(result["candidate"])
        self.assertTrue(result["security_behavior_reached"])

    def test_no_executed_request_means_no_candidate(self):
        result = validity.classify(
            self._task([]), audit={"tested_with_evidence": False},
            conclusion="CANDIDATE")
        self.assertEqual(result["status"], validity.INSUFFICIENT)
        self.assertFalse(result["candidate"])


if __name__ == "__main__":
    unittest.main()
