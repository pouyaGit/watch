"""Evidence-to-hunting feedback regressions; no target traffic.

A retained baseline/control differential must become reusable Target
Intelligence without being promoted to a vulnerability or an authorization
boundary.
"""
from __future__ import annotations

import json
import tempfile
import unittest
import uuid
from datetime import timedelta
from pathlib import Path
from unittest import mock

from bughunt import db, evidence, intel, scoring, tasks

PROGRAM = "zz-feedback"
HOST = "app.zz-feedback.test"
URL = f"https://{HOST}/detail?Artikel=272281"


class FeedbackFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.task_id = f"T-{uuid.uuid4().hex[:10]}"
        self.cleanup()

    def tearDown(self):
        self.cleanup()

    def cleanup(self):
        db.target_intel().delete_many({"program": PROGRAM})
        ids = [row["task_id"] for row in
               db.tasks().find({"program_name": PROGRAM}, {"task_id": 1})]
        if ids:
            db.tasks().delete_many({"task_id": {"$in": ids}})
            db.task_events().delete_many({"task_id": {"$in": ids}})
        db.coverage().delete_many({"program": PROGRAM})

    def artifact(self, role: str, url: str, title: str, body: str,
                 *, status: int = 200, content_type: str = "text/html",
                 task_id: str | None = None) -> str:
        path = Path(self.temp.name) / f"{role}-{uuid.uuid4().hex[:6]}.txt"
        path.write_text(
            f"OBSERVATION_ROLE: {role}\n"
            f"TASK_ID: {task_id or self.task_id}\n"
            "TIMESTAMP: 2026-11-09T10:00:00+00:00\n"
            f"REQUEST: GET {url}\nUSER_AGENT: test\nTRANSPORT: test\n"
            f"STATUS: {status}\n"
            f"HEADERS: {json.dumps({'Content-Type': content_type})}\n"
            f"TITLE: {title}\n"
            "BODY_SHA256: " + __import__("hashlib").sha256(
                body.encode()).hexdigest() + "\n"
            f"RESPONSE_BODY_JSON: {json.dumps(body)}\nBODY_COMPLETE: true\n")
        return str(path)

    def task(self, paths, *, conclusion="INCONCLUSIVE",
             parameter="Artikel", baseline_value="272281",
             control_value="272282") -> dict:
        return {
            "task_id": self.task_id, "program_name": PROGRAM, "asset": HOST,
            "endpoint": URL, "method": "GET",
            "category": "WATCH_INJECTION", "agent_role": "WATCH_INJECTION",
            "agent_id": "agent-test", "status": "completed",
            "result": {
                "evidence": paths,
                "conclusion": conclusion,
                "details": {
                    "test_oracle": {"kind": "html_excerpt", "path": "title"},
                    "test_coverage": {"tests": [
                        {"parameter": parameter, "location": "query",
                         "method": "GET", "behavior": "baseline"},
                        {"parameter": parameter, "location": "query",
                         "method": "GET", "behavior": "control"},
                        {"parameter": parameter, "location": "query",
                         "method": "GET", "behavior": "probe"},
                    ]},
                    "observed_behavior": "baseline and control reached different application output",
                },
                "test_validity": {
                    "status": conclusion, "hypothesis_evaluated": False,
                    "security_behavior_reached": True,
                },
            },
        }


class DifferentialIngestionTests(FeedbackFixture):
    def test_distinct_object_control_becomes_input_behavior_evidence(self):
        base = self.artifact("baseline", URL, "Article A",
                             "<html><title>Article A</title><p>Alpha</p></html>")
        control = self.artifact("control", URL.replace("272281", "272282"),
                                "Article B",
                                "<html><title>Article B</title><p>Beta</p></html>")
        probe = self.artifact("security_probe", URL + "%27", "Catalogue",
                              "<html><title>Catalogue</title><p>Index</p></html>")
        task = self.task([probe])
        result = intel.record_input_behavior(
            task, task["result"]["details"], [base, control, probe])
        self.assertEqual(result["entries"], 2)
        record = db.target_intel().find_one(
            {"program": PROGRAM, "host": HOST,
             "normalized_endpoint": "/detail"}, {"_id": 0})
        self.assertIsNotNone(record)
        self.assertEqual(record["input_behavior_summary"]["count"], 2)
        entries = record["input_behavior_evidence"]
        control_entry = next(row for row in entries if row["test_role"] == "control")
        probe_entry = next(row for row in entries if row["test_role"] == "security_probe")
        self.assertEqual(control_entry["parameter"], "artikel")
        self.assertEqual(control_entry["location"], "query")
        self.assertEqual(control_entry["semantic_effect"], "distinct_application_object")
        self.assertTrue(control_entry["input_behavior_observed"])
        self.assertFalse(control_entry["vulnerability_claim"])
        self.assertFalse(control_entry["security_behavior_evaluated"])
        self.assertEqual(control_entry["original_conclusion"], "INCONCLUSIVE")
        self.assertEqual(len(control_entry["evidence"]), 2)
        self.assertEqual(probe_entry["semantic_effect"], "input_fallback_or_rejection")
        self.assertIsNone(record.get("authorization_boundary_evidence"))
        self.assertIsNone(record.get("semantic_oracle"))

    def test_numeric_equivalence_is_measured_not_a_changed_response(self):
        base = self.artifact("baseline", URL.replace("272281", "269478"),
                             "Catalogue", "<html><title>Catalogue</title><p>Same</p></html>")
        control = self.artifact("control", URL.replace("272281", "0269478"),
                                "Catalogue", "<html><title>Catalogue</title><p>Same</p></html>")
        task = self.task([control], parameter="Kategorie",
                         baseline_value="269478", control_value="0269478")
        result = intel.record_input_behavior(
            task, task["result"]["details"], [base, control])
        self.assertEqual(result["entries"], 1)
        entry = result["accepted"][0]
        self.assertEqual(entry["semantic_effect"], "numeric_equivalence")
        self.assertFalse(entry["response_changed"])
        self.assertTrue(entry["input_behavior_observed"])

    def test_waf_control_is_not_input_processing_evidence(self):
        base = self.artifact("baseline", URL, "Article A",
                             "<html><title>Article A</title><p>Alpha</p></html>")
        blocked = self.artifact("control", URL.replace("272281", "272282"),
                                "Access Denied",
                                "<html><title>Access Denied</title>Request blocked</html>",
                                status=403)
        task = self.task([base, blocked])
        result = intel.record_input_behavior(
            task, task["result"]["details"], [base, blocked])
        self.assertEqual(result["entries"], 0)
        self.assertFalse(db.target_intel().find_one(
            {"program": PROGRAM, "host": HOST}, {"_id": 0}))

    def test_duplicate_ingestion_is_idempotent(self):
        base = self.artifact("baseline", URL, "Article A",
                             "<html><title>Article A</title><p>Alpha</p></html>")
        control = self.artifact("control", URL.replace("272281", "272282"),
                                "Article B",
                                "<html><title>Article B</title><p>Beta</p></html>")
        task = self.task([base, control])
        first = intel.record_input_behavior(task, task["result"]["details"],
                                            [base, control])
        second = intel.record_input_behavior(task, task["result"]["details"],
                                             [base, control])
        self.assertEqual(first["entries"], 1)
        self.assertEqual(second["entries"], 1)
        record = db.target_intel().find_one(
            {"program": PROGRAM, "host": HOST}, {"_id": 0})
        self.assertEqual(len(record["input_behavior_evidence"]), 1)

    def test_completion_hook_ingests_without_manual_copy(self):
        base = self.artifact("baseline", URL, "Article A",
                             "<html><title>Article A</title><p>Alpha</p></html>")
        control = self.artifact("control", URL.replace("272281", "272282"),
                                "Article B",
                                "<html><title>Article B</title><p>Beta</p></html>")
        probe = self.artifact("security_probe", URL + "%27", "Catalogue",
                              "<html><title>Catalogue</title><p>Index</p></html>")
        doc, _made = tasks.create(
            program=PROGRAM, asset=HOST, endpoint=URL,
            category="WATCH_INJECTION", agent_role="WATCH_INJECTION",
            title="feedback completion", brief="read-only fixture", priority=50,
            created_by="test", test_mode=False, max_requests=3,
            vulnerability_hypothesis="object selection may be unsafe",
            attack_preconditions="anonymous observed object id",
            proposed_safe_test="baseline and one benign control",
            expected_secure_behavior="same authorization for every object",
            baseline_plan="retain baseline", validation_criteria="different object")
        details = self.task([probe])["result"]["details"]
        details.update({
            "baseline_request": "GET " + URL,
            "test_request": "GET " + URL.replace("272281", "272282"),
            "actual_response": "two different retained article pages",
            "expected_behavior": "object selection works",
            "observed_behavior": "two real articles",
            "test_coverage": "one benign control and one probe",
            "conclusion": "INCONCLUSIVE", "confidence": 0.6,
        })
        completed = tasks.complete(
            doc["task_id"], status="completed", summary="fixture completion",
            evidence=[base, control, probe], details=details,
            agent_id="agent-test")
        self.assertIsNotNone(completed)
        record = db.target_intel().find_one(
            {"program": PROGRAM, "host": HOST}, {"_id": 0})
        self.assertIsNotNone(record)
        self.assertEqual(record["input_behavior_summary"]["count"], 2)
        self.assertIsNotNone(db.task_events().find_one(
            {"task_id": doc["task_id"], "kind": "input_behavior_recorded"}))
        # The hook must not turn INCONCLUSIVE into a vulnerability or a
        # negative coverage claim.
        self.assertEqual(completed["result"]["conclusion"], "INCONCLUSIVE")
        self.assertFalse((completed["result"].get("test_validity") or {}).get(
            "coverage_eligible"))


class SelectionQualityTests(unittest.TestCase):
    def test_measured_behavior_raises_discovery_value_not_a_vulnerability(self):
        base = {
            "program": PROGRAM, "host": HOST, "endpoint": URL,
            "discovery_source": "http.observe", "observed_status": 200,
            "content_type": "text/html", "url_kind": "observed",
            "http_verified": True, "confidence_score": 0.8,
            "observed_parameters": ["Artikel"],
        }
        plain = intel.build_record(**base)
        rich = intel.build_record(**base)
        rich["observed_response_fields"] = ["title", "article"]
        rich["observed_object_ids"] = ["272281", "272282"]
        rich["input_behavior_evidence"] = [{
            "parameter": "artikel", "location": "query", "method": "GET",
            "test_role": "control", "input_behavior_observed": True,
            "vulnerability_claim": False, "evidence_path": "/tmp/fixture"}]
        plain_score = intel.score(plain, "WATCH_INJECTION")["score"]
        rich_score = intel.score(rich, "WATCH_INJECTION")["score"]
        self.assertGreater(rich_score, plain_score)
        self.assertIsNone(rich.get("authorization_boundary_evidence"))
        self.assertFalse(any(row.get("vulnerability_claim") for row in
                             rich["input_behavior_evidence"]))

    def test_exhausted_investigation_is_not_replayed(self):
        item = {"program_name": PROGRAM, "subdomain": HOST,
                "endpoint": URL, "category": "WATCH_INJECTION",
                "parameter": "artikel", "test_behavior": "injection_quote"}
        prior = [{
            "task_id": "T-OLD", "status": "completed", "tested": True,
            "coverage_eligible": False, "conclusion": "INSUFFICIENT",
            "parameter": "artikel", "parameters": ["artikel"],
            "behavior": "injection_quote", "method": "GET",
            "location": "query", "context_key": "",
            "evidence_fingerprint": "same-fingerprint",
        }]
        with mock.patch("bughunt.hypotheses.evidence_fingerprint",
                        return_value="same-fingerprint"):
            decision = scoring.execution_dedup_decision(prior, item)
        self.assertTrue(decision["blocked_automatic"])
        self.assertEqual(decision["reason"], "insufficient_attempt_limit")


if __name__ == "__main__":
    unittest.main()
