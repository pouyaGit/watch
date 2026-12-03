from __future__ import annotations

import unittest
from unittest import mock

from bughunt import hypotheses, ownership


class RootCauseIdentityTests(unittest.TestCase):
    def test_object_identifier_is_collapsed(self):
        one = ownership.root_cause_key(
            program="p", host="h", endpoint="https://h/api/invoices/1",
            category="WATCH_IDOR_BAC", parameter="id", behavior="cross_account",
            method="GET", location="path")
        two = ownership.root_cause_key(
            program="p", host="h", endpoint="https://h/api/invoices/2",
            category="WATCH_IDOR_BAC", parameter="id", behavior="cross_account",
            method="GET", location="path")
        self.assertEqual(one, two)

    def test_distinct_endpoint_is_not_duplicate(self):
        invoice = ownership.root_cause_key(
            program="p", host="h", endpoint="/api/invoices/2",
            category="WATCH_IDOR_BAC", parameter="id",
            behavior="cross_account", method="GET")
        project = ownership.root_cause_key(
            program="p", host="h", endpoint="/api/projects/2",
            category="WATCH_IDOR_BAC", parameter="id",
            behavior="cross_account", method="GET")
        self.assertNotEqual(invoice, project)

    def test_distinct_behavior_on_same_endpoint_is_not_duplicate(self):
        reflected = ownership.root_cause_key(
            program="p", host="h", endpoint="/search", category="WATCH_XSS",
            parameter="q", behavior="xss_reflection", method="GET")
        stored = ownership.root_cause_key(
            program="p", host="h", endpoint="/search", category="WATCH_XSS",
            parameter="q", behavior="xss_stored", method="GET")
        self.assertNotEqual(reflected, stored)

    def test_distinct_category_on_same_endpoint_is_not_duplicate(self):
        xss = ownership.root_cause_key(
            program="p", host="h", endpoint="/api/profile",
            category="WATCH_XSS", parameter="name", behavior="xss_reflection",
            method="PUT")
        mass = ownership.root_cause_key(
            program="p", host="h", endpoint="/api/profile",
            category="WATCH_MASS_ASSIGNMENT", parameter="role",
            behavior="object_binding", method="PUT")
        self.assertNotEqual(xss, mass)


class OwnershipDecisionTests(unittest.TestCase):
    def test_active_equivalent_task_blocks_normal_dispatch(self):
        from datetime import datetime, timedelta
        task = {"task_id": "T-new", "program_name": "p", "asset": "h",
                "endpoint": "https://h/api/invoices/1",
                "category": "WATCH_IDOR_BAC", "parameter": "id",
                "test_behavior": "cross_account", "method": "GET",
                "created_at": datetime(2026, 1, 3),
                "metadata": {}}
        other = {**task, "task_id": "T-other", "status": "running",
                 "agent_role": "WATCH_IDOR_BAC",
                 "created_at": datetime(2026, 1, 2),
                 "endpoint": "https://h/api/invoices/2"}
        with mock.patch.object(ownership, "_equivalent_finding", return_value=None), \
             mock.patch.object(ownership, "_history_outcome", return_value=None), \
             mock.patch.object(ownership, "_active_claim", return_value=None), \
             mock.patch.object(ownership, "_active_task_owner", return_value=other), \
             mock.patch.object(ownership.coverage, "covered", return_value=None):
            decision = ownership.evaluate(task)
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "equivalent_hypothesis_owned")
        self.assertEqual(decision["owner_task_id"], "T-other")

    def test_independent_validation_may_share_a_confirmed_root_cause(self):
        task = {"task_id": "T-val", "program_name": "p", "asset": "h",
                "endpoint": "https://h/api/search", "category": "WATCH_XSS",
                "parameter": "q", "test_behavior": "xss_reflection",
                "method": "GET",
                "metadata": {"independent_validation": True}}
        existing = {"finding_id": "F-1", "task_id": "T-orig", "state": "CONFIRMED"}
        with mock.patch.object(ownership, "_history_outcome", return_value=None), \
             mock.patch.object(ownership, "_equivalent_finding",
                               return_value=existing):
            decision = ownership.evaluate(task)
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["finding_policy"], "attach_to_existing")
        self.assertEqual(decision["duplicate_finding_id"], "F-1")

    def test_normal_task_cannot_reopen_a_confirmed_root_cause(self):
        task = {"task_id": "T-dup", "program_name": "p", "asset": "h",
                "endpoint": "https://h/api/search", "category": "WATCH_XSS",
                "parameter": "q", "test_behavior": "xss_reflection",
                "method": "GET", "metadata": {}}
        existing = {"finding_id": "F-1", "task_id": "T-orig", "state": "CONFIRMED"}
        with mock.patch.object(ownership, "_history_outcome", return_value=None), \
             mock.patch.object(ownership, "_equivalent_finding",
                               return_value=existing):
            decision = ownership.evaluate(task)
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "confirmed_root_cause_exists")

    def test_unchanged_inconclusive_investigation_is_not_redispatched(self):
        task = {"task_id":"T-new","program_name":"p","asset":"h",
            "endpoint":"/api/search","category":"WATCH_SSRF","parameter":"url",
            "vulnerability_hypothesis":"server side fetch of url", "method":"GET",
            "target_intel":{"observed_status":200,"observed_parameters":["url"]},
            "metadata":{}}
        history = {"outcome":"INCONCLUSIVE","task_id":"T-old",
            "evidence_revision":ownership.investigation_fingerprint(task)[2]}
        with mock.patch.object(ownership, "_history_outcome", return_value=history):
            decision = ownership.evaluate(task)
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"],"unchanged_investigation_fingerprint")

    def test_observation_timestamp_alone_is_not_a_material_evidence_revision(self):
        task={"program_name":"p","asset":"h","endpoint":"/api/x",
            "category":"WATCH_SSRF","parameter":"url","method":"GET",
            "vulnerability_hypothesis":"server side fetch", "target_intel":{
                "observed_status":200,"observed_parameters":["url"],
                "evidence_fingerprint":"timestamp-sensitive-a","last_observed":"2026-01-01"}}
        other={**task,"target_intel":{**task["target_intel"],
            "evidence_fingerprint":"timestamp-sensitive-b","last_observed":"2026-01-02"}}
        self.assertEqual(ownership.investigation_fingerprint(task)[0],
                         ownership.investigation_fingerprint(other)[0])


class MaterialEvidenceRevisionTests(unittest.TestCase):
    def test_recrawl_timestamp_and_artifact_path_do_not_reopen_hypothesis(self):
        item = {"program_name": "p", "subdomain": "h",
            "path": "/search", "category": "WATCH_XSS",
            "test_parameter": "q", "test_location": "query",
            "test_behavior": "xss_reflection", "test_method": "GET",
            "intel": {"observation_level": "http_verified",
                "observed_status": 200, "final_status": 200,
                "content_type": "text/html", "endpoint_valid": True,
                "known_functionality": "search", "observed_parameters": ["q"],
                "last_observed": "2026-11-10T10:00:00Z",
                "evidence_path": "/evidence/a.txt",
                "supporting_evidence": ["http:evidence-a"]}}
        recrawl = {**item, "intel": {**item["intel"],
            "last_observed": "2026-11-11T10:00:00Z",
            "evidence_path": "/evidence/b.txt",
            "supporting_evidence": ["http:evidence-b"]}}
        self.assertEqual(hypotheses.evidence_fingerprint(item),
                         hypotheses.evidence_fingerprint(recrawl))

    def test_changed_application_behavior_reopens_material_revision(self):
        item = {"program_name": "p", "subdomain": "h",
            "path": "/search", "category": "WATCH_XSS",
            "test_parameter": "q", "test_location": "query",
            "test_behavior": "xss_reflection", "test_method": "GET",
            "intel": {"observation_level": "http_verified",
                "observed_status": 200, "final_status": 200,
                "content_type": "text/html", "endpoint_valid": True,
                "known_functionality": "search", "observed_parameters": ["q"]}}
        changed = {**item, "intel": {**item["intel"], "final_status": 302}}
        self.assertNotEqual(hypotheses.evidence_fingerprint(item),
                            hypotheses.evidence_fingerprint(changed))


if __name__ == "__main__":
    unittest.main()
