"""Offline checks for retained WAF admission and request-scope dedup."""
from datetime import timedelta
from unittest import TestCase, mock

from bughunt import coverage, db, http_policy, hypotheses, tasks


class CooldownTests(TestCase):
    def test_imperva_incident_with_http_200_still_stops(self):
        result = http_policy.classify(
            200, {"Content-Type": "text/html"},
            "Request unsuccessful. Incapsula incident ID: 608000401260171950-1")
        self.assertEqual(result["kind"], "BLOCKED_WAF")
        self.assertEqual(result["vendor"], "imperva")
        self.assertTrue(result["stop"])
        self.assertFalse(result["application_reached"])

    def test_genuine_waf_keeps_host_wide_protection(self):
        now = db.utcnow()
        collection = mock.Mock()
        with mock.patch.object(db, "coverage", return_value=collection):
            coverage.record({"task_id": "denial", "program_name": "p",
                             "asset": "app.test", "endpoint": "/order",
                             "category": "WATCH_ENRICHMENT"},
                            tested=False, outcome="waf_block", at=now)
        rows = [call.args[1]["$set"] for call in collection.update_one.call_args_list]
        host = next(row for row in rows if row["path"] == "*")
        self.assertEqual(host["until"], now + timedelta(hours=24))
        self.assertFalse(host["tested"])

    def test_expired_cooldown_is_ignored_without_deletion(self):
        now = db.utcnow()
        expires = now + timedelta(hours=1)
        row = {"until": expires, "path": "*", "outcome": "waf_block"}
        collection = mock.Mock()
        collection.find_one.side_effect = lambda query: (
            row if expires > query["until"]["$gt"] else None)
        with mock.patch.object(db, "coverage", return_value=collection):
            self.assertIsNotNone(coverage.host_blocked("p", "app.test", at=now))
            self.assertIsNone(coverage.host_blocked("p", "app.test", at=expires))
        collection.delete_one.assert_not_called()
        collection.update_one.assert_not_called()


class RequestScopeDedupTests(TestCase):
    def create(self, method="GET", location="query"):
        with mock.patch.object(db, "tasks"), mock.patch.object(db, "event"):
            doc, created = tasks.create(
                program="p", asset="app.test", endpoint="https://app.test/check",
                category="WATCH_SSRF", agent_role="WATCH_SSRF", title="test",
                brief="offline", parameter="host", behavior="ssrf_callback",
                target_intel={"method": method,
                              "observed_body_parameters": ["host"] if location == "body" else []},
                metadata={"test_location": location})
        self.assertTrue(created)
        return doc

    def test_legacy_get_query_key_is_unchanged(self):
        doc = self.create()
        self.assertEqual(doc["dedupe_key"], tasks.dedupe_key(
            "p", "app.test", "https://app.test/check", "WATCH_SSRF",
            "host", "ssrf_callback"))

    def test_http_method_and_input_location_are_independent_tasks(self):
        query = self.create()
        post_body = self.create("POST", "body")
        post_query = self.create("POST", "query")
        put_body = self.create("PUT", "body")
        self.assertEqual(len({doc["dedupe_key"] for doc in
                              (query, post_body, post_query, put_body)}), 4)
        self.assertEqual(post_body["method"], "POST")
        self.assertEqual(post_body["input_location"], "body")

    def test_repeated_body_scope_keeps_identity(self):
        self.assertEqual(self.create("POST", "body")["dedupe_key"],
                         self.create("POST", "body")["dedupe_key"])

    def test_legacy_post_body_task_is_reused(self):
        old = {"task_id": "legacy", "method": "POST",
               "target_intel": {"observed_body_parameters": ["host"]}}
        collection = mock.Mock()
        collection.find_one.return_value = old
        with mock.patch.object(db, "tasks", return_value=collection), \
                mock.patch.object(db, "event"):
            task, created = tasks.create(
                program="p", asset="app.test", endpoint="/check",
                category="WATCH_SSRF", agent_role="WATCH_SSRF", title="test",
                brief="offline", parameter="host", behavior="ssrf_callback",
                target_intel={"method":"POST", "observed_body_parameters":["host"]})
        self.assertFalse(created)
        self.assertEqual(task["task_id"], "legacy")
        collection.insert_one.assert_not_called()


class HostnameContractTests(TestCase):
    def test_hostname_contract_preserves_input_and_requires_compatible_receiver(self):
        from tests.test_network_input_metadata import item
        result = hypotheses.from_item(item())
        self.assertIn("without a scheme or path", result["proposed_safe_test"])
        self.assertIn("change only host", result["proposed_safe_test"])
        self.assertIn("token path cannot simply", result["attack_preconditions"])
        self.assertIn("never infer DNS", result["validation_criteria"])
        self.assertIn("alone is not a finding", result["validation_criteria"])

    def test_candidate_generation_can_use_observed_record_before_attach(self):
        from tests.test_network_input_metadata import item
        candidate = item()
        candidate["_observed_intel"] = candidate.pop("intel")
        result = hypotheses.from_item(candidate)
        self.assertIn("hostname processor", result["vulnerability_hypothesis"])
