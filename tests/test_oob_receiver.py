from __future__ import annotations

import unittest
from datetime import datetime, timezone
from unittest import mock

from fastapi import HTTPException

from bughunt import oob_receiver, scoring


class FakeCollection:
    def __init__(self, existing: int = 0):
        self.existing = existing
        self.documents = []

    def count_documents(self, query):
        return self.existing

    def insert_one(self, document):
        self.documents.append(dict(document))


class FakeDatabase(dict):
    pass


class OOBReceiverTests(unittest.TestCase):
    def setUp(self):
        self.task = {
            "task_id": "T-20261104-abcdef",
            "status": "running",
            "category": "WATCH_SSRF",
            "agent_role": "WATCH_SSRF",
            "agent_id": "agent-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "asset": "example.com",
            "endpoint": "https://example.com/fetch?url=redacted-value",
            "parameter": "url",
            "test_mode": False,
            "quality_gate_passed": True,
            "metadata": {"candidate_id": "C-0123456789abcdefabcd"},
            "target_intel": {"observed_url_parameters": ["url"]},
        }

    def test_token_digest_is_not_the_callback_token(self):
        token = "a" * 43
        self.assertEqual(len(oob_receiver.token_digest(token)), 64)
        self.assertNotEqual(oob_receiver.token_digest(token), token)

    def test_issue_binds_token_to_active_candidate_without_persisting_raw_token(self):
        collection = FakeCollection()
        database = FakeDatabase(oob_tokens=collection)
        issued_at = datetime(2026, 11, 4, tzinfo=timezone.utc)
        with mock.patch.object(oob_receiver.db, "db", return_value=database), \
             mock.patch.object(oob_receiver, "_receiver_ready", return_value=True), \
             mock.patch.object(oob_receiver, "PUBLIC_BASE", "http://169.58.88.249"), \
             mock.patch.object(oob_receiver, "_agent_role", return_value="WATCH_SSRF"):
            issued = oob_receiver.issue_token(
                self.task, agent_id=self.task["agent_id"], now=issued_at)

        token = issued["callback_url"].rsplit("/", 1)[-1]
        stored = collection.documents[0]
        self.assertEqual(stored["_id"], oob_receiver.token_digest(token))
        self.assertNotIn(token, str(stored))
        self.assertEqual(stored["task_id"], self.task["task_id"])
        self.assertEqual(stored["candidate_id"], "C-0123456789abcdefabcd")
        self.assertEqual(stored["target"], "example.com")
        self.assertEqual(stored["parameter"], "url")
        self.assertEqual(issued["input_location"], "query")

    def test_issue_refuses_until_external_self_test_has_succeeded(self):
        with mock.patch.object(oob_receiver, "_receiver_ready", return_value=False):
            with self.assertRaises(HTTPException) as raised:
                oob_receiver.issue_token(self.task, agent_id=self.task["agent_id"])
        self.assertEqual(raised.exception.status_code, 503)

    def test_external_source_must_be_global_and_different_from_receiver(self):
        with mock.patch.object(oob_receiver, "PUBLIC_BASE", "http://169.58.88.249"):
            self.assertTrue(oob_receiver._source_is_external("8.8.8.8"))
            self.assertFalse(oob_receiver._source_is_external("169.58.88.249"))
            self.assertFalse(oob_receiver._source_is_external("127.0.0.1"))

    def test_failed_or_review_tasks_never_receive_tokens(self):
        for status in ("failed", "needs_review", "blocked_auth", "completed"):
            task = {**self.task, "status": status}
            with self.subTest(status=status), \
                 mock.patch.object(oob_receiver, "_agent_role", return_value="WATCH_SSRF"):
                with self.assertRaises(HTTPException):
                    oob_receiver._task_binding(task, self.task["agent_id"])

    def test_non_ssrf_role_and_missing_candidate_are_rejected(self):
        with mock.patch.object(oob_receiver, "_agent_role", return_value="WATCH_XSS"):
            with self.assertRaises(HTTPException):
                oob_receiver._task_binding(self.task, self.task["agent_id"])
        task = {**self.task, "metadata": {}}
        with mock.patch.object(oob_receiver, "_agent_role", return_value="WATCH_SSRF"):
            with self.assertRaises(HTTPException):
                oob_receiver._task_binding(task, self.task["agent_id"])

    def test_token_issuance_limit_is_fail_closed(self):
        collection = FakeCollection(existing=oob_receiver.MAX_TOKENS_PER_TASK)
        database = FakeDatabase(oob_tokens=collection)
        with mock.patch.object(oob_receiver.db, "db", return_value=database), \
             mock.patch.object(oob_receiver, "_receiver_ready", return_value=True), \
             mock.patch.object(oob_receiver, "PUBLIC_BASE", "http://169.58.88.249"), \
             mock.patch.object(oob_receiver, "_agent_role", return_value="WATCH_SSRF"):
            with self.assertRaises(HTTPException) as raised:
                oob_receiver.issue_token(self.task, agent_id=self.task["agent_id"])
        self.assertEqual(raised.exception.status_code, 429)
        self.assertEqual(collection.documents, [])

    def test_scheduler_persists_candidate_id_on_the_task(self):
        item = {
            "category": "WATCH_SSRF",
            "program_name": "dell",
            "subdomain": "www.dell.com",
            "endpoint": "https://www.dell.com/fetch?url=observed",
            "path": "/fetch",
            "priority": 80,
            "test_parameter": "url",
            "parameter": "url",
            "candidate_id": "C-0123456789abcdefabcd",
            "params": ["url"],
            "body_params": [],
            "tech": [],
            "evidence": [],
            "intel": {"observed_url_parameters": ["url"]},
            "quality_gate": {"ok": True},
        }
        with mock.patch.object(scoring.tasks, "create", return_value=({}, True)) as create:
            scoring.create_task(item)
        self.assertEqual(create.call_args.kwargs["metadata"]["candidate_id"],
                         item["candidate_id"])


if __name__ == "__main__":
    unittest.main()
