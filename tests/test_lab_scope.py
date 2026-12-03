from __future__ import annotations

import os
import socket
import unittest
from unittest.mock import patch

from bughunt import lab_scope, tasks, tooling


def _good_resolution(_host, _port, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (lab_scope.IP, lab_scope.PORT))]


class LabScopeTests(unittest.TestCase):
    def test_manual_lab_task_inherits_only_verified_healthy_path_intel(self):
        record = {"observation_level": "http_verified", "final_status": 200,
                  "normalized_endpoint": "/chatbot/genai/state"}
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(tasks.intel, "get", return_value=record) as lookup:
            attached = tasks._lab_task_intel(
                lab_scope.PROGRAM, lab_scope.HOST,
                lab_scope.BASE_URL + "/chatbot/genai/state?after=init", None)
        self.assertEqual(attached, record)
        lookup.assert_called_once_with(
            lab_scope.PROGRAM, lab_scope.HOST, "/chatbot/genai/state", method="GET")

    def test_manual_lab_task_does_not_inherit_blocked_path_intel(self):
        record = {"observation_level": "http_verified", "final_status": 403}
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(tasks.intel, "get", return_value=record):
            attached = tasks._lab_task_intel(
                lab_scope.PROGRAM, lab_scope.HOST,
                lab_scope.BASE_URL + "/identity/api/auth/signup", None)
        self.assertIsNone(attached)

    def test_lab_agent_packet_includes_operator_task_brief(self):
        task = {
            "task_id": "T-LAB-PACKET",
            "program_name": lab_scope.PROGRAM,
            "asset": lab_scope.HOST,
            "endpoint": lab_scope.BASE_URL + "/",
            "category": "WATCH_ENRICHMENT",
            "agent_role": "WATCH_COORDINATOR",
            "lab_context": lab_scope.CONTEXT,
            "budget": {"max_requests": 15},
            "metadata": {},
            "brief": "Review evidence only; do not send target requests.",
        }
        packet = tasks.agent_packet(task)
        self.assertIn("TASK BRIEF:\nReview evidence only; do not send target requests.", packet)

    def test_only_exact_origin_is_admitted(self):
        with patch.dict(os.environ, {"BUGHUNT_EXECUTION_CONTEXT": lab_scope.CONTEXT}), \
             patch.object(socket, "getaddrinfo", _good_resolution):
            self.assertIsNone(lab_scope.task_spec_problem(
                lab_scope.PROGRAM, lab_scope.HOST, lab_scope.BASE_URL))
            self.assertIsNone(lab_scope.task_spec_problem(
                lab_scope.PROGRAM, lab_scope.HOST,
                lab_scope.BASE_URL + "/rest/user/login#validate"))
            self.assertTrue(lab_scope.task_spec_problem(
                lab_scope.PROGRAM, lab_scope.HOST,
                lab_scope.BASE_URL + "/rest/user/login#other"))
            self.assertTrue(lab_scope.task_spec_problem(
                lab_scope.PROGRAM, lab_scope.HOST, "http://watch-blind-lab:3001/"))
            self.assertTrue(lab_scope.task_spec_problem(
                lab_scope.PROGRAM, "localhost", "http://localhost:3000/"))
            self.assertTrue(lab_scope.task_spec_problem(
                lab_scope.PROGRAM, lab_scope.HOST, "https://watch-blind-lab:3000/"))

    def test_requests_require_running_task_and_hide_answer_paths(self):
        with patch.dict(os.environ, {"BUGHUNT_EXECUTION_CONTEXT": lab_scope.CONTEXT}), \
             patch.object(socket, "getaddrinfo", _good_resolution), \
             patch.object(lab_scope, "task_for",
                          side_effect=lambda task_id: {"task_id": "T-LAB"}
                          if task_id == "T-LAB" else None):
            self.assertIsNone(lab_scope.url_problem(
                lab_scope.BASE_URL + "/", task_id="T-LAB", program=lab_scope.PROGRAM))
            with patch.object(lab_scope, "PORT", 80):
                self.assertIsNone(lab_scope.url_problem(
                    f"http://{lab_scope.HOST}/", task_id="T-LAB",
                    program=lab_scope.PROGRAM))
            for url, task_id in [
                ("http://127.0.0.1:3000/", "T-LAB"),
                ("http://watch-blind-lab:3001/", "T-LAB"),
                (lab_scope.BASE_URL + "/score-board", "T-LAB"),
                (lab_scope.BASE_URL + "/api/Challenges", "T-LAB"),
                (lab_scope.BASE_URL + "/", "T-PROD"),
            ]:
                self.assertTrue(lab_scope.url_problem(
                    url, task_id=task_id, program=lab_scope.PROGRAM), url)

    def test_production_context_does_not_enable_lab_exception(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BUGHUNT_EXECUTION_CONTEXT", None)
            self.assertFalse(lab_scope.enabled())

    def test_scope_denials_are_saved_without_target_requests(self):
        class Collection:
            def __init__(self):
                self.rows = []

            def insert_one(self, row):
                self.rows.append(row)

        class Database:
            def __init__(self):
                self.collection = Collection()

            def __getitem__(self, name):
                self.assert_name = name
                return self.collection

        database = Database()
        with patch.object(lab_scope, "enabled", return_value=True), \
             patch.object(tooling.db, "db", return_value=database):
            tooling._record_lab_denial(
                "TR-test", "nuclei", lab_scope.PROGRAM, lab_scope.HOST,
                "https://example.org/", "T-test", "URL is outside the exact lab origin")
        self.assertEqual(database.assert_name, "tool_runs")
        self.assertEqual(database.collection.rows[0]["status"], "BLOCKED_SCOPE")
        self.assertEqual(database.collection.rows[0]["request_count"], 0)


if __name__ == "__main__":
    unittest.main()
