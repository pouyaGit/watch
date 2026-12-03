"""Autonomous-continuity regressions for owner runs, discovery refresh and gates.

These tests never send target traffic.  They use the agent-owned ``bughunt``
database with unique ``zz-continuity`` program/host values, plus local evidence
files, and clean up every document they create.
"""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import uuid
from datetime import timedelta
from pathlib import Path
from unittest import mock

from bughunt import coverage, db, evidence, intel, run_budget, tasks, tooling


def _guard_server():
    """Import the Guard lazily so collecting the suite needs no live service."""
    from bughunt import guard_server
    return guard_server

PROGRAM = "zz-continuity"
OWNER_PROGRAM = "zz-continuity-owner"
AUTO_PROGRAM = "zz-continuity-auto"
HOST = "app.zz-continuity.test"


class CleanDB(unittest.TestCase):
    def setUp(self):
        self.run_ids = [
            f"zz-continuity-{uuid.uuid4().hex[:10]}",
            f"zz-continuity-{uuid.uuid4().hex[:10]}",
        ]
        self.cleanup()

    def tearDown(self):
        self.cleanup()

    def cleanup(self):
        query = {"$or": [{"program_name": {"$in": [PROGRAM, OWNER_PROGRAM,
                                                  AUTO_PROGRAM]}},
                         {"asset": HOST}]}
        task_ids = [row["task_id"] for row in
                    db.tasks().find(query, {"task_id": 1})]
        db.tasks().delete_many(query)
        if task_ids:
            db.task_events().delete_many({"task_id": {"$in": task_ids}})
        db.db()["run_budgets"].delete_many(
            {"run_id": {"$in": self.run_ids}})
        db.db()["run_budget_events"].delete_many(
            {"run_id": {"$in": self.run_ids}})

    def task(self, *, program=PROGRAM, asset=HOST, role="ZZ_CONTINUITY",
             category="WATCH_ENRICHMENT", created_by="intel-gate",
             priority=50, hypothesis=False, **kwargs):
        extra = {}
        if hypothesis:
            extra = {
                "vulnerability_hypothesis": "observed input may reach a boundary",
                "attack_preconditions": "anonymous route with observed input",
                "proposed_safe_test": "one benign baseline/control comparison",
                "expected_secure_behavior": "input is validated as data",
                "baseline_plan": "replay the observed request unchanged",
                "validation_criteria": "distinguishable application behavior",
            }
        doc, _made = tasks.create(
            program=program, asset=asset,
            endpoint=kwargs.pop("endpoint", f"https://{asset}/api/search?q=alpha"),
            category=category, agent_role=role,
            title="continuity test", brief="read-only test",
            priority=priority, created_by=created_by, **extra, **kwargs)
        return doc


class OwnerRunAdmissionTests(CleanDB):
    def test_autonomous_task_without_owner_run_is_not_budget_bound(self):
        task = self.task(created_by="intel-gate")
        self.assertEqual(run_budget.run_id_for_task(task), "")
        self.assertEqual(_guard_server().charge_run_budget(task, "test"), (True, ""))
        self.assertTrue(_guard_server().scanner_transport_problem(
            {"metadata": {"tool_plan": "observer"}}) == "")

    def test_owner_task_fails_closed_until_attached_and_after_exhaustion(self):
        run_id = self.run_ids[0]
        run_budget.open_run(run_id, 2, programs=[OWNER_PROGRAM])
        task = self.task(program=OWNER_PROGRAM,
                         created_by=f"owner:{run_id}")
        self.assertEqual(task["metadata"]["run_id"], run_id)
        self.assertFalse(run_budget.task_admission_ready(
            run_id, task["task_id"]))
        self.assertEqual(_guard_server().charge_run_budget(task, "test")[1],
                         "run_task_not_attached_or_run_closed")

        run_budget.attach(run_id, task["task_id"])
        self.assertTrue(run_budget.task_admission_ready(
            run_id, task["task_id"]))
        self.assertEqual(_guard_server().charge_run_budget(task, "test"), (True, ""))
        self.assertEqual(_guard_server().charge_run_budget(task, "test"), (True, ""))
        self.assertFalse(run_budget.task_admission_ready(
            run_id, task["task_id"]))
        ok, why = _guard_server().charge_run_budget(task, "test")
        self.assertFalse(ok)
        self.assertEqual(why, "run_budget_exhausted")

        run_budget.close(run_id, note="test close")
        self.assertFalse(run_budget.task_admission_ready(
            run_id, task["task_id"]))
        self.assertFalse(_guard_server().charge_run_budget(task, "test")[0])

    def test_dispatch_leases_autonomous_work_and_defers_unattached_owner_task(self):
        run_id = self.run_ids[0]
        run_budget.open_run(run_id, 2, programs=[OWNER_PROGRAM])
        owner = self.task(program=OWNER_PROGRAM, asset="owner.zz-continuity.test",
                          role="ZZ_CONTINUITY_OWNER", created_by=f"owner:{run_id}",
                          priority=99)
        auto = self.task(program=AUTO_PROGRAM, asset="auto.zz-continuity.test",
                         role="ZZ_CONTINUITY_AUTO", created_by="intel-gate",
                         priority=90)
        with mock.patch.object(tasks, "_running_counts", return_value=(0, {}, {}, 0)), \
             mock.patch.object(tasks.db, "acquire_lock", return_value="lock"), \
             mock.patch.object(tasks.db, "release_lock", return_value=None), \
             mock.patch("bughunt.auth.host_in_program_scope", return_value=True), \
             mock.patch.object(coverage, "host_blocked", return_value=None):
            plan = tasks.dispatch_plan(limit=1,
                                       roles={"ZZ_CONTINUITY_OWNER",
                                              "ZZ_CONTINUITY_AUTO"},
                                       include_test=True)
        self.assertEqual([row["task_id"] for row in plan], [auto["task_id"]])
        self.assertNotIn(owner["task_id"], [row["task_id"] for row in plan])

    def test_normal_specialist_task_still_dispatches_without_owner_run(self):
        task = self.task(program=AUTO_PROGRAM, asset="spec.zz-continuity.test",
                         role="ZZ_CONTINUITY_SPEC", category="WATCH_XSS",
                         created_by="WATCH_PRIORITIZER", priority=90,
                         hypothesis=True)
        self.assertEqual(run_budget.run_id_for_task(task), "")
        with mock.patch.object(tasks, "_running_counts", return_value=(0, {}, {}, 0)), \
             mock.patch.object(tasks.db, "acquire_lock", return_value="lock"), \
             mock.patch.object(tasks.db, "release_lock", return_value=None), \
             mock.patch("bughunt.auth.host_in_program_scope", return_value=True), \
             mock.patch.object(coverage, "host_blocked", return_value=None), \
             mock.patch.object(intel, "ensure_task_intel", side_effect=lambda row: {
                 **row, "quality_gate_passed": True,
                 "quality_gate": {"ok": True, "missing": []}}), \
             mock.patch.object(tasks.ownership, "evaluate",
                               return_value={"allowed": True, "reason": "test"}):
            plan = tasks.dispatch_plan(limit=1, roles={"ZZ_CONTINUITY_SPEC"},
                                       include_test=True)
        self.assertEqual([row["task_id"] for row in plan], [task["task_id"]])

    def test_scheduler_child_inherits_owner_run_before_dispatch(self):
        run_id = self.run_ids[0]
        run_budget.open_run(run_id, 3, programs=[OWNER_PROGRAM])
        parent = self.task(program=OWNER_PROGRAM,
                           created_by=f"owner:{run_id}",
                           category="WATCH_XSS", hypothesis=True,
                           priority=90)
        run_budget.attach(run_id, parent["task_id"])
        item = {
            **parent,
            "intel": {
                "host": parent["asset"], "normalized_endpoint": "/api/search",
                "endpoint": parent["endpoint"], "method": "GET",
                "observed_parameters": ["q"],
                "observation_level": "http_verified",
                "confidence_score": 0.8,
            },
            "quality_gate": {"ok": False, "action": "enrichment",
                             "missing": ["recent_application_evidence_missing"]},
        }
        with mock.patch.object(coverage, "host_blocked", return_value=None), \
             mock.patch.object(intel, "_noise_path", return_value=False):
            child_id = intel.ensure_enrichment_task(item)
        self.assertTrue(child_id)
        child = db.tasks().find_one({"task_id": child_id}, {"_id": 0})
        self.assertEqual(child["metadata"]["run_id"], run_id)
        self.assertTrue(run_budget.task_admission_ready(run_id, child_id))
        self.assertIn(child_id,
                      (run_budget.get(run_id).get("task_ids") or []))

    def test_concurrent_task_accounting_is_atomic(self):
        run_id = self.run_ids[0]
        run_budget.open_run(run_id, 2)
        outcomes = []

        def charge(task_id):
            outcomes.append(run_budget.charge(run_id, 1, task_id=task_id,
                                              source="test")[0])

        threads = [threading.Thread(target=charge, args=(f"T-{index}",))
                   for index in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(outcomes), 2)
        self.assertEqual(run_budget.status(run_id)["used"], 2)
        self.assertFalse(run_budget.charge(run_id, 1)[0])


class DiscoveryRefreshTests(CleanDB):
    def _prior(self, *, status="failed", conclusion="TOOL_ERROR", age_hours=48,
               evidence_path="", method="GET"):
        prior = self.task(created_by="intel-gate")
        db.tasks().update_one(
            {"task_id": prior["task_id"]},
            {"$set": {
                "status": status,
                "finished_at": db.utcnow() - timedelta(hours=age_hours),
                "created_at": db.utcnow() - timedelta(hours=age_hours + 1),
                "method": method,
                "result": {"conclusion": conclusion,
                           "evidence": [evidence_path] if evidence_path else []},
                "metadata.discovery_inputs": ["q"],
                "metadata.method": method,
            }})
        return db.tasks().find_one({"task_id": prior["task_id"]}, {"_id": 0})

    def _item(self, *, method="GET", **record):
        return {
            "program_name": PROGRAM, "subdomain": HOST,
            "endpoint": f"https://{HOST}/api/search?q=alpha",
            "path": "/api/search", "method": method,
            "category": "WATCH_INJECTION",
            "candidate_id": "C-continuity",
            "quality_gate": {"ok": False, "action": "enrichment",
                             "missing": ["recent_application_evidence_missing"]},
            "intel": {
                "host": HOST, "normalized_endpoint": "/api/search",
                "endpoint": f"https://{HOST}/api/search?q=alpha",
                "method": method, "observed_parameters": ["q"],
                "observation_level": "http_verified",
                "confidence_score": 0.8, **record},
        }

    def _ensure(self, item):
        with mock.patch.object(coverage, "host_blocked", return_value=None), \
             mock.patch.object(intel, "_noise_path", return_value=False), \
             mock.patch("bughunt.tasks.create",
                        return_value=({"task_id": "T-refreshed"}, True)) as create:
            task_id = intel.ensure_enrichment_task(item)
        return task_id, create

    def test_terminal_failed_discovery_is_refreshed_after_window(self):
        prior = self._prior()
        task_id, create = self._ensure(self._item())
        self.assertEqual(task_id, "T-refreshed")
        create.assert_called_once()
        metadata = create.call_args.kwargs["metadata"]
        self.assertEqual(metadata["discovery_refresh_of"], prior["task_id"])

    def test_recent_terminal_discovery_is_reused_not_duplicated(self):
        prior = self._prior(age_hours=2)
        task_id, create = self._ensure(self._item())
        self.assertEqual(task_id, prior["task_id"])
        create.assert_not_called()

    def test_endpoint_not_found_is_not_reprobed_inside_the_freshness_window(self):
        prior = self._prior(age_hours=48, conclusion="ENDPOINT_NOT_FOUND")
        task_id, create = self._ensure(self._item())
        self.assertEqual(task_id, prior["task_id"])
        create.assert_not_called()

    def test_endpoint_not_found_is_refreshed_after_the_freshness_window(self):
        self._prior(age_hours=8 * 24, conclusion="ENDPOINT_NOT_FOUND")
        task_id, create = self._ensure(self._item())
        self.assertEqual(task_id, "T-refreshed")
        create.assert_called_once()

    def test_completed_static_html_without_inputs_is_not_refreshed(self):
        prior = self._prior(status="completed", conclusion="DISCOVERY_COMPLETE",
                            age_hours=48)
        item = self._item(content_type="text/html")
        item["intel"]["observed_parameters"] = []
        item["intel"]["observed_body_parameters"] = []
        item["endpoint"] = f"https://{HOST}/sec-filings/all-sec-filings"
        item["path"] = "/sec-filings/all-sec-filings"
        item["intel"]["endpoint"] = item["endpoint"]
        item["intel"]["normalized_endpoint"] = item["path"]
        item["intel"]["method"] = "GET"
        db.tasks().update_one(
            {"task_id": prior["task_id"]},
            {"$set": {"endpoint": item["endpoint"]}})
        task_id, create = self._ensure(item)
        self.assertEqual(task_id, prior["task_id"])
        create.assert_not_called()

    def test_completed_discovery_with_cross_host_evidence_is_refreshed(self):
        prior = self._prior(status="completed", conclusion="DISCOVERY_COMPLETE",
                            age_hours=48)
        path = Path(tempfile.mkdtemp()) / "cross.txt"
        path.write_text(
            "OBSERVATION_ROLE: discovery\n"
            "TIMESTAMP: 2026-11-09T10:00:00+00:00\n"
            "REQUEST: GET https://other.zz-continuity.test/api/search?q=alpha\n"
            "STATUS: 200\nBODY: {\"items\":[]}\n")
        prior = db.tasks().find_one({"task_id": prior["task_id"]}, {"_id": 0})
        db.tasks().update_one({"task_id": prior["task_id"]},
                              {"$set": {"result.evidence": [str(path)]}})
        task_id, create = self._ensure(self._item())
        self.assertEqual(task_id, "T-refreshed")
        create.assert_called_once()

    def test_capture_excerpt_is_part_of_the_bounded_discovery_command(self):
        _task_id, create = self._ensure(self._item())
        brief = create.call_args.kwargs["brief"]
        command = next(line.strip() for line in brief.splitlines()
                       if line.strip().startswith("bb intel observe"))
        self.assertIn("--capture-excerpt", command)
        self.assertIn("--max-requests 5", command)


class ReachabilityAndGateTests(unittest.TestCase):
    def test_historical_200_on_another_regional_host_is_not_current_evidence(self):
        record = {"host": "outlet.us.dell.com",
                  "normalized_endpoint": "/gdoonline/api/portal/getsitedata",
                  "endpoint": "https://outlet.us.dell.com/gdoonline/api/portal/getsitedata",
                  "method": "POST"}
        now = db.utcnow()
        rows = [{"url": "https://outlet.euro.dell.com/gdoonline/api/portal/getsitedata",
                 "method": "POST", "status": 200, "response_body": '{"ok":true}',
                 "role": "baseline", "at": now}]
        self.assertFalse(intel.recent_application_evidence(record, rows))
        rows[0]["url"] = record["endpoint"]
        self.assertTrue(intel.recent_application_evidence(record, rows))
        rows[0]["method"] = "GET"
        self.assertFalse(intel.recent_application_evidence(record, rows))
        rows[0]["method"] = "POST"
        rows[0]["at"] = now - timedelta(days=8)
        self.assertFalse(intel.recent_application_evidence(record, rows))

    def test_active_waf_cooldown_blocks_new_discovery(self):
        item = {"program_name": PROGRAM, "subdomain": HOST,
                "endpoint": f"https://{HOST}/api/search?q=alpha",
                "path": "/api/search", "category": "WATCH_INJECTION",
                "quality_gate": {"ok": False, "action": "enrichment",
                                 "missing": ["endpoint_not_verified"]},
                "intel": {}}
        with mock.patch.object(coverage, "host_blocked",
                               return_value={"outcome": "waf_block",
                                             "until": db.utcnow() + timedelta(hours=1)}), \
             mock.patch("bughunt.tasks.create") as create:
            self.assertIsNone(intel.ensure_enrichment_task(item))
        create.assert_not_called()

    def test_scanner_creation_requires_metered_transport(self):
        previous = db.get_state("tool_plan_last_skip", None)
        try:
            db.set_state("tool_plan_last_skip", {})
            with mock.patch.object(tooling.run_budget, "active", return_value={}):
                self.assertEqual(tooling.ensure_tool_plan_tasks(limit=1), [])
            self.assertEqual(
                db.get_state("tool_plan_last_skip", {}).get("reason"),
                "no_active_run_budget")
        finally:
            if previous is None:
                db.state().delete_one({"_id": "tool_plan_last_skip"})
            else:
                db.set_state("tool_plan_last_skip", previous)

    def test_authenticated_native_claim_requires_scheduler_delivery(self):
        task, _made = tasks.create(
            program=PROGRAM, asset=HOST,
            endpoint=f"https://{HOST}/account", category="WATCH_AUTH_SESSION",
            agent_role="ZZ_CONTINUITY_AUTH", title="native ownership",
            brief="read-only test", priority=50, created_by="intel-gate",
            auth_required=True, auth_target=HOST, auth_account="zz")
        try:
            self.assertIsNone(tasks.claim(task["task_id"], agent_id="agent-foreign"))
            event = db.db()["task_events"].find_one(
                {"task_id": task["task_id"],
                 "kind": "claim_denied_delivery_required"})
            self.assertIsNotNone(event)
            # Guard still refuses a scanner CONNECT and a closed owner run.
            self.assertEqual(_guard_server().scanner_transport_problem(
                {"metadata": {"tool_plan": "nuclei"}}),
                "scanner_transport_unmetered")
        finally:
            db.tasks().delete_many({"task_id": task["task_id"]})


if __name__ == "__main__":
    unittest.main()
