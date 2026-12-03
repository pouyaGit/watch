"""Cross-agent operational regressions; no databases or target requests."""
from contextlib import ExitStack
from types import SimpleNamespace
from unittest import TestCase, mock
from pathlib import Path
import tempfile

from bughunt import auth, browser_capture, capacity, cli, coverage, db, intel, learning, scoring, tasks, tick


def queued(task_id, program="alpha", role="WATCH_PRIORITIZER"):
    return {"task_id": task_id, "program_name": program,
            "asset": f"app.{program}.test", "endpoint": f"https://app.{program}.test/{task_id}",
            "category": "WATCH_ENRICHMENT", "agent_role": role,
            "status": "queued", "attempts": 0, "budget": {"timeout_minutes": 10}}


class CurrentAdmissionTests(TestCase):
    def plan(self, rows, programs):
        collection = mock.Mock()
        collection.find.return_value.sort.return_value.limit.return_value = rows
        collection.find_one_and_update.side_effect = lambda query, update, **kw: {
            **next(t for t in rows if t["task_id"] == query["task_id"]), **update["$set"]}
        with ExitStack() as stack:
            for obj, attr, value in [
                (db, "tasks", collection), (db, "get_state", {}),
                (db, "programs", programs), (db, "event", None),
                (auth, "watch_host_known", True),
                (tasks, "_running_counts", (0, {}, {}, 0)),
                (coverage, "host_blocked", None),
            ]:
                stack.enter_context(mock.patch.object(obj, attr, return_value=value))
            plan = tasks._dispatch_plan_locked(limit=2)
        return plan, collection

    def programs(self):
        return [{"program_name": name, "scopes": [name + ".test"], "ooscopes": []}
                for name in ("alpha", "beta")]

    def test_legacy_and_new_programs_come_from_watch(self):
        rows = self.programs() + [{"program_name": "new-owner-program", "status": "active"},
                                  {"program_name": "stopped", "enabled": False}]
        with mock.patch.object(db, "programs", return_value=rows):
            self.assertEqual(db.program_names(), ["alpha", "beta", "new-owner-program"])
        for flags in ({"active": False}, {"enabled": False}, {"status": "inactive"},
                      {"status": "paused"}, {"status": "closed"}):
            self.assertFalse(db.program_active(flags))

    def test_deactivation_after_queueing_only_defers_affected_program(self):
        rows = [queued("one"), queued("two", "beta")]
        programs = self.programs()
        programs[0]["active"] = False
        plan, coll = self.plan(rows, programs)
        self.assertEqual([t["task_id"] for t in plan], ["two"])
        self.assertEqual(rows[0]["status"], "queued")
        self.assertEqual(rows[0]["attempts"], 0)
        self.assertEqual(coll.find_one_and_update.call_count, 1)

    def test_scope_revocation_and_url_mismatch_are_checked_at_dispatch(self):
        programs = self.programs()
        programs[0]["ooscopes"] = ["*.alpha.test"]
        plan, _ = self.plan([queued("one"), queued("two", "beta")], programs)
        self.assertEqual([t["task_id"] for t in plan], ["two"])
        wrong_host = {**queued("one"), "endpoint": "https://outside.example/"}
        plan, _ = self.plan([wrong_host], self.programs())
        self.assertEqual(plan, [])

    def test_source_unavailable_fails_closed_without_consuming_task(self):
        with mock.patch.object(auth, "host_in_program_scope", side_effect=OSError("unavailable")):
            plan, coll = self.plan([queued("one")], self.programs())
        self.assertEqual(plan, [])
        coll.find_one_and_update.assert_not_called()

    def test_second_worker_is_not_reserved_for_a_serial_agent(self):
        plan, _ = self.plan([queued("one"), queued("two", "beta")], self.programs())
        self.assertEqual(len(plan), 1)

    def test_two_different_agents_can_use_both_workers(self):
        plan, _ = self.plan([queued("one"), queued("two", role="WATCH_SECURITY_RESEARCH")], self.programs())
        self.assertEqual(len(plan), 2)

    def test_browser_discovery_waits_without_blocking_other_eligible_work(self):
        browser = {**queued("browser"), "metadata": {"browser_capture": True}}
        other = queued("other", "beta", "WATCH_OTHER")
        with mock.patch.object(browser_capture, "_resource_block", return_value={
                "reason": "ceiling below 2", "result": "RESOURCE_GUARD"}):
            plan, _ = self.plan([browser, other], self.programs())
        self.assertEqual([t["task_id"] for t in plan], ["other"])
        self.assertEqual(browser["attempts"], 0)

    def test_browser_discovery_can_lease_when_fresh_memory_admits_it(self):
        browser = {**queued("browser"), "metadata": {"browser_capture": True}}
        with mock.patch.object(browser_capture, "_resource_block", return_value=None):
            plan, _ = self.plan([browser], self.programs())
        self.assertEqual([t["task_id"] for t in plan], ["browser"])

    def test_default_owner_caps_apply_to_new_watch_programs(self):
        with mock.patch.dict("os.environ", {"BUGHUNT_PROGRAM_DAILY_CAP_DEFAULT": "7",
                                           "BUGHUNT_PROGRAM_DAILY_CAPS": ""}), \
             mock.patch.object(db, "program_names", return_value=["brand-new-program"]):
            self.assertEqual(capacity.program_caps(), {"brand-new-program": 7})


class DiscoveryHandoffAuditTests(TestCase):
    def test_natural_refill_tracks_discovery_without_counting_a_hunt(self):
        item = {"program_name": "brand-new-program", "subdomain": "app.new.test",
                "path": "/search", "normalized_path": "/search",
                "endpoint": "https://app.new.test/search?q=observed",
                "category": "WATCH_XSS", "priority": 45, "requires_auth": False,
                "quality_gate": {"ok": False, "action": "enrichment",
                                 "missing": ["endpoint_not_verified"]}}
        collection = mock.Mock()
        collection.find.return_value = []
        collection.find_one.return_value = {"created_at": db.utcnow(), "status": "queued"}
        watch_eps = mock.Mock()
        watch_eps.count_documents.return_value = 0
        with ExitStack() as stack:
            for obj, attr, value in [
                (db, "get_state", False), (db, "set_state", None),
                (db, "acquire_lock", "lock"), (db, "release_lock", None),
                (db, "program_names", ["brand-new-program"]),
                (db, "tasks", collection), (db, "watch", {"endpoints": watch_eps}),
                (capacity, "_ready_count", 0), (capacity, "ready_target", 1),
                (capacity, "usage", {"tasks": 0}),
                (capacity.openbot, "memory_level", "ok"),
                (capacity.openbot, "live_agents", [{"id": "live"}]),
                (capacity.openbot, "resolve", {"agent_id": "live"}),
                (capacity.scoring, "prioritise", {"ranked": [item]}),
                (capacity, "create_item", {"ok": False, "discovery_task_id": "discovery",
                                          "reason": "quality_gate:endpoint_not_verified"}),
            ]:
                stack.enter_context(mock.patch.object(obj, attr, return_value=value))
            # Use a fresh timestamp created after snapshot_at, as tasks.create does.
            collection.find_one.side_effect = lambda *a, **k: {"created_at": db.utcnow(), "status": "queued"}
            result = capacity.replenish()
        self.assertEqual(result["created"], [])
        self.assertEqual(result["enrichment_created"], ["discovery"])
        self.assertEqual(result["enrichment_items"][0]["status"], "queued")
        self.assertEqual(result["selected_items"][0]["program"], "brand-new-program")


class LearningValidityTests(TestCase):
    def test_untested_and_blocked_claimed_negatives_have_no_ranking_penalty(self):
        for outcome in ("insufficient", "inconclusive", "untested", "no_evidence",
                        "auth_required", "waf_block", "not_applicable"):
            with self.subTest(outcome=outcome):
                row = {"last_conclusion": "TESTED_NEGATIVE", "last_outcome": outcome, "tested": 1}
                self.assertEqual(learning._pattern_adjustment(row), 0)
        self.assertEqual(learning._pattern_adjustment({
            "last_outcome": "tested", "last_conclusion": "TESTED_NEGATIVE", "tested": 1,
            "last_test_validity": "INSUFFICIENT_EVIDENCE", "last_hypothesis_evaluated": False}), 0)

    def test_real_negative_and_candidate_keep_evidence_based_adjustments(self):
        self.assertEqual(learning._pattern_adjustment({
            "last_outcome": "tested", "last_conclusion": "TESTED_NEGATIVE", "tested": 1,
            "last_test_validity": "VALID_NEGATIVE", "last_hypothesis_evaluated": True}), -8)
        self.assertEqual(learning._pattern_adjustment({"last_outcome": "candidate"}), 8)
        self.assertEqual(learning._pattern_adjustment({
            "last_outcome": "tested", "last_conclusion": "TESTED_NEGATIVE", "tested": 1}), 0)

    def test_snapshot_and_single_lookup_agree_on_production_contradiction_shape(self):
        row = {"host": "app.alpha.test", "path": "/search", "category": "WATCH_XSS",
               "last_outcome": "insufficient", "last_conclusion": "TESTED_NEGATIVE", "tested": 1}
        collection = mock.Mock()
        collection.find.return_value = [row]
        collection.find_one.return_value = row
        with mock.patch.object(db, "db", return_value={"learning_patterns": collection}):
            self.assertEqual(learning.adjustment("alpha", row["host"], "/search", row["category"]), 0)
            self.assertEqual(learning.snapshot("alpha")[(row["host"], "/search", row["category"])], 0)


class MeaningfulMetricsTests(TestCase):
    def metrics(self, meaningful):
        collection = mock.Mock()
        def count(query):
            if "test_validity.status" in query:
                return 0
            if query.get("test_validity.hypothesis_evaluated") is True:
                return int(meaningful)
            return 1 if query.get("evidence_criterion") else 0
        collection.count_documents.side_effect = count
        collection.find.return_value = []
        collection.find_one.return_value = None
        finding_collection = mock.Mock()
        finding_collection.count_documents.return_value = 0
        with mock.patch.object(db, "tasks", return_value=collection), \
             mock.patch.object(db, "findings", return_value=finding_collection), \
             mock.patch.object(db, "get_state", return_value=False), \
             mock.patch.object(tick.openbot, "memory_level", return_value="ok"), \
             mock.patch.object(tick.readiness, "compact", return_value={}):
            return tick.operational_metrics()

    def test_http_completion_without_evaluation_is_degraded(self):
        result = self.metrics(False)
        self.assertEqual(result["tasks_completed_with_evidence"], 1)
        self.assertEqual(result["tasks_hypothesis_evaluated"], 0)
        self.assertEqual(result["status"], "DEGRADED")

    def test_recent_genuine_evaluation_can_establish_activity(self):
        result = self.metrics(True)
        self.assertEqual(result["tasks_hypothesis_evaluated"], 1)
        self.assertEqual(result["status"], "hunting_active")


class AgentResultFeedbackTests(TestCase):
    def test_cli_returns_validity_instead_of_only_echoing_agent_conclusion(self):
        validity = {"status": "INSUFFICIENT_EVIDENCE", "hypothesis_evaluated": False}
        doc = {"status": "completed", "result": {"test_validity": validity,
                "coverage_eligible": False, "result_contract": {"complete": True,
                "conclusion": "TESTED_NEGATIVE"}}}
        args = SimpleNamespace(task_id="one", details=None, status="completed", summary="done",
                               confidence=.5, evidence=[], agent=None)
        with mock.patch.object(cli, "_task_or_die", return_value={"status": "running"}), \
             mock.patch.object(cli, "_executing_agent", return_value="agent"), \
             mock.patch.object(tasks, "complete", return_value=doc), \
             mock.patch.object(cli, "_print") as output:
            cli.cmd_task_result(args)
        self.assertEqual(output.call_args.args[0]["test_validity"], validity)
        self.assertFalse(output.call_args.args[0]["coverage_eligible"])


class EvidenceTargetBindingTests(TestCase):
    def test_sibling_waf_evidence_cannot_block_unmeasured_task_host(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "foreign.txt"
            path.write_text('REQUEST: GET https://apex.alpha.test/api\nSTATUS: 403\n'
                            'DIAGNOSIS: {"kind":"BLOCKED_WAF"}\nBODY: Access denied\n')
            audit = coverage.audit_evidence([str(path)], expected_host="sibling.alpha.test")
            self.assertFalse(audit["tested_with_evidence"])
            self.assertFalse(audit["blocked_waf"])
            self.assertEqual(audit["request_count"], 0)
            self.assertTrue(audit["target_host_mismatch"])
            conclusion = coverage.conclusion_for({}, status="completed", summary="zone blocked",
                    audit=audit, details={"conclusion": "BLOCKED_WAF"})
            self.assertEqual(conclusion, "NOT_SENT")

    def test_mixed_history_keeps_only_concrete_host_denial_signals(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.txt"
            path.write_text('REQUEST: GET https://apex.alpha.test/api\nSTATUS: 403\n'
                            'DIAGNOSIS: {"kind":"BLOCKED_WAF"}\n'
                            'REQUEST: GET https://sibling.alpha.test/api\nSTATUS: 200\nBODY: ok\n')
            audit = coverage.audit_evidence([str(path)], expected_host="sibling.alpha.test")
            self.assertEqual(audit["request_count"], 1)
            self.assertTrue(audit["tested_with_evidence"])
            self.assertFalse(audit["blocked_waf"])
            genuine = coverage.audit_evidence([str(path)], expected_host="apex.alpha.test")
            self.assertTrue(genuine["blocked_waf"])


class DiscoveryReuseTests(TestCase):
    def test_numeric_short_link_is_not_an_ownership_boundary(self):
        self.assertFalse(scoring._object_segment("/3/9fedy"))
        self.assertFalse(scoring._object_segment("/5/3jvqi"))
        self.assertTrue(scoring._object_segment("/api/orders/404"))
        self.assertTrue(scoring._object_segment("/users/123/profile"))
        self.assertTrue(scoring._object_segment("/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/download"))

    def test_literal_error_routes_are_distinct_from_object_ids(self):
        for path in ("/de/404", "/404.html", "/en-us/not-found", "/error/500"):
            self.assertTrue(intel.error_page_route(path), path)
        for path in ("/api/orders/404", "/users/500", "/articles/404/details"):
            self.assertFalse(intel.error_page_route(path), path)

    def test_failed_explicit_input_dedups_intent_without_claiming_coverage(self):
        prior = {"parameter": "SAMLRequest", "parameters": [], "tested": False,
                 "status": "failed", "task_id": "old", "evidence": []}
        self.assertTrue(scoring._prior_matches_parameter(prior, "samlrequest"))
        self.assertFalse(scoring._prior_matches_parameter(prior, "newObservedInput"))
        decision = scoring.execution_dedup_decision([prior])
        self.assertTrue(decision["blocked_automatic"])
        self.assertEqual(decision["tested_task_ids"], [])

    def ensure(self, *, method="GET", endpoint=None, record=None):
        old = {**queued("old"), "endpoint": "https://app.alpha.test/auth/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa?request=old"}
        item = {"program_name": "alpha", "subdomain": "app.alpha.test",
                "endpoint": endpoint or "https://app.alpha.test/auth/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb?request=new",
                "method": method, "category": "WATCH_XSS", "intel": record or {}}
        collection = mock.Mock()
        collection.find.return_value.sort.return_value.limit.return_value = [old]
        collection.count_documents.return_value = 0
        with mock.patch.object(db, "tasks", return_value=collection), \
             mock.patch.object(coverage, "host_blocked", return_value=None), \
             mock.patch.object(tasks, "create", autospec=True,
                               return_value=({"task_id": "new"}, True)) as create:
            task_id = intel.ensure_enrichment_task(item)
        return task_id, create

    def test_nonce_and_query_value_changes_reuse_prior_discovery(self):
        task_id, create = self.ensure()
        self.assertEqual(task_id, "old")
        create.assert_not_called()

    def test_new_method_and_new_observed_input_are_independent(self):
        for changes in ({"method": "POST"}, {"endpoint": "https://app.alpha.test/auth/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb?request=new&query=observed"}):
            with self.subTest(changes=changes):
                task_id, create = self.ensure(**changes)
                self.assertEqual(task_id, "new")
                create.assert_called_once()

    def test_post_discovery_handoff_preserves_the_observed_body(self):
        import shlex
        body = '{"query":"captured baseline"}'
        _, create = self.ensure(method="POST", record={
            "request_body_template": body, "request_content_type": "application/json"})
        brief = create.call_args.kwargs["brief"]
        command = next(line.strip() for line in brief.splitlines() if line.strip().startswith("bb intel observe"))
        args = shlex.split(command)
        self.assertEqual(args[args.index("--method") + 1], "POST")
        self.assertEqual(args[args.index("--body") + 1], body)
        self.assertEqual(args[args.index("--content-type") + 1], "application/json")

    def test_post_without_request_metadata_does_not_suggest_a_get_fallback(self):
        _, create = self.ensure(method="POST")
        brief = create.call_args.kwargs["brief"]
        self.assertIn("NOT_SENT: recover the observed request body", brief)
        self.assertNotIn("bb intel observe", brief)
