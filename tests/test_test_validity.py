"""Stage 10: specialty test validity and non-suppressing coverage."""
from __future__ import annotations

import unittest

from bughunt import coverage, intel, validity


def _task(category, *, method="GET", details=None, conclusion="TESTED_NEGATIVE",
          intel=None, auth=False):
    details = details or {}
    return {
        "task_id": "T-VALIDITY-TEST",
        "program_name": "zz-validity",
        "asset": "app.zz-validity.test",
        "endpoint": "https://app.zz-validity.test/api/test/123",
        "category": category,
        "agent_role": category,
        "method": method,
        "auth_account": "acct" if auth else "",
        "metadata": {"auth_level": "single_principal" if auth else "anonymous"},
        "target_intel": intel or {"methods": [method], "known_functionality": "Application API endpoint",
                                  "observed_parameters": ["q"]},
        "result": {"summary": "test", "conclusion": conclusion,
                   "details": details,
                   "evidence_audit": {"tested_with_evidence": True}},
    }


AUDIT = {"tested_with_evidence": True}


class SpecialtyValidityTests(unittest.TestCase):
    def test_blocked_auth_is_not_injection_negative_coverage(self):
        task = _task(
            "WATCH_INJECTION", conclusion="BLOCKED_AUTH",
            details={"observed_behavior": "HTTP 403 application JSON AUTHORIZATION_ERROR; no authentication data",
                     "test_coverage": "unauthenticated baseline only",
                     "baseline_request": "GET /api/test/123",
                     "test_request": "not sent"})
        result = validity.classify(task, audit=AUDIT, conclusion="BLOCKED_AUTH")
        self.assertEqual(result["status"], validity.BLOCKED)
        self.assertFalse(result["coverage_eligible"])
        self.assertFalse(result["meaningful_negative"])

    def test_mass_assignment_login_get_is_insufficient(self):
        task = _task(
            "WATCH_MASS_ASSIGNMENT", method="GET",
            details={"observed_behavior": "GET-only login page; no body params; role=admin not persisted",
                     "test_coverage": "3 unauthenticated GETs",
                     "baseline_request": "GET /login.action",
                     "test_request": "GET /login.action?role=admin"})
        result = validity.classify(task, audit=AUDIT)
        self.assertEqual(result["status"], validity.INSUFFICIENT)
        self.assertFalse(result["coverage_eligible"])

    def test_injection_control_prose_without_original_exchanges_is_insufficient(self):
        task = _task(
            "WATCH_INJECTION", method="POST",
            intel={"methods": ["POST"], "known_functionality": "Search API",
                   "observed_body_parameters": ["query"]},
            details={"observed_behavior": "200 JSON; identical sha; no interpreter error; input treated as data",
                     "test_coverage": "baseline + one quote probe",
                     "baseline_request": "POST /search query=monitor",
                     "test_request": "POST /search query=monitor-quote"})
        result = validity.classify(task, audit=AUDIT)
        self.assertEqual(result["status"], validity.INSUFFICIENT)
        self.assertFalse(result["coverage_eligible"])

    def test_waf_block_still_produces_host_blocking_outcome(self):
        task = _task(
            "WATCH_SSRF", conclusion="BLOCKED_WAF",
            details={"observed_behavior": "403 Zugriff verweigert; app surface not reached",
                     "test_coverage": "one GET stopped on denial",
                     "stop_reason": "BLOCKED_WAF"})
        result = validity.classify(
            task, audit={"tested_with_evidence": True, "blocked_waf": True},
            conclusion="BLOCKED_WAF")
        self.assertEqual(result["status"], validity.BLOCKED)
        self.assertFalse(result["coverage_eligible"])
        self.assertEqual(result["coverage_outcome"], "waf_block")

    def test_ssrf_blind_no_callback_is_inconclusive(self):
        task = _task(
            "WATCH_SSRF",
            intel={"methods": ["GET"], "known_functionality": "URL fetch",
                   "observed_url_parameters": ["url"]},
            details={"observed_behavior": "no callback observed; same 200 page; no server redirect/fetch",
                     "test_coverage": "OOB callback sent",
                     "baseline_request": "GET /fetch?url=legit",
                     "test_request": "GET /fetch?url=OOB"})
        result = validity.classify(task, audit=AUDIT)
        self.assertEqual(result["status"], validity.INCONCLUSIVE)
        self.assertFalse(result["coverage_eligible"])

    def test_ssrf_allowlist_prose_without_original_exchanges_is_insufficient(self):
        task = _task(
            "WATCH_SSRF",
            intel={"methods": ["GET"], "known_functionality": "URL fetch",
                   "observed_url_parameters": ["redirect_uri"]},
            details={"observed_behavior": "rejected at validation with 400; no server fetch; no external redirect",
                     "test_coverage": "baseline + external redirect_uri",
                     "baseline_request": "GET /auth?redirect_uri=legit",
                     "test_request": "GET /auth?redirect_uri=https://example.test"})
        result = validity.classify(task, audit=AUDIT)
        self.assertEqual(result["status"], validity.INSUFFICIENT)

    def test_anonymous_idor_redirect_chain_is_insufficient(self):
        task = _task(
            "WATCH_IDOR_BAC", auth=False,
            details={"observed_behavior": "anonymous login redirect; server-rotated nonce; no object data",
                     "test_coverage": "anonymous redirect chain only",
                     "baseline_request": "GET /oaks/api/auth/1",
                     "test_request": "follow redirect chain"})
        result = validity.classify(task, audit=AUDIT)
        self.assertEqual(result["status"], validity.INSUFFICIENT)

    def test_static_homepage_business_logic_is_insufficient(self):
        task = _task(
            "WATCH_BUSINESS_LOGIC",
            intel={"methods": ["GET"], "known_functionality": "Web page: homepage",
                   "observed_parameters": ["3DSecureStatus"]},
            details={"observed_behavior": "both 200 identical body; param ignored; no state change",
                     "test_coverage": "baseline + one parameter; no payment",
                     "baseline_request": "GET /en-au",
                     "test_request": "GET /en-au?3DSecureStatus=x"})
        result = validity.classify(task, audit=AUDIT)
        self.assertEqual(result["status"], validity.INSUFFICIENT)


class QualityGatePairingTests(unittest.TestCase):
    def _record(self, **overrides):
        values = dict(
            program="zz-validity", host="app.zz-validity.test",
            endpoint="https://app.zz-validity.test/login.action?permissionViolation=true",
            discovery_source="http.observe", observed_status=200,
            content_type="text/html", observed_parameters=["permissionViolation"],
            url_kind="observed", http_verified=True, confidence_score=0.92,
            authentication_required=False,
            known_functionality="Authentication/SSO transition",
            methods=["GET"],
        )
        values.update(overrides)
        return intel.build_record(**values)

    def _item(self, category):
        return {"category": category,
                "vulnerability_hypothesis": "A concrete hypothesis.",
                "baseline_plan": "Read-only baseline.",
                "validation_criteria": "A concrete secure expectation."}

    def test_login_get_mass_assignment_is_not_hunt_ready(self):
        gate = intel.quality_gate(self._record(), self._item("WATCH_MASS_ASSIGNMENT"))
        self.assertFalse(gate["ok"])
        self.assertIn("object_binding_surface_not_observed", gate["missing"])

    def test_anonymous_idor_is_not_hunt_ready(self):
        record = self._record(
            endpoint="https://app.zz-validity.test/api/user/1",
            observed_parameters=["user_id"],
            known_functionality="Object access / ownership boundary")
        gate = intel.quality_gate(record, self._item("WATCH_IDOR_BAC"),
                                  session_ready=False, two_accounts=False)
        self.assertEqual(gate["action"], "defer_boundary")
        self.assertIn("public_object_boundary_unproven", gate["missing"])

    def test_static_homepage_business_logic_is_not_hunt_ready(self):
        record = self._record(
            endpoint="https://app.zz-validity.test/en-au",
            observed_parameters=["3DSecureStatus"],
            known_functionality="Web page: homepage")
        gate = intel.quality_gate(record, self._item("WATCH_BUSINESS_LOGIC"))
        self.assertFalse(gate["ok"])
        self.assertIn("workflow_not_observed", gate["missing"])


class CoverageSuppressionTests(unittest.TestCase):
    PROGRAM = "zz-validity-coverage"
    HOST = "app.zz-validity.test"

    def tearDown(self):
        from bughunt import db
        db.coverage().delete_many({"program": self.PROGRAM})

    def test_blocked_or_insufficient_row_does_not_suppress_future_hypothesis(self):
        from bughunt import db
        task = {
            "task_id": "T-VALIDITY-COV-1",
            "program_name": self.PROGRAM, "asset": self.HOST,
            "endpoint": "https://app.zz-validity.test/api/user/1",
            "category": "WATCH_IDOR_BAC", "method": "GET",
            "result": {"details": {"observed_behavior": "anonymous redirect"},
                       "evidence": []},
        }
        decision = {
            "status": validity.INSUFFICIENT, "coverage_eligible": False,
            "coverage_outcome": "insufficient", "reasons": ["no auth"],
        }
        coverage.record(task, tested=True, outcome="tested", validity=decision)
        self.assertIsNotNone(db.coverage().find_one(
            {"program": self.PROGRAM, "task_id": "T-VALIDITY-COV-1"}))
        self.assertIsNone(coverage.covered(
            self.PROGRAM, self.HOST, "/api/user/{id}", "WATCH_IDOR_BAC"))

        valid = {
            "task_id": "T-VALIDITY-COV-2",
            "program_name": self.PROGRAM, "asset": self.HOST,
            "endpoint": "https://app.zz-validity.test/api/user/1",
            "category": "WATCH_IDOR_BAC", "method": "GET",
            "result": {"details": {"observed_behavior": "authenticated A/B control; no object data"},
                       "evidence": []},
        }
        coverage.record(valid, tested=True, outcome="tested", validity={
            "status": validity.VALID_NEGATIVE, "coverage_eligible": True,
            "coverage_outcome": "tested", "reasons": ["authenticated boundary reached"],
        })
        self.assertIsNotNone(coverage.covered(
            self.PROGRAM, self.HOST, "/api/user/{id}", "WATCH_IDOR_BAC"))


if __name__ == "__main__":
    unittest.main()


class CandidateClaimEvidenceTests(unittest.TestCase):
    """A CANDIDATE claim is an assertion until evidence supports it."""

    def _task(self, paths, category="WATCH_IDOR_BAC"):
        return {"task_id": "T-cand", "program_name": "zz", "asset": "a.test",
                "endpoint": "https://a.test/api/x", "category": category,
                "result": {"evidence": paths, "conclusion": "CANDIDATE"}}

    def test_candidate_without_parseable_exchanges_is_insufficient(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.txt"
            # Retained transcript with no body at all (the c55964 shape).
            path.write_text("GET https://a.test/api/x\nstatus: 200\n")
            result = validity.classify(self._task([str(path)]),
                                       audit={"tested_with_evidence": True},
                                       conclusion="CANDIDATE")
        self.assertEqual(result["status"], validity.INSUFFICIENT)
        self.assertFalse(result["security_behavior_reached"])
        self.assertFalse(result["candidate"])

    def test_candidate_with_two_measured_exchanges_is_credible(self):
        import tempfile
        from pathlib import Path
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
        self.assertEqual(result["status"], validity.CREDIBLE_CANDIDATE
                         if hasattr(validity, "CREDIBLE_CANDIDATE") else validity.CANDIDATE)
        self.assertTrue(result["security_behavior_reached"])
