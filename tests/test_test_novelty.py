"""Semantic test novelty: the same experiment must not be re-run by accident.

The concrete failure this pins: `T-20261112-99a5f6` re-ran
`T-20261109-d7bfe0`'s exact quoting probe on the same input.  The evidence
fingerprint appeared to change only because the Target Intel record's incidental
``observed_parameters`` list flipped from ``Kategorie`` to ``Artikel`` between
recrawls — pure bookkeeping, not new evidence.

A strategy identity must therefore be stable against bookkeeping churn and
sensitive to the facts that actually distinguish experiments: endpoint, input,
vulnerability class, principal context and probe tactic.
"""
from __future__ import annotations

import unittest

from bughunt import hypotheses, scoring


def _item(**overrides):
    item = {
        "program_name": "wien", "subdomain": "mein.wien.gv.at",
        "endpoint": "https://mein.wien.gv.at/shop/Start.aspx?Artikel=272281",
        "normalized_path": "/shop/start.aspx", "path": "/shop/Start.aspx",
        "category": "WATCH_INJECTION", "test_parameter": "artikel",
        "test_location": "query", "test_method": "GET",
        "test_behavior": "injection_quote",
        "intel": {"observation_level": "http_verified", "observed_status": 200,
                  "observed_parameters": ["Artikel"]},
    }
    item.update(overrides)
    return item


class StrategyIdentityTests(unittest.TestCase):
    def test_incidental_parameter_list_churn_does_not_change_identity(self):
        first = _item()
        flipped = _item(intel={"observation_level": "http_verified",
                               "observed_status": 200,
                               "observed_parameters": ["Kategorie"]})
        # The evidence fingerprint legitimately differs (the intel record
        # changed), but the experiment did not.
        self.assertNotEqual(hypotheses.evidence_fingerprint(first),
                            hypotheses.evidence_fingerprint(flipped))
        self.assertEqual(hypotheses.strategy_identity(first),
                         hypotheses.strategy_identity(flipped))

    def test_free_text_boundary_label_does_not_change_identity(self):
        bare = _item()
        labelled = _item(metadata={"security_boundary": "anonymous input processing"})
        self.assertEqual(hypotheses.strategy_identity(bare),
                         hypotheses.strategy_identity(labelled))

    def test_different_probe_tactic_is_a_different_experiment(self):
        quote = _item()
        template = _item(test_behavior="injection_template_expression",
                         proposed_safe_test="send one template expression {{7*7}}")
        timing = _item(test_behavior="injection_timing",
                       proposed_safe_test="compare a time-based delay")
        ids = {hypotheses.strategy_identity(row) for row in (quote, template, timing)}
        self.assertEqual(len(ids), 3)

    def test_different_vulnerability_class_is_a_different_experiment(self):
        injection = _item()
        xss = _item(category="WATCH_XSS", test_behavior="xss_reflection")
        ssrf = _item(category="WATCH_SSRF", test_behavior="ssrf_redirect_control")
        ids = {hypotheses.strategy_identity(row) for row in (injection, xss, ssrf)}
        self.assertEqual(len(ids), 3)

    def test_different_principal_is_a_different_experiment(self):
        anon = _item()
        authed = _item(auth_account="alice")
        other = _item(auth_account="bob")
        ids = {hypotheses.strategy_identity(row) for row in (anon, authed, other)}
        self.assertEqual(len(ids), 3)

    def test_different_input_or_endpoint_is_a_different_experiment(self):
        base = _item()
        other_param = _item(test_parameter="kategorie")
        other_path = _item(endpoint="https://mein.wien.gv.at/other.aspx",
                           normalized_path="/other.aspx")
        ids = {hypotheses.strategy_identity(row) for row in
               (base, other_param, other_path)}
        self.assertEqual(len(ids), 3)


class StrategyDedupTests(unittest.TestCase):
    def _prior(self, **overrides):
        row = {
            "task_id": "T-OLD", "status": "completed", "tested": True,
            "coverage_eligible": False, "conclusion": "INCONCLUSIVE",
            "parameter": "artikel", "parameters": ["artikel"],
            "behavior": "injection_quote", "method": "GET", "location": "query",
            "category": "WATCH_INJECTION",
            "validity_status": "INCONCLUSIVE",
            "evidence_fingerprint": "fp-old",
        }
        row.update(overrides)
        return row

    def test_repeat_of_a_concluded_experiment_is_blocked(self):
        prior = [self._prior()]
        # Identical experiment and identical fingerprint => no material change.
        with unittest.mock.patch("bughunt.hypotheses.evidence_fingerprint",
                                 return_value="fp-old"):
            decision = scoring.execution_dedup_decision(prior, _item())
        self.assertTrue(decision["blocked_automatic"])
        self.assertEqual(decision["reason"], "strategy_already_executed")
        self.assertEqual(decision["strategy_task_ids"], ["T-OLD"])

    def test_bookkeeping_churn_alone_does_not_reopen_the_experiment(self):
        prior = [self._prior()]
        with unittest.mock.patch("bughunt.hypotheses.evidence_fingerprint",
                                 return_value="fp-new-bookkeeping"):
            decision = scoring.execution_dedup_decision(prior, _item())
        # A changed fingerprint used to be treated as "new evidence" and
        # re-released the identical probe.  The strategy check now wins.
        self.assertTrue(decision["blocked_automatic"])
        self.assertEqual(decision["reason"], "strategy_already_executed")

    def test_genuinely_new_tactic_on_the_same_input_is_allowed(self):
        prior = [self._prior()]
        template = _item(test_behavior="injection_template_expression",
                         proposed_safe_test="send one template expression")
        decision = scoring.execution_dedup_decision(prior, template)
        self.assertFalse(decision["blocked_automatic"])

    def test_new_vulnerability_class_on_the_same_endpoint_is_allowed(self):
        prior = [self._prior()]
        xss = _item(category="WATCH_XSS", test_behavior="xss_reflection")
        decision = scoring.execution_dedup_decision(prior, xss)
        self.assertFalse(decision["blocked_automatic"])

    def test_attempt_cap_is_per_experiment_not_per_endpoint(self):
        # Two inconclusive attempts at *different* strategies must not add up
        # to a blocked surface for a third, genuinely different strategy.
        prior = [
            self._prior(task_id="T-Q1"),
            self._prior(task_id="T-Q2", behavior="injection_quote"),
        ]
        timing = _item(test_behavior="injection_timing",
                       proposed_safe_test="time-based delay comparison")
        decision = scoring.execution_dedup_decision(prior, timing)
        self.assertFalse(decision["blocked_automatic"])

    def test_legacy_row_with_empty_behavior_still_matches(self):
        # Older tasks stored no ``test_behavior``; coverage.behavior_key
        # recovers the class from the result contract.
        prior = [self._prior(task_id="T-LEGACY", behavior="injection_quote",
                             parameters=["artikel"])]
        with unittest.mock.patch("bughunt.hypotheses.evidence_fingerprint",
                                 return_value="fp-old"):
            decision = scoring.execution_dedup_decision(prior, _item())
        self.assertTrue(decision["blocked_automatic"])


class ExperimentContractTests(unittest.TestCase):
    def test_contract_names_all_six_questions(self):
        text = scoring.experiment_contract(_item())
        for marker in ("SECURITY PROPERTY", "BASELINE", "VARIATION",
                       "VIOLATION SIGNAL", "BOUNDED NEGATIVE", "INCONCLUSIVE"):
            self.assertIn(marker, text)

    def test_contract_separates_control_from_discriminator(self):
        text = scoring.experiment_contract(_item())
        self.assertIn("CONTROL, not the vulnerability discriminator", text)
        self.assertIn("do not send it", text)

    def test_boundary_categories_get_boundary_wording(self):
        text = scoring.experiment_contract(
            _item(category="WATCH_IDOR_BAC", security_boundary="tenant boundary"))
        self.assertIn("tenant boundary", text)
        self.assertIn("never a negative", text)
        self.assertIn("shared-account", text)

    def test_brief_includes_the_contract_for_security_roles(self):
        item = _item(params=["Artikel"], body_params=[], tech=[], evidence=[],
                     priority_components={})
        brief = scoring.build_brief(item)
        self.assertIn("SECURITY EXPERIMENT CONTRACT", brief)


import unittest.mock  # noqa: E402  (used by StrategyDedupTests)

if __name__ == "__main__":
    unittest.main()


class EvidenceArtifactRecoveryTests(unittest.TestCase):
    """A task that retained its baseline/control must not lose them.

    T-20261112-cf9d25 and T-20261112-99a5f6 each passed one artifact to
    --evidence while the counterpart exchanges were written to the same
    evidence directory.  Validity then reported "no measured processing
    control" for tests that had in fact measured one.
    """

    def test_json_string_test_coverage_is_parsed(self):
        from bughunt import evidence
        entries = evidence._coverage_entries({
            "test_coverage": '{"tests": [{"parameter": "q", "evidence": ["/a"]}]}'
                             ' 3 requests. trailing prose'})
        self.assertEqual(entries, [{"parameter": "q", "evidence": ["/a"]}])

    def test_structured_test_coverage_still_works(self):
        from bughunt import evidence
        entries = evidence._coverage_entries({
            "test_coverage": {"tests": [{"parameter": "q", "evidence": ["/b"]}]}})
        self.assertEqual(entries, [{"parameter": "q", "evidence": ["/b"]}])

    def test_unparseable_coverage_is_not_guessed(self):
        from bughunt import evidence
        self.assertEqual(evidence._coverage_entries({"test_coverage": "n/a"}), [])
        self.assertEqual(evidence._coverage_entries({}), [])

    def test_declared_paths_are_always_included(self):
        from bughunt import evidence
        task = {"task_id": "T-nonprobe-x",
                "result": {"evidence": ["/only.txt"], "details": {}}}
        paths = evidence.evidence_paths(task)
        self.assertIn("/only.txt", paths)


class CertificateResultParsingTests(unittest.TestCase):
    """``Label = value`` certificate tables and vendor-name false positives.

    The DigiCert /api/check-host.php result uses ``Common Name = example.com``
    (equals sign) and a ``Valid from A to B`` cell, and its body legitimately
    contains the word "cloudflare" as an HTTP server header.  All three forms
    previously prevented a genuine server-side DNS/TLS result from being
    recognised as input processing.
    """

    BODY = (
        '<h2 class="ok">DNS resolves example.com to 172.66.147.243</h2>'
        '<p>HTTP Server Header: cloudflare</p>'
        '<div id="CertDetails"><p>Common Name = example.com</p>'
        '<p>Issuer = Cloudflare TLS Issuing ECC CA 3</p>'
        '<p>Valid from 26/Sep/2026 to 25/Dec/2026</p></div>')

    def test_equals_separated_certificate_table_is_recognised(self):
        from bughunt import intel
        self.assertTrue(intel._html_certificate_processing('example.com', self.BODY))

    def test_a_different_host_does_not_match_the_certificate(self):
        from bughunt import intel
        self.assertFalse(intel._html_certificate_processing('example.org', self.BODY))

    def test_vendor_name_as_server_header_is_not_a_waf_block(self):
        from bughunt import intel
        self.assertIsNone(intel._WAF_BODY.search(self.BODY))
        self.assertTrue(intel._network_processing('example.com', self.BODY))

    def test_real_block_phrases_still_match(self):
        from bughunt import intel
        for body in ("Request blocked", "Access Denied", "Incapsula incident ID",
                     "cf-chl- challenge"):
            with self.subTest(body=body):
                self.assertIsNotNone(intel._WAF_BODY.search(body))
