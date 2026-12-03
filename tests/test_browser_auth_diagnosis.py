from __future__ import annotations

import unittest

from bughunt import browser_capture


class BrowserAuthDiagnosisTests(unittest.TestCase):
    def test_xhr_auth_denial_does_not_stop_capture(self):
        self.assertFalse(browser_capture._blocking_diagnosis(
            {"kind": "AUTH_DENIED", "stop": True}, "xhr"))
        self.assertFalse(browser_capture._blocking_diagnosis(
            {"kind": "AUTH_DENIED", "stop": True}, "fetch"))

    def test_waf_and_rate_limit_still_stop(self):
        self.assertTrue(browser_capture._blocking_diagnosis(
            {"kind": "BLOCKED_WAF", "stop": True}, "xhr"))
        self.assertTrue(browser_capture._blocking_diagnosis(
            {"kind": "RATE_LIMITED", "stop": True}, "document"))

    def test_document_auth_denial_still_stops(self):
        self.assertTrue(browser_capture._blocking_diagnosis(
            {"kind": "AUTH_DENIED", "stop": True}, "document"))


if __name__ == "__main__":
    unittest.main()
