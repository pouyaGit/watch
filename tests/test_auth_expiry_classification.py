"""Only explicit session loss may expire a committed session."""
from __future__ import annotations

import unittest

from bughunt import monitor


class AuthExpiryClassificationTests(unittest.TestCase):
    def test_endpoint_or_waf_denial_does_not_expire(self):
        for result in (
            {"active": False, "reason": "unconfirmed", "auth_observation": "unconfirmed"},
            {"active": False, "reason": "target_rejected_or_blocked",
             "auth_observation": "target_rejected_or_blocked", "status": 403},
            {"active": False, "reason": "http_403", "access_class": "TARGET_WAF_BLOCK"},
            {"active": False, "reason": "http_403", "access_class": "ACCESS_DENIED_UNCLASSIFIED"},
        ):
            self.assertFalse(monitor._definitive_expiry(result), result)

    def test_explicit_session_loss_expires(self):
        for result in (
            {"active": False, "reason": "login_redirect: https://x/login"},
            {"active": False, "reason": "session_expired"},
            {"active": False, "reason": "no_cookies_for_host"},
            {"active": False, "reason": "auth_error_401"},
            {"active": False, "access_class": "SESSION_EXPIRED"},
            {"active": False, "auth_observation": "login_redirect"},
        ):
            self.assertTrue(monitor._definitive_expiry(result), result)


if __name__ == "__main__":
    unittest.main()
