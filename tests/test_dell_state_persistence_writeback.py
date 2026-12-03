"""Regression coverage for identity-gated Dell Vault state write-back.

These tests use mocked page/context objects; they never open a browser, make a
network request, access production credentials, or mutate MongoDB.
"""
from __future__ import annotations

import unittest
from unittest import mock

from bughunt import dell_playwright, dell_recovery


PROFILE_URL = "https://www.dell.com/myaccount/en-us/account-settings/profile"
IDENTITY = "example.account@example.test"


class DellStateWritebackTests(unittest.TestCase):
    def setUp(self):
        self.backend = object.__new__(dell_playwright.DellPlaywrightBackend)
        self.account = {
            "target": "www.dell.com",
            "account": "fixture-account",
            "username": IDENTITY,
            "identity_marker": IDENTITY,
        }
        self.context = object()
        self.page = mock.Mock()
        self.page.url = "https://www.dell.com/myaccount/en-us"

    def request(self, *, method="GET", status=200, response_url=PROFILE_URL,
                body=IDENTITY):
        self.page.evaluate.return_value = {
            "status": status,
            "url": response_url,
            "headers": {},
            "body": body,
            "length": len(body),
        }
        with mock.patch.object(
                dell_playwright.DellPlaywrightBackend, "_account",
                return_value=self.account), \
             mock.patch.object(
                self.backend, "_live",
                return_value=(self.context, self.page)), \
             mock.patch.object(
                self.backend, "_persist_identity_verified_state",
                return_value={"state_persist_attempted": True,
                              "state_persisted": True}) as persist:
            result = self.backend._request(
                "www.dell.com", "fixture-account", method, PROFILE_URL, {}, None, 60000)
        return result, persist

    def test_exact_identity_profile_get_allows_writeback(self):
        result, persist = self.request()
        self.assertTrue(result["state_persisted"])
        persist.assert_called_once_with(
            self.account, self.context, identity_verified=True,
            verified_url=PROFILE_URL)

    def test_403_never_writes_state_even_if_body_contains_identity(self):
        result, persist = self.request(status=403)
        self.assertFalse(result["state_persist_attempted"])
        self.assertFalse(result["state_persisted"])
        persist.assert_not_called()

    def test_different_identity_never_writes_state(self):
        result, persist = self.request(body="other.account@example.test")
        self.assertFalse(result["state_persist_attempted"])
        persist.assert_not_called()

    def test_non_get_never_writes_state(self):
        result, persist = self.request(method="POST")
        self.assertFalse(result["state_persist_attempted"])
        persist.assert_not_called()

    def test_cross_origin_response_never_writes_state(self):
        result, persist = self.request(
            response_url="https://login.dell.com/myaccount/en-us/account-settings/profile")
        self.assertFalse(result["state_persist_attempted"])
        persist.assert_not_called()

    def test_writeback_keeps_only_approved_storage_origin(self):
        state = {
            "cookies": [{"name": "fixture", "value": "opaque-test-value"}],
            "origins": [
                {"origin": "https://www.dell.com", "localStorage": []},
                {"origin": "https://login.dell.com", "localStorage": []},
            ],
            dell_recovery.STORAGE_KEY: {
                "https://www.dell.com": {"fixture-key": "fixture-value"},
                "https://login.dell.com": {"other-key": "other-value"},
            },
        }
        with mock.patch.object(dell_recovery, "capture", return_value=state), \
             mock.patch.object(dell_playwright.vault, "put_state") as put:
            result = self.backend._persist_identity_verified_state(
                self.account, self.context, identity_verified=True,
                verified_url=PROFILE_URL)

        self.assertTrue(result["state_persist_attempted"])
        self.assertTrue(result["state_persisted"])
        saved = put.call_args.args[1]
        self.assertEqual(
            [item["origin"] for item in saved["origins"]],
            ["https://www.dell.com"])
        self.assertEqual(
            set(saved[dell_recovery.STORAGE_KEY]),
            {"https://www.dell.com"})

    def test_unverified_identity_cannot_replace_vault_state(self):
        with mock.patch.object(dell_recovery, "capture") as capture, \
             mock.patch.object(dell_playwright.vault, "put_state") as put:
            result = self.backend._persist_identity_verified_state(
                self.account, self.context, identity_verified=False,
                verified_url=PROFILE_URL)
        self.assertFalse(result["state_persist_attempted"])
        capture.assert_not_called()
        put.assert_not_called()


if __name__ == "__main__":
    unittest.main()
