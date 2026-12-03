"""Post-login enforcement without UI identity (supersedes the principal-gate suite)."""
import unittest
from unittest import mock

from bughunt import auth, auth_material, broker, cdp, cli, login
from tests.authentication_finalization_fixture import (
    Harness, cookie, portal_snapshot)


class PortalWithoutUIFinalizationTests(unittest.TestCase):
    def test_authenticated_state_needs_no_principal_or_menu(self):
        with Harness(portal=True) as h:
            result = login.update_state(
                h.attempt, "AUTHENTICATED",
                "account selected at start; credential and OTP completed")
            self.assertEqual(result["state"], "AUTHENTICATED")
            self.assertEqual(result["identity_source"], "configured_account")
            self.assertIsNone(result.get("portal_workflow"))

    def test_portal_commit_does_not_require_observation_or_principal(self):
        with Harness(portal=True) as h, mock.patch.object(
                cdp, "portal_snapshot",
                return_value=portal_snapshot([
                    cookie(auth_material.DIGICERT_ACCESS, "synthetic",
                           domain=auth_material.DIGICERT_PORTAL)])):
            h.store.update_one({"attempt_id": h.attempt},
                               {"$set": {"state": "AUTHENTICATED"}})
            result = login.commit(h.attempt)
            self.assertTrue(result["ok"])
            self.assertEqual(result["session_id"],
                             auth.session_key(h.target, h.account))

    def test_portal_principal_route_is_removed(self):
        paths = broker.APP.openapi().get("paths", {})
        self.assertNotIn(
            "/v1/login/attempts/{attempt_id}/portal-principal", paths)
        self.assertIn("/v1/login/attempts/{attempt_id}/finalize", paths)

    def test_portal_principal_cli_command_is_removed(self):
        parser = cli.build_parser() if hasattr(cli, "build_parser") else None
        if parser is None:
            # The module builds its parser inside main(); inspect the source
            # contract instead of instantiating the full CLI.
            import inspect
            source = inspect.getsource(cli)
        else:
            source = parser.format_help()
        self.assertNotIn("portal-principal", source)

    def test_internal_errors_do_not_use_credential_cooldown(self):
        for code in ("AUTH_FINALIZE_PAGE_UNAVAILABLE",
                     "AUTH_FINALIZE_BROWSER_PROFILE_BINDING_MISMATCH",
                     "AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH",
                     "native_state_retirement_unverified"):
            with self.subTest(code=code):
                policy = login._failure_policy(code, {"failure_count": 4})
                self.assertEqual(policy["code"], "operation_incomplete")
                self.assertFalse(policy["permanent"])

    def test_real_credential_rejection_still_backs_off(self):
        policy = login._failure_policy(
            "AUTH_FINALIZE_CREDENTIAL_REJECTED", {"failure_count": 0})
        self.assertEqual(policy["code"], "login_failure_backoff")
        self.assertFalse(policy["permanent"])


if __name__ == "__main__":
    unittest.main()
