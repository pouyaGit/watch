"""Authentication without UI identity: Broker-owned deterministic finalization."""
import unittest
from unittest import mock

from bughunt import auth, auth_material, cdp, login, openbot
from tests.authentication_finalization_fixture import (
    Harness, cookie, generic_snapshot, portal_snapshot)


class GenericFinalizationTests(unittest.TestCase):
    def test_no_ui_identity_is_read_or_required(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                return_value=generic_snapshot(h.target, [
                    cookie("session", "synthetic-a", domain=h.target)])) as snapshot:
            result = login.finalize_attempt(h.attempt)
            self.assertTrue(result["ok"], result)
            snapshot.assert_called_once()
            current = h.current()
            self.assertEqual(current["state"], "AUTHENTICATED")
            self.assertEqual(current["identity_source"], "configured_account")
            self.assertEqual(current["authentication_basis"],
                             "configured_account_and_session_material")
            self.assertIsNone(current.get("portal_workflow"))
            session = h.sessions.find_one({"target": h.target, "account": "A"})
            self.assertEqual(session["status"], "active")
            self.assertEqual(session["session_scope"], "origin")
            self.assertTrue(session["native_state_retired"])
            self.assertEqual(h.puts[0][0], auth.session_key(h.target, "A"))
            self.assertEqual(h.retired, [h.target])
            self.assertEqual(len(h.completed), 1)

    def test_finalization_is_idempotent(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                return_value=generic_snapshot(h.target, [
                    cookie("session", "synthetic-a", domain=h.target)])):
            first = login.finalize_attempt(h.attempt)
            second = login.finalize_attempt(h.attempt)
            self.assertTrue(first["ok"])
            self.assertTrue(second["already_committed"])
            self.assertEqual(len(h.puts), 1)
            self.assertEqual(len(h.retired), 1)

    def test_pending_login_page_does_not_fail_or_commit(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                side_effect=RuntimeError("AUTH_FINALIZE_PENDING")):
            result = login.finalize_attempt(h.attempt)
            self.assertFalse(result["ok"])
            self.assertEqual(result["status"], "pending")
            self.assertEqual(h.current()["state"], "OTP_REQUIRED")
            self.assertEqual(h.puts, [])

    def test_credential_rejection_fails_without_commit(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                side_effect=RuntimeError("AUTH_FINALIZE_CREDENTIAL_REJECTED")):
            with mock.patch.object(login, "_finish") as finish:
                result = login.finalize_attempt(h.attempt)
            self.assertEqual(result["status"], "failed")
            finish.assert_called_once_with(
                h.attempt, "LOGIN_FAILED", "AUTH_FINALIZE_CREDENTIAL_REJECTED")
            self.assertEqual(h.puts, [])

    def test_mfa_rejection_fails_without_commit(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                side_effect=RuntimeError("AUTH_FINALIZE_MFA_REJECTED")):
            with mock.patch.object(login, "_finish") as finish:
                result = login.finalize_attempt(h.attempt)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(finish.call_args.args[2], "AUTH_FINALIZE_MFA_REJECTED")
            self.assertEqual(h.puts, [])

    def test_missing_material_is_rejected(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                return_value=generic_snapshot(h.target, [])):
            with self.assertRaisesRegex(login.LoginRefused, "AUTH_MATERIAL_"):
                login.finalize_attempt(h.attempt, force=True)
            self.assertEqual(h.current()["state"], "OTP_REQUIRED")
            self.assertEqual(h.puts, [])

    def test_expired_material_is_rejected(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                return_value=generic_snapshot(h.target, [
                    cookie("session", "synthetic-a", minutes=-5, domain=h.target)])):
            with self.assertRaisesRegex(login.LoginRefused, "AUTH_MATERIAL_EXPIRED"):
                login.finalize_attempt(h.attempt, force=True)
            self.assertEqual(h.puts, [])

    def test_account_and_task_binding_still_required(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                return_value=generic_snapshot(h.target, [
                    cookie("session", "synthetic-a", domain=h.target)])):
            h.task["auth_account"] = "other"
            with self.assertRaisesRegex(login.LoginRefused,
                                        "AUTH_FINALIZE_LOGIN_TASK_MISMATCH"):
                login.finalize_attempt(h.attempt, force=True)
            self.assertEqual(h.puts, [])

    def test_profile_must_match_selected_account(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                return_value=generic_snapshot(h.target, [
                    cookie("session", "synthetic-a", domain=h.target)])):
            h.doc["browser_profile_id"] = "shared-profile"
            h.store.update_one({"attempt_id": h.attempt},
                               {"$set": {"browser_profile_id": "shared-profile"}})
            with self.assertRaisesRegex(login.LoginRefused,
                                        "AUTH_FINALIZE_BROWSER_PROFILE_BINDING_MISMATCH"):
                login.finalize_attempt(h.attempt, force=True)
            self.assertEqual(h.puts, [])

    def test_unauth_public_login_page_is_not_a_session(self):
        with Harness() as h, mock.patch.object(
                cdp, "authenticated_snapshot",
                side_effect=RuntimeError("AUTH_FINALIZE_PENDING")):
            result = login.finalize_attempt(h.attempt)
            self.assertEqual(result["status"], "pending")
            self.assertEqual(h.puts, [])

    def test_watch_loop_finalizes_without_llm_commands(self):
        with Harness() as h, \
             mock.patch.object(login, "expire_stale"), \
             mock.patch.object(login, "_close_finished_attempts"), \
             mock.patch.object(login, "release_stale_locks"), \
             mock.patch.object(login, "recover_stuck"), \
             mock.patch.object(openbot, "active_deliveries", return_value=[]), \
             mock.patch.object(cdp, "pending_takeovers", return_value=[]), \
             mock.patch.object(cdp, "authenticated_snapshot",
                 return_value=generic_snapshot(h.target, [
                     cookie("session", "synthetic-a", domain=h.target)])):
            result = login.watch_once()
            self.assertEqual(result["finalized"][0]["status"], "committed")
            self.assertEqual(h.current()["state"], "AUTHENTICATED")
            self.assertEqual(len(h.puts), 1)

    def test_internal_finalization_error_is_not_credential_failure(self):
        policy = login._failure_policy("AUTH_FINALIZE_PAGE_UNAVAILABLE",
                                       {"failure_count": 1})
        self.assertEqual(policy["code"], "operation_incomplete")
        self.assertFalse(policy["permanent"])
        rejected = login._failure_policy("AUTH_FINALIZE_CREDENTIAL_REJECTED",
                                         {"failure_count": 0})
        self.assertEqual(rejected["code"], "login_failure_backoff")


class PortalFinalizationTests(unittest.TestCase):
    def test_portal_commits_without_ui_identity(self):
        with Harness(portal=True) as h, mock.patch.object(
                cdp, "portal_snapshot",
                return_value=portal_snapshot([
                    cookie(auth_material.DIGICERT_ACCESS, "synthetic-portal",
                           domain=auth_material.DIGICERT_PORTAL)])):
            result = login.finalize_attempt(h.attempt)
            self.assertTrue(result["ok"], result)
            session = h.sessions.find_one({"target": h.target, "account": "A"})
            self.assertTrue(session["portal"])
            self.assertEqual(session["session_scope"], "portal")
            self.assertEqual(session["captured_auth_hosts"], [h.target])
            self.assertEqual(h.current()["portal_workflow"]["phase"], "committed")
            self.assertEqual(h.retired, [h.target])

    def test_portal_missing_access_cookie_rejected(self):
        with Harness(portal=True) as h, mock.patch.object(
                cdp, "portal_snapshot",
                return_value=portal_snapshot([
                    cookie("unrelated_session", "synthetic", domain=h.target)])):
            with self.assertRaisesRegex(login.LoginRefused,
                                        "AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH"):
                login.finalize_attempt(h.attempt, force=True)
            self.assertEqual(h.puts, [])


class ApplicationFinalizationTests(unittest.TestCase):
    def test_application_commits_without_ui_identity(self):
        with Harness(application=True) as h, mock.patch.object(
                cdp, "application_snapshot",
                return_value=portal_snapshot([
                    cookie("one_session", "synthetic-one",
                           domain=auth_material.DIGICERT_APPLICATION)])):
            # portal_snapshot helper returns a portal URL; override the scope.
            snap = portal_snapshot([
                cookie("one_session", "synthetic-one",
                       domain=auth_material.DIGICERT_APPLICATION)])
            snap["scope_url"] = f"https://{auth_material.DIGICERT_APPLICATION}/"
            with mock.patch.object(cdp, "application_snapshot", return_value=snap):
                result = login.finalize_attempt(h.attempt)
            self.assertTrue(result["ok"], result)
            session = h.sessions.find_one({"target": h.target, "account": "A"})
            self.assertEqual(session["session_scope"], "application")
            self.assertEqual(session["captured_auth_hosts"],
                             [auth_material.DIGICERT_ORIGIN,
                              auth_material.DIGICERT_APPLICATION])


if __name__ == "__main__":
    unittest.main()
