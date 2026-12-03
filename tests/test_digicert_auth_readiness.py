"""Offline readiness tests. All sessions, credentials, HTTP and writes are fake."""
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bughunt import auth, broker, config, db, interactive, login, readiness, vault


CANARY = "WATCH_SYNTHETIC_SECRET_20261108_AAAAAA"
NEW_CANARY = "WATCH_SYNTHETIC_SECRET_20261108_BBBBBB"
ORIGIN = "accounts.example.test"
STATE = {"cookies": [{"name": "sid", "value": CANARY, "domain": ORIGIN, "path": "/"}],
         "origins": []}


class RedactionTests(unittest.TestCase):
    def test_json_secrets_are_removed_and_security_oracles_survive(self):
        raw = json.dumps({"access_token": CANARY, "password": CANARY, "otp": CANARY,
                          "cookies": [{"name": "sid", "value": CANARY}],
                          "result": {"refreshToken": CANARY}, "order_id": "123456",
                          "code": "user_not_valid", "credential_validity": "unknown"})
        safe = config.redact(raw)
        self.assertNotIn(CANARY, safe)
        parsed = json.loads(safe)
        self.assertEqual(parsed["order_id"], "123456")
        self.assertEqual(parsed["code"], "user_not_valid")
        self.assertEqual(parsed["credential_validity"], "unknown")

    def test_urls_keep_resource_parameters_but_hide_auth_parameters(self):
        for field in ("session_id", "access_token", "code", "%61ccess_token"):
            url = f"https://app.example.test/callback?{field}={CANARY}&order_id=123456"
            safe = config.redact(url)
            self.assertNotIn(CANARY, safe)
            self.assertIn("order_id=123456", safe)
        self.assertNotIn(CANARY, config.redact("https://x.test/#id_token=" + CANARY))

    def test_quoted_log_fields_and_labelled_codes_are_removed(self):
        for text in ('message {"access_token":"' + CANARY + '"}',
                     "verification code is 482913", "OTP is 482913"):
            safe = config.redact(text)
            self.assertNotIn(CANARY, safe)
            self.assertNotIn("482913", safe)
        self.assertEqual(json.loads(config.redact('{"code":"482913"}'))["code"], "<redacted>")

    def test_auth_headers_and_location_query_are_removed(self):
        headers = broker._redact_headers({
            "Set-Cookie": "sid=" + CANARY, "Cookie": "sid=" + CANARY,
            "Authorization": "Bearer " + CANARY, "X-API-Key": CANARY,
            "X-Session-Token": CANARY, "Location": "https://x.test/?code=" + CANARY,
            "content-type": "application/json"})
        self.assertNotIn(CANARY, json.dumps(headers))
        self.assertEqual(headers["content-type"], "application/json")

    def test_unlabelled_cookie_and_storage_token_echoes_are_removed(self):
        refreshed = {"cookies": [{"value": NEW_CANARY}], "origins": [{
            "localStorage": [{"name": "accessToken", "value": "SYNTHETIC_LOCAL_TOKEN"}]}]}
        safe = broker._redact_session_material(
            CANARY + " " + NEW_CANARY + " SYNTHETIC_LOCAL_TOKEN", STATE, refreshed)
        for value in (CANARY, NEW_CANARY, "SYNTHETIC_LOCAL_TOKEN"):
            self.assertNotIn(value, safe)

    def test_deep_structures_fail_closed(self):
        safe = config.redact("[" * 1500 + '"' + CANARY + '"' + "]" * 1500)
        self.assertNotIn(CANARY, safe)

    def test_synthetic_session_is_encrypted_with_a_throwaway_key(self):
        from cryptography.fernet import Fernet
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.object(vault, "VAULT", Path(directory)), \
             mock.patch.object(vault, "_key", return_value=Fernet.generate_key()):
            vault.put_state("local-readiness-fixture", STATE)
            path = next(Path(directory).glob("*.enc"))
            self.assertNotIn(CANARY.encode(), path.read_bytes())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(vault.get_state("local-readiness-fixture"), STATE)

    def test_short_cookie_echoes_are_hidden_without_breaking_json_or_resource_ids(self):
        state = {"cookies": [{"name": "sid", "value": "4829"}]}
        safe = broker._redact_session_material(
            json.dumps({"echo": 4829, "string_echo": "4829", "order_id": "123456"}), state)
        parsed = json.loads(safe)
        self.assertEqual(parsed["echo"], "<redacted>")
        self.assertEqual(parsed["string_echo"], "<redacted>")
        self.assertEqual(parsed["order_id"], "123456")

    def test_unbound_request_cannot_load_a_secret_or_create_transport(self):
        with mock.patch.object(broker.vault,'get_state') as read, \
             mock.patch.object(broker,'_request_context') as transport:
            with self.assertRaises(broker.HTTPException) as error:
                broker.authenticated_request(broker.RequestIn(
                    target=ORIGIN,account='alice',url='https://'+ORIGIN+'/api/orders'))
            self.assertEqual(error.exception.detail,'task_agent_and_delivery_required')
            read.assert_not_called()
            transport.assert_not_called()

    def test_authenticated_browser_is_closed_before_loading_state(self):
        with mock.patch.object(broker.vault,'get_state') as read, \
             mock.patch.object(broker.cdp,'browser_surface') as render:
            with self.assertRaises(broker.HTTPException) as error:
                broker.browser_render(broker.BrowserIn(target=ORIGIN,account='alice',url='https://'+ORIGIN+'/'))
            self.assertIn('authenticated_browser_not_task_metered',error.exception.detail)
            read.assert_not_called()
            render.assert_not_called()


class AdmissionAndHandoffTests(unittest.TestCase):
    def test_exact_owner_command_is_accepted_and_preparation_is_not(self):
        self.assertTrue(interactive.explicit_login(
            "/login accounts.digicert.com pouyabehnia", "accounts.digicert.com", "pouyabehnia"))
        for text in ("Prepare DigiCert auth readiness", "Do not login to accounts.digicert.com",
                     "Example: /login accounts.digicert.com pouyabehnia"):
            self.assertFalse(interactive.explicit_login(text, "accounts.digicert.com", "pouyabehnia"))

    def test_generic_lock_is_visible_in_status(self):
        lock = {"state": "BLOCKED", "permanent": True, "lock_code": "repeated_login_failure",
                "failure_count": 2, "last_reason": "browser-tool discovery failed"}
        with mock.patch.object(interactive.auth, "resolve_identity", return_value={
                "origin": ORIGIN, "account": "alice", "doc": {}}), \
             mock.patch.object(interactive.db, "auth_sessions") as sessions, \
             mock.patch.object(interactive.db, "auth_login_locks") as locks, \
             mock.patch.object(interactive.db, "db") as database, \
             mock.patch.object(interactive.auth, "session_active", return_value=False), \
             mock.patch.object(login, "_quota_snapshot", return_value={}):
            sessions.return_value.find_one.return_value = {}
            locks.return_value.find_one.return_value = lock
            database.return_value.__getitem__.return_value.find.return_value = []
            result = interactive.account_status(ORIGIN, "alice")
        self.assertEqual(result["lock"]["lock_code"], "repeated_login_failure")
        self.assertEqual(result["lock"]["failure_count"], 2)
        self.assertIs(result["lock"]["permanent"], True)

    def test_existing_reset_is_generic_and_does_not_start_login(self):
        collection = mock.Mock()
        collection.find_one.return_value = {"active_attempt_id": None, "permanent": True}
        with mock.patch.object(login.db, "auth_login_locks", return_value=collection), \
             mock.patch.object(login, "start") as start, \
             mock.patch.object(login.vault, "get") as secret, \
             mock.patch.object(login.vault, "get_state") as cookies:
            result = login.reset_lock(ORIGIN, "alice", "explicit owner-reviewed operational reset")
        self.assertEqual(result["state"], "READY")
        self.assertEqual(collection.update_one.call_args.args[0], {"target": ORIGIN, "account": "alice"})
        start.assert_not_called()
        secret.assert_not_called()
        cookies.assert_not_called()

    def test_reset_refuses_a_live_attempt(self):
        collection = mock.Mock()
        collection.find_one.return_value = {"active_attempt_id": "LA-FAKE"}
        with mock.patch.object(login.db, "auth_login_locks", return_value=collection), \
             mock.patch.object(login, "get", return_value={"state": "PASSWORD_REQUIRED"}):
            with self.assertRaises(login.LoginRefused):
                login.reset_lock(ORIGIN, "alice", "must refuse")
        collection.update_one.assert_not_called()

    def test_broker_lock_reset_requires_owner_admin_not_agent_access(self):
        with mock.patch.object(broker, "_is_admin", return_value=False), \
             mock.patch.object(login, "reset_lock") as reset:
            with self.assertRaises(broker.HTTPException) as raised:
                broker.playwright_reset_lock(ORIGIN, "alice", broker.AbortIn(reason="test"),
                                             authorization="Bearer synthetic-agent-token")
        self.assertEqual(raised.exception.status_code, 403)
        reset.assert_not_called()

    def test_owner_admin_reset_route_keeps_generic_origin(self):
        with mock.patch.object(broker, "_is_admin", return_value=True), \
             mock.patch.object(login, "reset_lock", return_value={"state": "READY"}) as reset:
            result = broker.playwright_reset_lock(
                ORIGIN, "alice", broker.AbortIn(reason="reviewed operational failure"),
                authorization="Bearer synthetic-admin-token")
        self.assertEqual(result["state"], "READY")
        reset.assert_called_once_with(ORIGIN, "alice", "reviewed operational failure")

    def commit(self, page_text, *, retirement_error=None):
        attempt = {"attempt_id": "LA-FAKE", "task_id": "T-FAKE", "state": "AUTHENTICATED",
                   "target": ORIGIN, "origin": ORIGIN, "account": "alice", "backend": "openbot",
                   "login_url": "https://" + ORIGIN + "/", "identity_marker": "alice@example.test"}
        sessions = mock.Mock()
        self.session_collection = sessions
        sessions.find_one.return_value = None
        requests = mock.Mock()
        requests.find.return_value = []
        with mock.patch.object(login, "get", return_value=attempt), \
             mock.patch.object(login, "_account", return_value={"ttl_hours": 12}), \
             mock.patch.object(login.db, "auth_sessions", return_value=sessions), \
             mock.patch.object(login.db, "auth_requests", return_value=requests), \
             mock.patch.object(login.db, "db", return_value={"login_attempts": mock.Mock()}), \
             mock.patch.object(login.vault, "put_state") as put, \
             mock.patch.object(login.tasks, "resume_after_auth", return_value=1) as resume, \
             mock.patch.object(login, "_release_account"), \
             mock.patch.object(login, "_finalize_binding",
                               return_value=({"ttl_hours": 12}, {})), \
             mock.patch.object(login, "promote_next"), \
             mock.patch.object(login.cdp, "close_tabs_for_host"), \
             mock.patch.object(login.cdp, 'retire_authenticated_origin', side_effect=retirement_error):
            result = login.commit("LA-FAKE", storage_state=STATE, page_text=page_text)
            put.assert_called_once_with(auth.session_key(ORIGIN, "alice"), STATE)
            resume.assert_called_once_with(ORIGIN, "alice")
            self.assertEqual(sessions.update_one.call_args.args[0], {"target": ORIGIN, "account": "alice"})
            return result

    def test_approved_success_commits_only_state_to_vault_and_metadata_to_result(self):
        result = self.commit("Signed in as alice@example.test")
        self.assertTrue(result["ok"])
        self.assertNotIn(CANARY, json.dumps(result, default=str))

    def test_ui_identity_text_is_not_required_or_compared(self):
        result = self.commit("Signed in as bob@example.test")
        self.assertTrue(result["ok"])

    def test_account_cookie_is_not_copied_to_a_sibling_host(self):
        self.assertEqual(auth.cookies_for_host(STATE, ORIGIN), ["sid"])
        self.assertEqual(auth.cookies_for_host(STATE, "demo.example.test"), [])

    def test_expired_session_blocks_before_vault_or_http_access(self):
        with mock.patch.object(broker.auth, "resolve_identity", return_value={
                "origin": ORIGIN, "account": "alice", "program": "digicert", "doc": {}}), \
             mock.patch.object(broker.auth, "host_in_program_scope", return_value=True), \
             mock.patch.object(broker, "_account", return_value={}), \
             mock.patch.object(broker, "_session", return_value={"status": "expired"}), \
             mock.patch.object(broker.vault, "get_state") as read, \
             mock.patch.object(broker, "_request_context") as http:
            result = broker._verify_host_session(broker.VerifyHostIn(
                host="demo.example.test", account="alice", program="digicert"))
        self.assertFalse(result["usable"])
        read.assert_not_called()
        http.assert_not_called()

    def test_one_fresh_generic_principal_does_not_require_a_second_account(self):
        session = {"status": "active", "expires_at": db.utcnow() + timedelta(hours=1)}
        with mock.patch.object(readiness.auth, "program_contexts", return_value=[{
                "origin": ORIGIN, "accounts": [{"account": "alice"}]}]), \
             mock.patch.object(readiness, "_session_doc", return_value=session), \
             mock.patch.object(readiness.auth, "session_active", return_value=True):
            result = readiness.session_snapshot("digicert")
        self.assertEqual(result["state"], "SINGLE_PRINCIPAL_READY")
        self.assertFalse(result["two_principals_ready"])


if __name__ == "__main__":
    unittest.main()
