"""No browser launches, login attempts, credentials, OTP or network calls."""
import json
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from bughunt import dell_identity as identity, dell_playwright, login

EXPECTED = "pouya.totti@gmail.com"
ATTEMPT = "LA-unit-profile"


class Items:
    def __init__(self, values=()): self.values = list(values)
    def count(self): return len(self.values)
    def nth(self, i): return self.values[i]
    @property
    def first(self): return self.values[0]


class Page:
    def __init__(self, email=EXPECTED, api=None):
        self.url = "https://www.dell.com/myaccount/en-us/overview"
        self.main_frame = object()
        self.email = email
        self.api = api
        self.index = 0
        self.clicks = []
        self.handler = None
        self.listener = None
        self.routes = []
    def is_closed(self): return False
    def route(self, pattern, handler): self.handler = handler
    def unroute(self, pattern, handler): self.handler = None
    def on(self, event, listener):
        if event == "requestfinished": self.listener = listener
    def remove_listener(self, event, listener):
        if event == "requestfinished": self.listener = None
    def wait_for_timeout(self, milliseconds): pass
    def wait_for_load_state(self, *args, **kwargs): pass
    def goto(self, url, **kwargs):
        self.clicks.append(identity.STEPS[self.index])
        self.url = url
        self.index += 1
        if self.api and self.index == 3:
            response = SimpleNamespace(request=SimpleNamespace(method="GET"), status=200,
                url="https://www.dell.com/myaccount/api/profile?token=SECRET_TOKEN",
                headers={"content-type": "application/json"}, body=lambda: json.dumps(self.api).encode())
            self.listener(SimpleNamespace(response=lambda:response))
        return SimpleNamespace(status=200)
    def get_by_role(self, role, name):
        if role == "heading":
            return Items([SimpleNamespace(wait_for=lambda **kwargs:None)] if self.index >= 2 else [])
        if role != "link" or self.index == 3 or not name.fullmatch(identity.STEPS[self.index]):
            return Items()
        page = self
        paths = ["accountsettings", "profilesettings", "editprofile"]
        class Link:
            def is_visible(self): return True
            def get_attribute(self, key, **kwargs):
                return f"/myaccount/en-us/{paths[page.index]}" if key == "href" else None
            def click(self, **kwargs):
                page.clicks.append(identity.STEPS[page.index])
                next_url = "https://www.dell.com" + self.get_attribute("href")
                request = SimpleNamespace(method="GET", url=next_url, frame=page.main_frame,
                                          is_navigation_request=lambda: True)
                route = mock.Mock()
                page.handler(route, request)
                assert not route.abort.called
                page.routes.append(route)
                page.url = next_url
                page.index += 1
                if page.api and page.index == 3:
                    response = SimpleNamespace(request=SimpleNamespace(method="GET"), status=200,
                        url="https://www.dell.com/myaccount/api/profile?token=SECRET_TOKEN",
                        headers={"content-type": "application/json"},
                        body=lambda: json.dumps(page.api).encode())
                    page.listener(SimpleNamespace(response=lambda:response))
        return Items([Link()])
    def locator(self, selector):
        if self.index != 3 or self.email is None:
            return Items()
        return Items([SimpleNamespace(is_visible=lambda: True, input_value=lambda **kwargs: self.email)])


class ProfileIdentityTests(unittest.TestCase):
    def proof(self):
        return {"attempt_id": ATTEMPT, "status": "verified", "observed_email": EXPECTED,
                "method": "profile_email_field", "url": "https://www.dell.com/myaccount/en-us/editprofile",
                "verified_at": datetime.now(timezone.utc).isoformat()}

    def test_exact_full_email_is_verified(self):
        self.assertEqual(identity.verdict(EXPECTED, [EXPECTED], authenticated=True), "verified")

    def test_different_email_is_rejected(self):
        self.assertEqual(identity.verdict(EXPECTED, ["other@example.com"], authenticated=True), "mismatch")

    def test_substring_email_and_alias_are_rejected(self):
        for email in [EXPECTED + ".evil.com", "pouya.totti+alias@gmail.com"]:
            self.assertEqual(identity.verdict(EXPECTED, [email], authenticated=True), "mismatch")

    def test_only_first_name_is_unconfirmed(self):
        self.assertEqual(identity.verdict(EXPECTED, ["pouya"], authenticated=True), "unconfirmed")

    def test_overview_http_200_is_not_proof(self):
        proof = {"status": 200, "url": "https://www.dell.com/myaccount/en-us/overview",
                 "authenticated_hint": True, "cookie_count": 60, "name": "pouya"}
        self.assertFalse(identity.valid_proof(proof, EXPECTED, ATTEMPT))

    def test_expired_session_is_unconfirmed(self):
        self.assertEqual(identity.verdict(EXPECTED, [EXPECTED], authenticated=True, expired=True), "unconfirmed")

    def test_login_form_email_cannot_be_used_as_identity(self):
        page = Page()
        result = identity.inspect_profile(page, EXPECTED, ATTEMPT, lambda: {"stage": "email_required"})
        self.assertEqual(result["status"], "session_not_authenticated")
        self.assertEqual(page.clicks, [])

    def test_missing_context_has_specific_error(self):
        result=identity.inspect_profile(None, EXPECTED, ATTEMPT, lambda: {})
        self.assertEqual(result["status"], "context_lost")
        self.assertEqual(result["reason"], "existing_browser_context_not_alive")

    def test_navigation_uses_existing_page_and_never_edits_fields(self):
        page = Page()
        result = identity.inspect_profile(page, EXPECTED, ATTEMPT, lambda: {"stage": "authenticated"})
        self.assertEqual(result["status"], "verified")
        self.assertEqual(page.clicks, list(identity.STEPS))
        self.assertEqual(result["observed_email"], EXPECTED)
        self.assertIsNone(page.handler)
        self.assertIsNone(page.listener)

    def test_profile_field_mismatch_is_not_verified(self):
        page = Page(email="other@example.com")
        result = identity.inspect_profile(page, EXPECTED, ATTEMPT, lambda: {"stage": "authenticated"})
        self.assertEqual(result["status"], "mismatch")

    def test_only_observed_profile_api_is_accepted_and_secrets_are_omitted(self):
        page = Page(email=None, api={"profile": {"email": EXPECTED},
                                   "Cookie": "SECRET_COOKIE", "otp": "SECRET_OTP",
                                   "password": "SECRET_PASSWORD", "token": "SECRET_TOKEN"})
        result = identity.inspect_profile(page, EXPECTED, ATTEMPT, lambda: {"stage": "authenticated"})
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["method"], "observed_profile_api")
        self.assertNotIn("SECRET_", json.dumps(result))

    def test_no_email_means_unconfirmed(self):
        result = identity.inspect_profile(Page(email=None), EXPECTED, ATTEMPT, lambda: {"stage": "authenticated"})
        self.assertEqual(result["status"], "unconfirmed")

    def test_profile_navigation_aborts_post_and_omits_secret_parameters(self):
        class GuardedPage(Page):
            def route(self, pattern, handler):
                super().route(pattern, handler)
                route = mock.Mock()
                request = SimpleNamespace(method="POST", url="https://www.dell.com/myaccount/api/profile?token=SECRET_TOKEN",
                                          frame=self.main_frame, is_navigation_request=lambda: False)
                handler(route, request)
                self.post_blocked = route.abort.called and not route.fallback.called
        page = GuardedPage()
        result = identity.inspect_profile(page, EXPECTED, ATTEMPT, lambda: {"stage": "authenticated"})
        self.assertTrue(page.post_blocked)
        self.assertNotIn("SECRET_TOKEN", json.dumps(result))

    def test_navigation_cannot_escape_account_pages(self):
        for url in ["https://evil.example/profile", "https://www.dell.com/myaccount/en-us/logout",
                    "https://www.dell.com/myaccount/en-us/save", "https://www.dell.com/di/login",
                    "http://www.dell.com/myaccount/en-us/profile", "https://www.dell.com:9443/myaccount/en-us/profile"]:
            self.assertFalse(identity.navigation_allowed(url), url)

    def test_evidence_url_removes_userinfo_query_and_fragment(self):
        self.assertEqual(identity.safe_url("https://user:SECRET_PASSWORD@www.dell.com/myaccount/profile?token=SECRET_TOKEN#OTP"),
                         "https://www.dell.com/myaccount/profile")

    def test_proof_is_bound_to_account_and_attempt(self):
        proof = self.proof()
        self.assertTrue(identity.valid_proof(proof, EXPECTED, ATTEMPT, fresh=True))
        self.assertFalse(identity.valid_proof(proof, "other@example.com", ATTEMPT))
        self.assertFalse(identity.valid_proof(proof, EXPECTED, "LA-other"))

    def test_stale_proof_does_not_allow_commit(self):
        proof = self.proof()
        proof["verified_at"] = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()
        self.assertFalse(identity.valid_proof(proof, EXPECTED, ATTEMPT, fresh=True))

    def commit_fixture(self, proof=None):
        attempt = {"attempt_id": ATTEMPT, "task_id": "T-unit", "target": "www.dell.com",
                   "account": "totti", "backend": "playwright_dell", "state": "AUTHENTICATED",
                   "login_url": "https://www.dell.com/myaccount/en-us", "identity_marker": EXPECTED,
                   "identity_evidence": "identity=" + EXPECTED,
                   "identity_verification": proof or {},
                   "expires_at": datetime.now(timezone.utc) + timedelta(minutes=15)}
        return attempt

    def test_verify_unsuccessful_prevents_commit_even_with_expected_email_in_text(self):
        attempt = self.commit_fixture()
        with mock.patch.object(login, "get", return_value=attempt), \
             mock.patch.object(login, "_account", return_value={"username": EXPECTED}), \
             mock.patch.object(login.db, "auth_sessions", return_value=mock.Mock(find_one=lambda q: None)), \
             mock.patch.object(login.vault, "put_state") as write:
            with self.assertRaisesRegex(login.LoginRefused, "strong account-profile proof"):
                login.commit(ATTEMPT, storage_state={"cookies": [{"name": "cookie"}]}, page_text=EXPECTED)
            write.assert_not_called()

    def test_verify_success_allows_commit_and_releases_only_own_lock(self):
        attempt = self.commit_fixture(self.proof())
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(login, "get", return_value=attempt))
            stack.enter_context(mock.patch.object(login, "_account", return_value={"username": EXPECTED, "allowed_hosts": ["www.dell.com"]}))
            sessions = stack.enter_context(mock.patch.object(login.db, "auth_sessions"))
            sessions.return_value.find_one.return_value = None
            stack.enter_context(mock.patch.object(login.db, "auth_requests", return_value=mock.Mock(find=lambda q: [])))
            stack.enter_context(mock.patch.object(login.db, "db", return_value={"login_attempts": mock.Mock()}))
            stack.enter_context(mock.patch.object(login.db, "event"))
            write = stack.enter_context(mock.patch.object(login.vault, "put_state"))
            stack.enter_context(mock.patch.object(login.tasks, "resume_after_auth", return_value=0))
            release = stack.enter_context(mock.patch.object(login, "_release_account"))
            stack.enter_context(mock.patch.object(login.threading, "Thread"))
            result = login.commit(ATTEMPT, storage_state={"cookies": [{"name": "fake", "value": "SECRET_COOKIE"}]},
                                  source="playwright_dell")
            self.assertTrue(result["ok"])
            write.assert_called_once()
            release.assert_called_once_with(attempt, "session committed", authenticated=True)
            self.assertEqual(sessions.return_value.update_one.call_args.args[0], {"target": "www.dell.com", "account": "totti"})

    def test_repeated_commit_is_idempotent_without_vault_write(self):
        attempt = self.commit_fixture(self.proof())
        attempt["session"] = {"session_id": "existing"}
        session = {"session_id": "existing", "expires_at": "unchanged"}
        with mock.patch.object(login, "get", return_value=attempt), \
             mock.patch.object(login.db, "auth_sessions", return_value=mock.Mock(find_one=lambda q: session)), \
             mock.patch.object(login.auth, "session_active", return_value=True), \
             mock.patch.object(login.vault, "put_state") as write:
            self.assertTrue(login.commit(ATTEMPT)["already_committed"])
            write.assert_not_called()

    def test_missing_live_context_does_not_launch_abort_or_submit(self):
        backend = dell_playwright.DellPlaywrightBackend()
        attempt = self.commit_fixture()
        attempt["state"] = "IDENTITY_UNCONFIRMED"
        with mock.patch.object(backend, "_account", return_value={"username": EXPECTED}), \
             mock.patch.object(login, "get", return_value=attempt), \
             mock.patch.object(backend, "_inspect_current", return_value={"context_alive": False}), \
             mock.patch.object(backend, "_launch") as launch, \
             mock.patch.object(login, "_finish") as abort:
            result = backend._verify_and_commit("www.dell.com", "totti", ATTEMPT)
            self.assertEqual(result["error"], "existing_browser_context_not_alive")
            launch.assert_not_called()
            abort.assert_not_called()

    def test_expired_attempt_does_not_touch_context_or_commit(self):
        backend = dell_playwright.DellPlaywrightBackend()
        attempt = self.commit_fixture()
        attempt["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
        with mock.patch.object(backend, "_account", return_value={"username": EXPECTED}), \
             mock.patch.object(login, "get", return_value=attempt), \
             mock.patch.object(backend, "_inspect_current") as inspect, \
             mock.patch.object(login, "commit") as commit:
            self.assertEqual(backend._verify_and_commit("www.dell.com", "totti", ATTEMPT)["stage"], "attempt_expired")
            inspect.assert_not_called()
            commit.assert_not_called()

    def test_profile_mismatch_does_not_commit(self):
        backend = dell_playwright.DellPlaywrightBackend()
        attempt = self.commit_fixture()
        attempt["state"] = "IDENTITY_UNCONFIRMED"
        with mock.patch.object(backend, "_account", return_value={"username": EXPECTED}), \
             mock.patch.object(login, "get", return_value=attempt), \
             mock.patch.object(backend, "_inspect_current", return_value={"context_alive": True}), \
             mock.patch.object(identity, "inspect_profile", return_value={"status": "mismatch"}), \
             mock.patch.object(login, "mark_identity_unconfirmed"), \
             mock.patch.object(login, "commit") as commit:
            self.assertEqual(backend._verify_and_commit("www.dell.com", "totti", ATTEMPT)["stage"], "identity_mismatch")
            commit.assert_not_called()

    def test_inactive_runtime_never_falls_back_to_weak_verify_endpoint(self):
        from bughunt import cli
        with mock.patch.object(cli.auth, "broker_call", return_value={"status": "ok"}) as call, \
             mock.patch.object(cli, "_print") as output:
            cli.cmd_login(SimpleNamespace(action="playwright-verify-identity", attempt_id=ATTEMPT))
            call.assert_called_once_with("/health", timeout=15)
            self.assertEqual(output.call_args.args[0]["error"], "identity_navigation_not_active")


if __name__ == "__main__":
    unittest.main()
