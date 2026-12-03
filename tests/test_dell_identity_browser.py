"""Real Chromium + synthetic routed pages. Zero external HTTP, login or commit.

The observed production Profile URL is real; these HTML/API fixtures are
invented test data and do not establish Dell's actual email DOM location.
"""
import json
import unittest
import tempfile
import time
from unittest import mock
from pathlib import Path
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from bughunt import dell_identity as identity, dell_playwright, login, db, config, vault

EMAIL = "owner@example.test"
OVERVIEW = "https://www.dell.com/myaccount/en-us/overview"


class ProfileBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runtime = sync_playwright().start()
        cls.browser = cls.runtime.chromium.launch(headless=True,
            executable_path=dell_playwright.DellPlaywrightBackend._chromium(),
            args=dell_playwright.LAUNCH_ARGS+["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND"])

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.runtime.stop()

    def setUp(self):
        self.context = self.browser.new_context(service_workers="block")
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.requests = []
        self.mode = "correct"
        self.backend = dell_playwright.DellPlaywrightBackend()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.acc = {"target":"www.dell.com", "account":"fixture-only", "username":EMAIL,
                    "identity_marker":EMAIL, "playwright_profile_dir":temporary.name}
        self.context.route("**/*", self.serve)
        self.page.goto(OVERVIEW, wait_until="domcontentloaded")
        self.original_page = self.page

    def serve(self, route, request):
        self.requests.append((request.method, urlsplit(request.url).path))
        path = urlsplit(request.url).path
        if path == urlsplit(OVERVIEW).path:
            route.fulfill(body='<main><h1>My Account</h1><a href="'+identity.PROFILE_URL+'">Profile Settings</a></main>', content_type="text/html")
            return
        if path == urlsplit(identity.PROFILE_URL).path:
            if self.mode == "403":
                route.fulfill(status=403, body="Access Denied")
                return
            if self.mode == "redirect":
                route.fulfill(status=302, headers={"location":"https://www.dell.com/di/idp/dwa/authorize"})
                return
            if self.mode == "timeout":
                # A delayed synthetic navigation response exceeds goto's
                # 300ms budget, without leaving a route callback pending.
                time.sleep(0.6)
                route.fulfill(body='<main><h1>Profile</h1></main>', content_type="text/html")
                return
            value = EMAIL if self.mode != "different" else "different@example.test"
            node = '<p>'+value+'</p>' if self.mode != "missing" else '<p>Welcome, owner</p>'
            if self.mode == "spa":
                html = '<main id="account"></main><script>setTimeout(()=>document.getElementById("account").innerHTML='+json.dumps('<h1>Profile</h1>'+node)+',300)</script>'
            else:
                html = '<main><h1>Profile</h1>'+node+'</main>'
            route.fulfill(body=html, content_type="text/html")
            return
        route.abort()  # No synthetic page can make an external request.

    def verify(self, budget=8):
        result = identity.inspect_profile(self.page, EMAIL, "LA-fixture-only",
            lambda: self.backend._inspect_page(self.page, None, self.acc),
            profile_url=identity.PROFILE_URL, budget_seconds=budget)
        self.assertIs(self.page, self.original_page)
        self.assertFalse(self.page.is_closed())
        self.assertTrue(all(method == "GET" for method, _ in self.requests))
        return result

    def test_exact_profile_email_verified_same_page(self):
        proof = self.verify()
        self.assertEqual(proof["status"], "verified")
        self.assertEqual(proof["method"], "profile_email_text")
        self.assertTrue(identity.valid_proof(proof, EMAIL, "LA-fixture-only"))

    def test_other_profile_email_rejected(self):
        self.mode = "different"
        proof = self.verify()
        self.assertEqual(proof["status"], "mismatch")
        self.assertFalse(identity.valid_proof(proof, EMAIL, "LA-fixture-only"))

    def test_missing_email_preserves_context_unconfirmed(self):
        self.mode = "missing"
        result = self.verify()
        self.assertEqual(result["status"], "unconfirmed")
        self.assertEqual(result["reason"], "full_account_email_not_observed")

    def test_http_403_is_session_not_authenticated(self):
        self.mode = "403"
        result = self.verify()
        self.assertEqual(result["status"], "session_not_authenticated")
        self.assertEqual(result["http_status"], 403)

    def test_sign_in_redirect_is_session_not_authenticated(self):
        self.mode = "redirect"
        result = self.verify()
        self.assertEqual(result["status"], "session_not_authenticated")
        self.assertEqual(result["reason"], "redirect_to_sign_in")
        self.assertFalse(any(path.startswith('/di/') for _, path in self.requests))

    def test_delayed_spa_email_verified(self):
        self.mode = "spa"
        result = self.verify()
        self.assertEqual(result["status"], "verified")
        self.assertTrue(any(row["stage"] == "profile_spa_render" for row in result["diagnostics"]["stages"]))

    def test_real_navigation_timeout_is_staged_and_page_kept(self):
        self.mode = "timeout"
        result = self.verify(budget=0.3)
        self.assertEqual(result["error"]["stage"], "profile_navigation")
        self.assertEqual(result["error"]["kind"], "playwright_timeout")
        self.assertIn("TimeoutError", result["error"]["traceback"])
        self.assertTrue(result["context_preserved"])

    def verify_pipeline(self):
        # Real browser navigation/verifier; commit and all database/Vault
        # mutations are mocked. This cannot create any production session.
        key=self.backend._key('www.dell.com','fixture-only')
        self.backend._contexts[key]=self.context
        self.backend._pages[key]=self.page
        self.backend._meta[key]={'attempt_id':'LA-fixture-only'}
        attempt={'attempt_id':'LA-fixture-only','task_id':'T-fixture-only','state':'OTP_REQUIRED',
                 'target':'www.dell.com','account':'fixture-only','expires_at':datetime.now(timezone.utc)+timedelta(minutes=10)}
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(self.backend,'_account',return_value=self.acc), \
             mock.patch.object(login,'get',return_value=attempt), mock.patch.object(self.backend,'_checkpoint'), \
             mock.patch.object(config,'REPORTS',Path(folder)), mock.patch.object(config,'ensure_dirs'), \
             mock.patch.object(db,'db'), mock.patch.object(db,'event'), mock.patch.object(login,'update_state'), \
             mock.patch.object(login,'mark_identity_unconfirmed'), mock.patch.object(self.backend,'_finish_identity_task'), \
             mock.patch.object(vault,'delete'), mock.patch.object(login,'commit',return_value={'session_id':'fixture-only'}) as commit:
            result=self.backend._verify_and_commit('www.dell.com','fixture-only','LA-fixture-only')
            return result,commit.call_count

    def test_browser_proof_unlocks_mock_commit(self):
        result,calls=self.verify_pipeline()
        self.assertEqual(result['stage'],'authenticated')
        self.assertEqual(calls,1)
        self.assertEqual(result['identity_verification']['observed_email'],EMAIL)

    def test_mismatch_never_reaches_mock_commit(self):
        self.mode='different'
        result,calls=self.verify_pipeline()
        self.assertEqual(result['stage'],'identity_mismatch')
        self.assertEqual(calls,0)
