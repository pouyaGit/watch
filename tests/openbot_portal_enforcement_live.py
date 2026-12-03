"""Real installed OpenBot acceptance: authentication without UI identity.

Two independent Browser Profiles authenticate against isolated loopback
fixtures whose post-login page contains no email, username or profile menu.
The Broker autonomously captures a real HttpOnly cookie, encrypts the Vault
state, activates the account-bound session and retires the native tab.
No real target, credential, OTP or production service is used.
"""
import json
import os
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bughunt import auth, auth_material, cdp, db, login, openbot, vault  # noqa: E402
from tests.authentication_finalization_fixture import Harness  # noqa: E402

AGENT = "agent-7bfd4908-caf9-4f9d-bf6d-b4a7d9b5681c"
HOST = "127.0.0.1"


def main():
    assert not openbot.agent_has_active_turn(AGENT), "active auth turn; fixture refused"
    assert not openbot.active_worker_count(), "native workers busy; fixture refused"
    assert not cdp._page_targets(), "stray tabs present; fixture refused"
    original = cdp._app_eval(
        "async id=>await window.openbot.agent.getAgentBrowserProfile(id)", AGENT)
    profiles, tabs, passed = [], [], []

    def check(label, condition):
        assert condition, label
        passed.append(label)
        print("PASS", label, flush=True)

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _cookie(self, tag, max_age="600"):
            self.send_header(
                "Set-Cookie",
                f"session={tag}; Path=/; HttpOnly; Max-Age={max_age}; SameSite=Lax")

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            tag = "A"
            for part in query.split("&"):
                if part.startswith("account="):
                    tag = part.split("=", 1)[1][:32]
            self.send_response(200)
            if path == "/home":
                self._cookie(tag)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = "<html><body><h1>Workspace</h1><p>Dashboard</p></body></html>"
            elif path == "/home-expired":
                self._cookie(tag, max_age="-1")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = "<html><body><h1>Workspace</h1></body></html>"
            elif path == "/home-missing":
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = "<html><body><h1>Workspace</h1></body></html>"
            elif path == "/bad-password":
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = "<html><body><p>Invalid email or password</p></body></html>"
            elif path == "/bad-otp":
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = ("<html><body><p>The code you entered is incorrect</p>"
                        "</body></html>")
            elif path == "/otp":
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = ("<html><body><form action='/home' method='get'>"
                        "<input type='hidden' name='account' value='" + tag + "'>"
                        "<input name='code' autocomplete='one-time-code'>"
                        "<button type='submit'>Verify</button></form></body></html>")
            else:  # /login and anything else: a public login form
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = ("<html><body><form action='/otp' method='get'>"
                        "<input type='hidden' name='account' value='" + tag + "'>"
                        "<input name='email' type='email'>"
                        "<input name='password' type='password'>"
                        "<button type='submit'>Sign in</button></form></body></html>")
            self.end_headers()
            self.wfile.write(body.encode())

    server = ThreadingHTTPServer((HOST, 0), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://{HOST}:{server.server_port}"
    login_url = base + "/login"

    def open_page(path):
        row = cdp._app_eval(
            "async p=>await window.openbot.browser.open(p)",
            {"url": base + path,
             "ownerAgentId": AGENT,
             "ownerThreadId": "openbot-thread-" + AGENT})
        tabs.append(row["id"])
        for _ in range(60):
            targets = cdp._page_targets(HOST)
            if targets:
                with cdp._TargetSession(targets[0]) as session:
                    if cdp._page_state(session).get("text"):
                        return targets[0]
            time.sleep(0.1)
        raise AssertionError("native fixture page not loaded")

    def wait_path(url):
        for _ in range(60):
            with cdp._TargetSession(cdp._page_targets(HOST)[0]) as session:
                state = cdp._page_state(session)
                if state.get("url", "").split("?", 1)[0] == url.split("?", 1)[0]:
                    return
            time.sleep(0.1)
        raise AssertionError("native navigation did not settle")

    def submit_form(values):
        assignments = ";".join(
            "document.querySelector(%s).value=%s" % (json.dumps(selector),
                                                     json.dumps(value))
            for selector, value in values.items())
        with cdp._TargetSession(cdp._page_targets(HOST)[0]) as session:
            session.evaluate_json(
                "(()=>{%s;document.querySelector('form').submit();return true})()"
                % assignments)

    def navigate(url):
        with cdp._TargetSession(cdp._page_targets(HOST)[0]) as session:
            session.evaluate_json(
                "(()=>{location.href=" + repr(url) + ";return true})()")
        wait_path(url)

    def close(clear=True):
        if clear and cdp._page_targets(HOST):
            cdp.retire_authenticated_origin(HOST)
        elif tabs:
            cdp.close_tab(tabs[-1])
        tabs.clear()

    def harness(account, profile, *, target=HOST):
        h = Harness(account=account, target=target, profile=profile,
                    native_vault=True, native_cdp=True, agent=AGENT)
        h.doc["login_url"] = login_url
        h.store.update_one({"attempt_id": h.attempt},
                           {"$set": {"login_url": login_url}})
        return h

    try:
        with tempfile.TemporaryDirectory(prefix="auth-no-ui-") as td, ExitStack() as stack:
            stack.enter_context(mock.patch.object(vault, "VAULT", Path(td)))
            stack.enter_context(mock.patch.object(
                vault, "_key", return_value=Fernet.generate_key()))
            stack.enter_context(mock.patch.object(
                cdp, "_origin_ok",
                side_effect=lambda p: (p.scheme == "http" and p.hostname == HOST
                                       and p.port == server.server_port)))
            for account in ("A", "B"):
                profiles.append(cdp.create_browser_profile(
                    "No-UI authentication fixture " + account)["id"])

            committed = {}
            for account, profile in zip(("A", "B"), profiles):
                cdp.set_agent_browser_profile(AGENT, profile)
                open_page("/login?account=" + account)
                submit_form({"input[name=email]": "fixture@example.test",
                             "input[name=password]": "fixture"})
                wait_path(base + "/otp")
                submit_form({"input[name=code]": "123456"})
                wait_path(base + "/home")
                time.sleep(0.5)
                with harness(account, profile) as h:
                    result = login.finalize_attempt(h.attempt)
                    check("Broker auto-committed " + account + " without UI identity",
                          result.get("ok") and result.get("status") == "committed")
                    check("no principal/menu observation used for " + account,
                          "principal" not in str(result) and "identity_evidence" not in str(result))
                    session = h.sessions.find_one(
                        {"target": HOST, "account": account})
                    check("session activated for " + account,
                          session.get("status") == "active")
                    check("portal/application false and origin scope for " + account,
                          session.get("session_scope") == "origin"
                          and session.get("portal") is False)
                    key = auth.session_key(HOST, account)
                    state = vault.get_state(key)
                    check("encrypted Vault state exists for " + account, bool(state))
                    own = [c for c in state["cookies"] if c.get("name") == "session"]
                    check("real HttpOnly cookie captured for " + account,
                          len(own) == 1 and own[0].get("value") == account
                          and own[0].get("httpOnly") is True)
                    check("native authentication context retired for " + account,
                          session.get("native_state_retired") is True
                          and not cdp._page_targets(HOST))
                    check("account-bound Task completed for " + account,
                          len(h.completed) == 1)
                    committed[account] = (h.current(), state)
                tabs.clear()

            # Independent profiles cannot read each other's cookie partition.
            cdp.set_agent_browser_profile(AGENT, profiles[1])
            open_page("/home?account=B")
            with cdp._TargetSession(cdp._page_targets(HOST)[0]) as session:
                values = {c.get("value") for c in session.cookies()
                          if c.get("name") == "session"}
            check("profile B cannot see profile A's cookie",
                  values == {"B"})
            close()

            # Cross-account reuse: A's attempt cannot capture from B's profile.
            cdp.set_agent_browser_profile(AGENT, profiles[1])
            open_page("/home?account=B")
            with harness("A2", profiles[0]) as h:
                try:
                    login.finalize_attempt(h.attempt, force=True)
                except login.LoginRefused as exc:
                    check("cross-account profile/tab reuse rejected",
                          "BROWSER_PROFILE" in str(exc)
                          or "TAB_PROFILE" in str(exc)
                          or "PAGE_AMBIGUOUS" in str(exc))
                else:
                    raise AssertionError("cross-account capture was accepted")
                check("cross-account attempt wrote no Vault state",
                      vault.get_state(auth.session_key(HOST, "A2")) is None)
            close()

            # Failed password / OTP are detected and never committed.
            for path, label in (("/bad-password", "failed password"),
                                ("/bad-otp", "failed OTP")):
                cdp.set_agent_browser_profile(AGENT, profiles[0])
                open_page(path)
                with harness("F" + path[-4:], profiles[0]) as h:
                    result = login.finalize_attempt(h.attempt)
                    check(label + " detected without commit",
                          result.get("status") == "failed"
                          and vault.get_state(auth.session_key(HOST, h.account)) is None)
                close()

            # Missing / expired authentication material is rejected.
            for path, label in (("/home-missing", "missing cookie"),
                                ("/home-expired", "expired cookie")):
                cdp.set_agent_browser_profile(AGENT, profiles[0])
                open_page(path)
                with harness("M" + path[-4:], profiles[0]) as h:
                    try:
                        login.finalize_attempt(h.attempt, force=True)
                    except login.LoginRefused as exc:
                        check(label + " rejected",
                              "AUTH_MATERIAL" in str(exc))
                    else:
                        raise AssertionError(label + " was accepted")
                    check(label + " wrote no Vault state",
                          vault.get_state(auth.session_key(HOST, h.account)) is None)
                close()

            # A public login page with a password field is not an authenticated
            # session even if a non-auxiliary cookie is present.
            cdp.set_agent_browser_profile(AGENT, profiles[0])
            open_page("/home?account=P")  # seed a cookie in the profile
            navigate(base + "/login")
            with harness("P", profiles[0]) as h:
                result = login.finalize_attempt(h.attempt)
                check("public login page is not treated as authenticated",
                      result.get("status") == "pending"
                      and vault.get_state(auth.session_key(HOST, "P")) is None)
            close()

            check("two independent encrypted sessions committed",
                  all(k in committed for k in ("A", "B"))
                  and committed["A"][1]["cookies"][0]["value"] !=
                  committed["B"][1]["cookies"][0]["value"])
        print("AUTHENTICATION WITHOUT UI IDENTITY OK", len(passed), "checks", flush=True)
    finally:
        for tab in tabs:
            try:
                cdp.close_tab(tab)
            except Exception:
                pass
        cdp._app_eval(
            "async p=>await window.openbot.agent.updateAgentBrowserProfile(p)",
            {"agentId": AGENT, "profile": original})
        for profile in profiles:
            cdp._app_eval(
                "async id=>await window.openbot.agent.deleteBrowserProfile(id)", profile)
        server.shutdown()


if __name__ == "__main__":
    main()
