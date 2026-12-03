"""Isolated metadata seam for autonomous authentication-finalization tests."""
from contextlib import ExitStack
from datetime import timedelta
from unittest import mock

from bughunt import auth, auth_material, cdp, db, login, openbot, vault
from tests.portal_enforcement_fixture import Store


def cookie(name, value, *, minutes=15, domain="app.example.test", path="/",
           http_only=True):
    return {"name": name, "value": value, "domain": domain, "path": path,
            "secure": True, "httpOnly": http_only, "sameSite": "Lax",
            "expires": (db.utcnow() + timedelta(minutes=minutes)).timestamp()}


class Harness:
    def __init__(self, *, account="A", target="app.example.test", profile="profile-a",
                 portal=False, application=False, native_vault=False,
                 native_cdp=False, agent="agent-fixture"):
        self.now = db.utcnow()
        if portal or application:
            target = auth_material.DIGICERT_ORIGIN
        self.target = target
        self.account = account
        self.profile = profile
        self.agent = agent
        self.attempt = "LA-fixture-" + account
        self.doc = {
            "attempt_id": self.attempt, "task_id": "T-fixture-" + account,
            "target": target, "origin": target, "program": "example",
            "account": account, "login_url": f"https://{target}/",
            "agent_id": self.agent, "delivery_id": "delivery-fixture",
            "browser_profile_id": profile,
            "browser_profile_verified_at": self.now,
            "created_at": self.now, "updated_at": self.now,
            "expires_at": self.now + timedelta(minutes=10),
            "state": "OTP_REQUIRED", "credential_events": 2,
            "password_submit_count": 1, "otp_submit_count": 1,
            "history": [], "session": None,
        }
        if portal:
            self.doc["portal_approval"] = {
                "host": auth_material.DIGICERT_PORTAL, "source": "owner",
                "approved_at": self.now}
        if application:
            self.doc["application_approval"] = {
                "host": auth_material.DIGICERT_APPLICATION, "source": "owner",
                "approved_at": self.now}
        self.store = Store(self.doc)
        self.sessions = Store()
        self.requests = Store()
        self.task = {
            "task_id": self.doc["task_id"], "category": "AUTH_LOGIN",
            "agent_role": "WATCH_AUTH_SESSION", "status": "running",
            "auth_target": target, "auth_account": account,
            "agent_id": self.agent, "delivery_id": "delivery-fixture",
            "deadline": self.now + timedelta(minutes=10),
        }
        self.puts = []
        self.retired = []
        self.completed = []
        self.native_vault = native_vault
        self.native_cdp = native_cdp
        self.stack = ExitStack()

    def __enter__(self):
        self.stack.enter_context(mock.patch.object(
            db, "db", return_value={"login_attempts": self.store}))
        self.stack.enter_context(mock.patch.object(
            login, "get", side_effect=lambda key: self.store.find_one({"attempt_id": key})))
        self.stack.enter_context(mock.patch.object(
            login, "show", side_effect=lambda key: self.store.find_one({"attempt_id": key})))
        self.stack.enter_context(mock.patch.object(
            login, "_account", side_effect=lambda host, account: {
                "username": "configured@example.test",
                "browser_profile_id": self.profile, "ttl_hours": 1}))
        self.stack.enter_context(mock.patch.object(
            db, "auth_sessions", return_value=self.sessions))
        self.stack.enter_context(mock.patch.object(
            db, "auth_requests", return_value=self.requests))
        self.stack.enter_context(mock.patch.object(
            login.tasks, "get", return_value=self.task))
        self.stack.enter_context(mock.patch.object(
            login.tasks, "resume_after_auth", return_value=0))
        self.stack.enter_context(mock.patch.object(
            login.tasks, "complete",
            side_effect=lambda task_id, **kw: self.completed.append((task_id, kw))))
        self.stack.enter_context(mock.patch.object(login, "_release_account"))
        self.stack.enter_context(mock.patch.object(login, "promote_next"))
        self.stack.enter_context(mock.patch.object(db, "event"))
        self.stack.enter_context(mock.patch.object(
            openbot, "resolve", return_value={"agent_id": self.agent}))
        self.stack.enter_context(mock.patch.object(
            openbot, "active_turn_id", return_value="delivery-fixture"))
        self.stack.enter_context(mock.patch.object(
            openbot, "delivery_is_active_for_agent", return_value=True))
        self.stack.enter_context(mock.patch.object(
            auth, "host_in_program_scope", return_value=True))
        self.stack.enter_context(mock.patch.object(
            auth, "session_active",
            side_effect=lambda target, account: bool(
                (self.sessions.find_one({"target": target, "account": account}) or {})
                .get("status") == "active")))
        if not self.native_vault:
            self.stack.enter_context(mock.patch.object(
                vault, "put_state",
                side_effect=lambda key, state: self.puts.append((key, state))))
        if not self.native_cdp:
            self.stack.enter_context(mock.patch.object(
                cdp, "retire_authenticated_origin",
                side_effect=lambda host: self.retired.append(host)))
            self.stack.enter_context(mock.patch.object(cdp, "close_tabs_for_host"))
        return self

    def __exit__(self, *args):
        self.stack.close()

    def current(self):
        return self.store.find_one({"attempt_id": self.attempt})


def generic_snapshot(host, cookie_list, scope_path="/home"):
    return {"scope_url": f"https://{host}{scope_path}",
            "state": {"cookies": cookie_list, "origins": []},
            "tab": {"registry_id": "tab-1", "owner_agent_id": "agent-fixture",
                    "owner_thread_id": "thread-1"},
            "cookie_metadata": [{k: c.get(k) for k in
                                 ("name", "domain", "path", "expires", "httpOnly", "secure")}
                                for c in cookie_list]}


def portal_snapshot(cookie_list):
    return {"scope_url": f"https://{auth_material.DIGICERT_PORTAL}/app/account/my-services",
            "state": {"cookies": cookie_list, "origins": []},
            "tab": {"registry_id": "tab-1", "owner_agent_id": "agent-fixture",
                    "owner_thread_id": "thread-1"},
            "cookie_metadata": [{k: c.get(k) for k in
                                 ("name", "domain", "path", "expires", "httpOnly", "secure")}
                                for c in cookie_list]}
