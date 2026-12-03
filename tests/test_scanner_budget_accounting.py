"""Local scanner-budget accounting tests.

These tests never touch a target.  They use a loopback HTTP fixture and a
loopback counting proxy to prove that the run ledger counts HTTP exchanges,
not TCP connections, and that the production CONNECT scanner transport is
refused when it cannot be metered.
"""
from __future__ import annotations

import http.client
import http.server
import json
import socket
import socketserver
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from bughunt import db, guard_server as gs, http_policy, run_budget, tooling


# ---------------------------------------------------------------------------
# Loopback fixture: keep-alive HTTP/1.1 with a redirect and a request counter.
# ---------------------------------------------------------------------------

class FixtureHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    counts = {"requests": 0, "connections": 0, "connection_ids": set()}

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: bytes, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).counts["requests"] += 1
        type(self).counts["connection_ids"].add(id(self.connection))
        parsed = urlsplit(self.path)
        if parsed.path == "/redirect":
            return self._send(302, b"", {"Location": "/final"})
        if parsed.path == "/search":
            q = parsed.query or ""
            return self._send(200, f"<html><body>results {q}</body></html>".encode())
        return self._send(200, b"<html><body>fixture final</body></html>")


class CountingProxy(socketserver.StreamRequestHandler):
    """Absolute-form HTTP proxy that keeps one client connection alive.

    ``request_limit`` is the hard envelope a real metered transport must
    enforce.  When set, the proxy refuses the request that would exceed it.
    """
    counts = {"requests": 0, "client_connections": 0, "connects": 0,
              "refused": 0}
    fixture_port = 0
    upstream = None
    request_limit = 0

    def handle(self):
        type(self).counts["client_connections"] += 1
        while True:
            line = self.rfile.readline()
            if not line:
                return
            try:
                method, target, _version = line.decode("latin-1").strip().split()
            except ValueError:
                return
            headers = {}
            while True:
                raw = self.rfile.readline()
                if raw in (b"\r\n", b"\n", b""):
                    break
                if b":" in raw:
                    key, value = raw.split(b":", 1)
                    headers[key.decode().strip().lower()] = value.decode().strip()
            if method == "CONNECT":
                type(self).counts["connects"] += 1
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            if method == "GET" and urlsplit(target).path == "/__watch_meter":
                payload = json.dumps({
                    "ok": True,
                    "forwarded": type(self).counts["requests"],
                    "refused": type(self).counts["refused"],
                    "connections": type(self).counts["client_connections"],
                }).encode()
                self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                self.wfile.write(b"Content-Type: application/json\r\n")
                self.wfile.write(f"Content-Length: {len(payload)}\r\n".encode())
                self.wfile.write(b"Connection: close\r\n\r\n")
                self.wfile.write(payload)
                self.wfile.flush()
                return
            length = int(headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else b""
            if method == "POST" and urlsplit(target).path == "/__watch_meter/arm":
                try:
                    arm = json.loads(body.decode("utf-8", "replace") or "{}")
                except (ValueError, TypeError):
                    arm = {}
                try:
                    limit = max(0, int(arm.get("limit") or 0))
                except (TypeError, ValueError):
                    limit = 0
                type(self).request_limit = limit
                type(self).counts.update({"requests": 0, "refused": 0,
                                          "client_connections": 0,
                                          "connects": 0})
                type(self).upstream = None
                response = json.dumps({"ok": True, "limit": limit}).encode()
                self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                self.wfile.write(b"Content-Type: application/json\r\n")
                self.wfile.write(f"Content-Length: {len(response)}\r\n".encode())
                self.wfile.write(b"Connection: close\r\n\r\n")
                self.wfile.write(response)
                self.wfile.flush()
                return
            if type(self).request_limit and \
                    type(self).counts["requests"] >= type(self).request_limit:
                type(self).counts["refused"] += 1
                refusal = b"request limit reached"
                self.wfile.write(b"HTTP/1.1 429 Too Many Requests\r\n")
                self.wfile.write(f"Content-Length: {len(refusal)}\r\n".encode())
                self.wfile.write(b"Connection: keep-alive\r\n\r\n")
                self.wfile.write(refusal)
                self.wfile.flush()
                continue
            type(self).counts["requests"] += 1
            parsed = urlsplit(target)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            if self.upstream is None:
                self.upstream = http.client.HTTPConnection(
                    "127.0.0.1", self.fixture_port, timeout=5)
            self.upstream.request(method, path, body=body or None,
                                  headers={"Host": parsed.netloc})
            response = self.upstream.getresponse()
            payload = response.read()
            self.wfile.write(f"HTTP/1.1 {response.status} {response.reason}\r\n".encode())
            for key, value in response.getheaders():
                if key.lower() in {"transfer-encoding", "connection", "content-length"}:
                    continue
                self.wfile.write(f"{key}: {value}\r\n".encode())
            self.wfile.write(f"Content-Length: {len(payload)}\r\n".encode())
            self.wfile.write(b"Connection: keep-alive\r\n\r\n")
            self.wfile.write(payload)
            self.wfile.flush()
            if headers.get("connection", "").lower() == "close":
                return


class LocalFixture:
    def __init__(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        self.fixture_port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 0), CountingProxy)
        CountingProxy.fixture_port = self.fixture_port
        CountingProxy.counts.update({"requests": 0, "client_connections": 0,
                                     "connects": 0, "refused": 0})
        CountingProxy.request_limit = 0
        CountingProxy.upstream = None
        self.proxy_thread = threading.Thread(target=self.proxy.serve_forever, daemon=True)
        self.proxy_thread.start()
        self.proxy_url = f"http://127.0.0.1:{self.proxy.server_address[1]}"

    def close(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.httpd.shutdown()
        self.httpd.server_close()


# ---------------------------------------------------------------------------
# Run-ledger unit tests
# ---------------------------------------------------------------------------

class RunBudgetTests(unittest.TestCase):
    def setUp(self):
        self.run_id = f"zz-scanner-budget-{uuid.uuid4().hex[:10]}"
        self.cleanup()

    def tearDown(self):
        self.cleanup()

    def cleanup(self):
        db.db()["run_budgets"].delete_many({"run_id": self.run_id})
        db.db()["run_budget_events"].delete_many({"run_id": self.run_id})

    def test_charge_stops_at_limit_and_is_atomic_under_concurrency(self):
        run_budget.open_run(self.run_id, 5)
        results = []

        def worker():
            ok, _why, _doc = run_budget.charge(
                self.run_id, 1, task_id="T-CONCURRENT", source="test")
            results.append(ok)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(results), 5)
        state = run_budget.status(self.run_id)
        self.assertEqual(state["used"], 5)
        self.assertEqual(state["available"], 0)
        self.assertFalse(run_budget.charge(self.run_id, 1)[0])

    def test_reservation_settles_actual_and_flags_overrun(self):
        run_budget.open_run(self.run_id, 10, metered_scanners=True)
        ok, why, _ = run_budget.reserve(self.run_id, 4, task_id="T-SCAN")
        self.assertTrue(ok, why)
        state = run_budget.status(self.run_id)
        self.assertEqual(state["reserved"], 4)
        run_budget.settle(self.run_id, 4, 2, task_id="T-SCAN")
        state = run_budget.status(self.run_id)
        self.assertEqual(state["used"], 2)
        self.assertEqual(state["reserved"], 0)
        self.assertEqual(state["available"], 8)

        ok, why, _ = run_budget.reserve(self.run_id, 3, task_id="T-SCAN2")
        self.assertTrue(ok, why)
        run_budget.settle(self.run_id, 3, 5, task_id="T-SCAN2")
        state = run_budget.status(self.run_id)
        self.assertEqual(state["used"], 7)
        self.assertEqual(state["overrun"], 2)
        self.assertEqual(state["status"], "exhausted")
        self.assertFalse(run_budget.charge(self.run_id, 1)[0])

    def test_scanner_reservation_requires_metered_allowance(self):
        run_budget.open_run(self.run_id, 10, metered_scanners=False)
        ok, why, _ = run_budget.reserve(self.run_id, 2, task_id="T-SCAN")
        self.assertFalse(ok)
        self.assertEqual(why, "scanner_transport_not_authorized")
        run_budget.open_run(self.run_id, 10, metered_scanners=True)
        ok, why, _ = run_budget.reserve(self.run_id, 2, task_id="T-SCAN")
        self.assertTrue(ok, why)

    def test_partial_execution_releases_unused_envelope(self):
        run_budget.open_run(self.run_id, 8, metered_scanners=True)
        self.assertTrue(run_budget.reserve(self.run_id, 5, task_id="T-PART")[0])
        run_budget.settle(self.run_id, 5, 1, task_id="T-PART")
        state = run_budget.status(self.run_id)
        self.assertEqual(state["used"], 1)
        self.assertEqual(state["reserved"], 0)
        self.assertEqual(state["available"], 7)
        self.assertTrue(run_budget.charge(self.run_id, 1)[0])


# ---------------------------------------------------------------------------
# Actual HTTP exchange accounting through a keep-alive connection
# ---------------------------------------------------------------------------

class HttpAccountingTests(unittest.TestCase):
    def setUp(self):
        self.run_id = f"zz-scanner-http-{uuid.uuid4().hex[:10]}"
        self.cleanup()
        self.fixture = LocalFixture()

    def tearDown(self):
        self.fixture.close()
        self.cleanup()

    def cleanup(self):
        db.db()["run_budgets"].delete_many({"run_id": self.run_id})
        db.db()["run_budget_events"].delete_many({"run_id": self.run_id})

    def _observe(self, url: str, max_requests: int = 5):
        from bughunt import guard
        with mock.patch.object(guard, "enabled", return_value=True), \
             mock.patch.object(guard, "proxies_for",
                               return_value={"http": self.fixture.proxy_url,
                                             "https": self.fixture.proxy_url}), \
             mock.patch.object(run_budget, "run_id_for_task",
                               return_value=self.run_id):
            return http_policy.observe(
                url, allowed=lambda host: True, profile="curl",
                max_requests=max_requests, capture_excerpt=True,
                task_id="T-HTTP-TEST")

    def test_redirect_counts_each_http_exchange_not_each_connection(self):
        run_budget.open_run(self.run_id, 10)
        url = f"http://127.0.0.1:{self.fixture.fixture_port}/redirect"
        result = self._observe(url)
        self.assertEqual(result["request_count"], 2)
        self.assertEqual(result["stop_reason"], "")
        self.assertEqual(run_budget.status(self.run_id)["used"], 2)
        # The counting proxy carries both exchanges on one client
        # connection; the ledger still charges two.
        self.assertEqual(CountingProxy.counts["requests"], 2)
        self.assertEqual(CountingProxy.counts["client_connections"], 1)

    def test_exhausted_budget_stops_before_the_second_request(self):
        run_budget.open_run(self.run_id, 1)
        url = f"http://127.0.0.1:{self.fixture.fixture_port}/redirect"
        result = self._observe(url)
        self.assertEqual(result["request_count"], 1)
        self.assertEqual(result["stop_reason"], "run_budget_exhausted")
        self.assertEqual(run_budget.status(self.run_id)["used"], 1)
        self.assertEqual(run_budget.status(self.run_id)["available"], 0)
        self.assertEqual(CountingProxy.counts["requests"], 1)

    def test_guard_connect_admission_is_not_used_as_the_http_count(self):
        """The incident shape: one tunnel, two exchanges, two charges."""
        run_budget.open_run(self.run_id, 10)
        ledger = gs.Ledger(Path(tempfile.mkdtemp()) / "ledger.sqlite3")
        try:
            ok, _why, _rid = ledger.reserve(
                task_id="T-CONNECT", program="zz", host="127.0.0.1",
                limit=10, method="CONNECT", url="127.0.0.1:443",
                kind="connect", agent="agent")
            self.assertTrue(ok)
            url = f"http://127.0.0.1:{self.fixture.fixture_port}/redirect"
            result = self._observe(url)
            self.assertEqual(result["request_count"], 2)
            self.assertEqual(ledger.usage("T-CONNECT")["admitted"], 1)
            self.assertEqual(run_budget.status(self.run_id)["used"], 2)
        finally:
            ledger.con.close()

    def test_metered_proxy_refuses_beyond_the_envelope(self):
        CountingProxy.request_limit = 2
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.fixture.proxy.server_address[1], timeout=5)
        statuses = []
        try:
            for _ in range(3):
                conn.request(
                    "GET",
                    f"http://127.0.0.1:{self.fixture.fixture_port}/final")
                response = conn.getresponse()
                response.read()
                statuses.append(response.status)
        finally:
            conn.close()
        self.assertEqual(statuses, [200, 200, 429])
        self.assertEqual(CountingProxy.counts["requests"], 2)
        self.assertEqual(CountingProxy.counts["refused"], 1)
        from urllib.request import ProxyHandler, build_opener
        with build_opener(ProxyHandler({})).open(
                f"http://127.0.0.1:{self.fixture.proxy.server_address[1]}"
                "/__watch_meter", timeout=5) as response:
            meter = json.loads(response.read().decode())
        self.assertTrue(meter["ok"])
        self.assertEqual(meter["forwarded"], 2)
        self.assertEqual(meter["refused"], 1)


# ---------------------------------------------------------------------------
# Automatic scanner attachment and transport refusal
# ---------------------------------------------------------------------------

class ScannerPlanningTests(unittest.TestCase):
    def setUp(self):
        self.run_id = f"zz-scanner-plan-{uuid.uuid4().hex[:10]}"
        self.previous_skip = db.get_state("tool_plan_last_skip", None)
        db.db()["run_budgets"].delete_many({"run_id": self.run_id})
        db.db()["run_budget_events"].delete_many({"run_id": self.run_id})
        db.set_state("tool_plan_last_skip", {})

    def tearDown(self):
        db.db()["run_budgets"].delete_many({"run_id": self.run_id})
        db.db()["run_budget_events"].delete_many({"run_id": self.run_id})
        if self.previous_skip is None:
            db.state().delete_one({"_id": "tool_plan_last_skip"})
        else:
            db.set_state("tool_plan_last_skip", self.previous_skip)

    def _surface(self):
        return {
            "program": "zz-scanner", "host": "app.zz-scanner.test",
            "path": "/search", "endpoint": "http://app.zz-scanner.test/search?q=x",
            "method": "GET", "params": ["q"], "content_type": "text/html",
            "intel": {}, "source": "test",
        }

    class FakeTasks:
        def count_documents(self, *_args, **_kwargs):
            return 0

        def find_one(self, *_args, **_kwargs):
            return None

        def find(self, *_args, **_kwargs):
            return []

    class FakeDb:
        def __getitem__(self, name):
            class ToolRuns:
                def find_one(self, *_args, **_kwargs):
                    return None
            return ToolRuns()

    def test_no_active_run_skips_automatic_scanner(self):
        with mock.patch.object(tooling.run_budget, "active", return_value={}):
            created = tooling.ensure_tool_plan_tasks(limit=1)
        self.assertEqual(created, [])
        self.assertEqual(db.get_state("tool_plan_last_skip", {}).get("reason"),
                         "no_active_run_budget")

    def test_unmetered_run_skips_automatic_scanner(self):
        run = {"run_id": self.run_id, "limit": 10, "used": 0,
               "reserved": 0, "metered_scanners": False, "status": "open"}
        with mock.patch.object(tooling.run_budget, "active", return_value=run):
            created = tooling.ensure_tool_plan_tasks(limit=1)
        self.assertEqual(created, [])
        self.assertEqual(db.get_state("tool_plan_last_skip", {}).get("reason"),
                         "metered_scanner_transport_not_authorized")

    def test_metered_run_without_proxy_skips_automatic_scanner(self):
        run = {"run_id": self.run_id, "limit": 10, "used": 0,
               "reserved": 0, "metered_scanners": True, "status": "open"}
        with mock.patch.object(tooling.run_budget, "active", return_value=run), \
             mock.patch.object(tooling, "_metered_scanner_proxy", return_value=""):
            created = tooling.ensure_tool_plan_tasks(limit=1)
        self.assertEqual(created, [])
        self.assertEqual(db.get_state("tool_plan_last_skip", {}).get("reason"),
                         "metered_scanner_proxy_not_configured")

    def test_admitted_automatic_scanner_gets_run_id_and_bounded_task_budget(self):
        run = {"run_id": self.run_id, "limit": 10, "used": 2,
               "reserved": 0, "metered_scanners": True, "status": "open"}
        calls = {}

        def create(**kwargs):
            calls.update(kwargs)
            return {"task_id": "T-AUTO-SCAN"}, True

        with mock.patch.object(tooling.run_budget, "active", return_value=run), \
             mock.patch.object(tooling.run_budget, "available", return_value=8), \
             mock.patch.object(tooling, "_metered_scanner_proxy",
                               return_value="http://127.0.0.1:9999"), \
             mock.patch.object(tooling.db, "program_names",
                               return_value=["zz-scanner"]), \
             mock.patch.object(tooling, "_from_intel",
                               return_value=[self._surface()]), \
             mock.patch.object(tooling.auth, "host_in_program_scope",
                               return_value=True), \
             mock.patch.object(tooling.coverage, "host_blocked",
                               return_value=None), \
             mock.patch.object(tooling.db, "tasks",
                               return_value=self.FakeTasks()), \
             mock.patch.object(tooling.db, "db", return_value=self.FakeDb()), \
             mock.patch("bughunt.tasks.create", side_effect=create), \
             mock.patch.object(tooling.run_budget, "attach"):
            created = tooling.ensure_tool_plan_tasks(limit=1)
        self.assertEqual(created, ["T-AUTO-SCAN"])
        self.assertEqual(calls["max_requests"], 8)
        self.assertEqual(calls["metadata"]["run_id"], self.run_id)
        self.assertEqual(calls["metadata"]["scanner_transport"], "metered-http")

    def test_task_bound_scanner_refuses_unmetered_transport_without_traffic(self):
        task = {"task_id": "T-SCAN", "metadata": {"tool_plan": "dalfox"},
                "program_name": "zz-scanner", "asset": "app.zz-scanner.test",
                "endpoint": "http://app.zz-scanner.test/search?q=x",
                "budget": {"max_requests": 3}}
        surface = self._surface()
        with mock.patch.object(tooling.db, "tasks") as task_collection, \
             mock.patch.object(tooling, "_metered_scanner_proxy", return_value=""), \
             mock.patch("bughunt.lab_scope.enabled", return_value=False), \
             mock.patch.object(tooling, "_evidence_dir",
                               return_value=Path(tempfile.mkdtemp())), \
             mock.patch.object(tooling, "_write_evidence"), \
             mock.patch.object(tooling, "_record_run"), \
             mock.patch.object(tooling, "_run_as_openbot") as runner:
            task_collection.return_value.find_one.return_value = task
            result = tooling.run_dalfox(surface, task_id="T-SCAN")
        self.assertEqual(result["status"], "BLOCKED_TRANSPORT")
        self.assertEqual(result["request_count"], 0)
        runner.assert_not_called()


# ---------------------------------------------------------------------------
# Guard helper tests
# ---------------------------------------------------------------------------

class GuardScannerTests(unittest.TestCase):
    def test_scanner_task_connect_is_denied(self):
        self.assertEqual(
            gs.scanner_transport_problem(
                {"metadata": {"tool_plan": "dalfox"}}),
            "scanner_transport_unmetered")
        self.assertEqual(
            gs.scanner_transport_problem(
                {"metadata": {"scanner_transport": "guard-connect"}}),
            "scanner_transport_unmetered")
        self.assertEqual(
            gs.scanner_transport_problem(
                {"metadata": {"tool_plan": "observer"}}), "")

    def test_run_charge_fails_closed_for_run_bound_task(self):
        task = {"task_id": "T-RUN", "metadata": {"run_id": "zz-run"}}
        with mock.patch.object(gs.run_budget, "run_id_for_task",
                               return_value="zz-run"), \
             mock.patch.object(gs.run_budget, "task_admission_ready",
                               return_value=True), \
             mock.patch.object(gs.run_budget, "charge",
                               return_value=(False, "run_budget_exhausted", {})):
            ok, why = gs.charge_run_budget(task, "test")
        self.assertFalse(ok)
        self.assertEqual(why, "run_budget_exhausted")

    def test_run_charge_fails_closed_before_admission(self):
        task = {"task_id": "T-RUN", "metadata": {"run_id": "zz-run"}}
        with mock.patch.object(gs.run_budget, "run_id_for_task",
                               return_value="zz-run"), \
             mock.patch.object(gs.run_budget, "task_admission_ready",
                               return_value=False), \
             mock.patch.object(gs.run_budget, "charge") as charge:
            ok, why = gs.charge_run_budget(task, "test")
        self.assertFalse(ok)
        self.assertEqual(why, "run_task_not_attached_or_run_closed")
        charge.assert_not_called()

    def test_unbudgeted_task_keeps_existing_guard_behaviour(self):
        task = {"task_id": "T-NO-RUN", "metadata": {}}
        with mock.patch.object(gs.run_budget, "run_id_for_task", return_value=""):
            self.assertEqual(gs.charge_run_budget(task, "test"), (True, ""))


if __name__ == "__main__":
    unittest.main()
