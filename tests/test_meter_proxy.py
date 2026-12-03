"""Regression tests for the loopback metered scanner transport.

No target traffic: a local fake Guard accepts absolute-form proxy requests and
records what the metering proxy asked it to do.
"""
from __future__ import annotations

import base64
import http.client
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from bughunt import meter_proxy


class FakeGuardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, *args):
        return

    def do_GET(self):
        body = json.dumps({"ok": True, "path": self.path}).encode()
        type(self).seen.append({
            "path": self.path,
            "authorization": self.headers.get("Proxy-Authorization"),
        })
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class MeterProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guard = ThreadingHTTPServer(("127.0.0.1", 0), FakeGuardHandler)
        cls.guard_thread = threading.Thread(target=cls.guard.serve_forever,
                                            daemon=True)
        cls.guard_thread.start()
        cls.meter = meter_proxy.MeterServer(
            ("127.0.0.1", 0), meter_proxy.MeterHandler,
            guard_host="127.0.0.1", guard_port=cls.guard.server_address[1])
        cls.meter_thread = threading.Thread(target=cls.meter.serve_forever,
                                            daemon=True)
        cls.meter_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.meter.shutdown()
        cls.guard.shutdown()
        cls.meter.server_close()
        cls.guard.server_close()

    def setUp(self):
        meter_proxy.ARMS.clear()
        FakeGuardHandler.seen.clear()

    def _arm(self, limit=2):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.meter.server_address[1], timeout=5)
        payload = json.dumps({
            "run_id": "RUN-1", "task_id": "T-1", "role": "WATCH_XSS",
            "host": "target.test", "scheme": "https", "limit": limit,
        }).encode()
        conn.request("POST", "/__watch_meter/arm", body=payload,
                     headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        data = json.loads(response.read().decode())
        conn.close()
        self.assertEqual(response.status, 200, data)
        self.assertTrue(data["ok"])

    def _meter(self):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.meter.server_address[1], timeout=5)
        conn.request("GET", "/__watch_meter?task_id=T-1&run_id=RUN-1")
        response = conn.getresponse()
        data = json.loads(response.read().decode())
        conn.close()
        return response.status, data

    def _scan_request(self, path="http://target.test/search?q=1"):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.meter.server_address[1], timeout=5)
        conn.request("GET", path, headers={"Host": "target.test"})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response.status, body

    def test_https_surface_is_lifted_and_counted(self):
        self._arm(limit=2)
        status, body = self._scan_request()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["ok"], True)
        self.assertEqual(len(FakeGuardHandler.seen), 1)
        seen = FakeGuardHandler.seen[0]
        self.assertEqual(seen["path"],
                         "https://target.test/search?q=1")
        self.assertEqual(
            seen["authorization"],
            "Basic " + base64.b64encode(b"T-1:WATCH_XSS").decode())
        status, meter = self._meter()
        self.assertEqual(status, 200)
        self.assertEqual(meter["forwarded"], 1)
        self.assertEqual(meter["limit"], 2)

    def test_envelope_refuses_before_forwarding(self):
        self._arm(limit=2)
        self.assertEqual(self._scan_request()[0], 200)
        self.assertEqual(self._scan_request()[0], 200)
        status, _body = self._scan_request()
        self.assertEqual(status, 429)
        self.assertEqual(len(FakeGuardHandler.seen), 2)
        _, meter = self._meter()
        self.assertEqual(meter["forwarded"], 2)
        self.assertEqual(meter["refused"], 1)

    def test_unarmed_host_is_refused(self):
        status, _body = self._scan_request()
        self.assertEqual(status, 407)
        self.assertEqual(len(FakeGuardHandler.seen), 0)

    def test_wrong_host_is_refused(self):
        self._arm(limit=2)
        status, _body = self._scan_request("http://other.test/x?q=1")
        self.assertEqual(status, 407)
        self.assertEqual(len(FakeGuardHandler.seen), 0)

    def test_connect_is_refused(self):
        self._arm(limit=2)
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.meter.server_address[1], timeout=5)
        conn.request("CONNECT", "target.test:443")
        response = conn.getresponse()
        response.read()
        conn.close()
        self.assertEqual(response.status, 405)
        self.assertEqual(len(FakeGuardHandler.seen), 0)

    def test_disarm_removes_envelope(self):
        self._arm(limit=2)
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.meter.server_address[1], timeout=5)
        payload = json.dumps({"task_id": "T-1"}).encode()
        conn.request("POST", "/__watch_meter/disarm", body=payload,
                     headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        response.read()
        conn.close()
        self.assertEqual(response.status, 200)
        self.assertEqual(self._scan_request()[0], 407)


if __name__ == "__main__":
    unittest.main()
