"""Controlled local fixture used by deployment tests.

It never touches a real target.  It provides a login form, a cookie-protected
page, an OTP flow, a reflected parameter and an object endpoint.
"""
from __future__ import annotations

import http.server
import json
import urllib.parse

COOKIE = "sid=fixture-session-token"
PENDING: dict[str, str] = {}

LOGIN_PAGE = """<!doctype html><html><body>
<h1>Sign in</h1>
<form method="post" action="/login">
<input type="email" name="username" id="username">
<input type="password" name="password" id="password">
<button type="submit">Sign in</button></form></body></html>"""

OTP_LOGIN_PAGE = """<!doctype html><html><body>
<h1>Sign in (OTP account)</h1>
<form method="post" action="/otp-login">
<input type="email" name="username" id="username">
<input type="password" name="password" id="password">
<button type="submit">Sign in</button></form></body></html>"""

OTP_PAGE = """<!doctype html><html><body>
<h1>Two-step verification</h1>
<form method="post" action="/otp">
<input name="otp" autocomplete="one-time-code">
<button type="submit">Verify</button></form></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str, headers=None):
        self.send_response(status)
        self.send_header("content-type", "text/html; charset=utf-8")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def _authed(self) -> bool:
        return COOKIE in (self.headers.get("Cookie") or "")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            return self._send(200, LOGIN_PAGE)
        if parsed.path == "/private":
            if not self._authed():
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, "<h1>Welcome owner</h1><p>private dashboard</p>")
        if parsed.path == "/check":
            if not self._authed():
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, "session ok")
        if parsed.path == "/otp-login":
            return self._send(200, OTP_LOGIN_PAGE)
        if parsed.path == "/search":
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            return self._send(200, f"<html><body>Results for {q}</body></html>")
        if parsed.path.startswith("/api/user/"):
            if not self._authed():
                return self._send(401, json.dumps({"error": "unauthorized"}),
                                  {"content-type": "application/json"})
            uid = parsed.path.rsplit("/", 1)[-1]
            return self._send(200, json.dumps({"id": uid, "email": f"user{uid}@example.test",
                                               "role": "user"}),
                              {"content-type": "application/json"})
        if parsed.path == "/":
            return self._send(200, "fixture ok")
        return self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        form = urllib.parse.parse_qs(body)
        if self.path == "/login":
            user = (form.get("username") or [""])[0]
            password = (form.get("password") or [""])[0]
            if user == "tester@example.test" and password == "fixture-password":
                return self._send(302, "", {"Location": "/private", "Set-Cookie": COOKIE})
            return self._send(401, LOGIN_PAGE)
        if self.path == "/otp-login":
            PENDING["attempt"] = "1"
            return self._send(200, OTP_PAGE)
        if self.path == "/otp":
            code = (form.get("otp") or [""])[0]
            if code == "123456":
                return self._send(302, "", {"Location": "/private", "Set-Cookie": COOKIE})
            return self._send(401, OTP_PAGE)
        if self.path == "/login/step1":
            return self._send(200, OTP_PAGE)
        return self._send(404, "not found")


def run(port: int = 8799):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"fixture on http://127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    run()
