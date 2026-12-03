"""HTTPS multi-step login fixture for the dynamic browser-login tests.

Flow: email -> Next -> password -> Sign in -> email OTP -> authenticated.

No real target is involved.  The OTP is written to a local file that only root
can read; the broker's test-only `fixture` OTP source reads it.  Production
accounts use the Gmail adapter and never this file.
"""
from __future__ import annotations

import json
import os
import ssl
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get("FIXTURE_PORT", "8799"))
OTP_FILE = Path(os.environ.get("FIXTURE_OTP_FILE", "/var/lib/bughunt/state/fixture-otp.json"))
COOKIE = "sid=fixture-multistep-session-token"
EMAIL = "tester@example.test"
PASSWORD = "fixture-password"
OTP = "482913"
SESSIONS: set[str] = set()
PENDING: dict[str, str] = {}

EMAIL_PAGE = """<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in to your account</h1>
<form method="post" action="/login">
<label for="email">Email</label>
<input type="email" id="email" name="email" autocomplete="username" placeholder="Enter your email">
<button type="submit">Next</button>
</form></body></html>"""

PASSWORD_PAGE = """<!doctype html><html><head><title>Password</title></head><body>
<h1>Enter your password</h1>
<form method="post" action="/password">
<label for="password">Password</label>
<input type="password" id="password" name="password" autocomplete="current-password" placeholder="Enter your password">
<button type="submit">Sign in</button>
</form></body></html>"""

OTP_PAGE = """<!doctype html><html><head><title>Verify your identity</title></head><body>
<h1>Check your email</h1>
<p>We sent a 6-digit verification code to your email address.</p>
<form method="post" action="/otp">
<label for="otp">Verification code</label>
<input id="otp" name="otp" autocomplete="one-time-code" inputmode="numeric" maxlength="6" placeholder="6-digit code">
<button type="submit">Verify</button>
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "FixtureHTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str, headers: dict | None = None,
              content_type: str = "text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("content-type", content_type)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def _authed(self) -> bool:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("sid="):
                return part[4:] in SESSIONS
        return False

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            return self._send(200, EMAIL_PAGE)
        if parsed.path == "/password":
            if PENDING.get("email") != EMAIL:
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, PASSWORD_PAGE)
        if parsed.path == "/otp":
            if PENDING.get("password") != PASSWORD:
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, OTP_PAGE)
        if parsed.path == "/private":
            if not self._authed():
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, "<html><body><h1>Welcome owner</h1>"
                                   "<p>multi-step authenticated dashboard</p></body></html>")
        if parsed.path == "/check":
            if not self._authed():
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, "session ok")
        if parsed.path == "/search":
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            return self._send(200, f"<html><body>Results for {q}</body></html>")
        if parsed.path.startswith("/api/user/"):
            if not self._authed():
                return self._send(401, json.dumps({"error": "unauthorized"}),
                                  content_type="application/json")
            uid = parsed.path.rsplit("/", 1)[-1]
            return self._send(200, json.dumps({"id": uid,
                                               "email": f"user{uid}@example.test",
                                               "role": "user"}),
                              content_type="application/json")
        if parsed.path == "/health":
            return self._send(200, "ok")
        return self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        form = urllib.parse.parse_qs(body)
        if self.path == "/login":
            email = (form.get("email") or [""])[0]
            PENDING.clear()
            PENDING["email"] = email
            if email != EMAIL:
                return self._send(401, EMAIL_PAGE)
            return self._send(302, "", {"Location": "/password"})
        if self.path == "/password":
            password = (form.get("password") or [""])[0]
            PENDING["password"] = password
            if password != PASSWORD:
                return self._send(401, PASSWORD_PAGE)
            OTP_FILE.parent.mkdir(parents=True, exist_ok=True)
            OTP_FILE.write_text(json.dumps({
                "target": "fixture.local", "account": "primary",
                "code": OTP, "created_at": time.time(),
            }))
            os.chmod(OTP_FILE, 0o600)
            PENDING["otp_issued"] = str(time.time())
            return self._send(302, "", {"Location": "/otp"})
        if self.path == "/otp":
            code = (form.get("otp") or [""])[0]
            if code != OTP or "otp_issued" not in PENDING:
                return self._send(401, OTP_PAGE)
            token = COOKIE.split("=", 1)[1]
            SESSIONS.add(token)
            PENDING.clear()
            return self._send(302, "", {"Location": "/private", "Set-Cookie": COOKIE})
        return self._send(404, "not found")


def run():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/var/lib/bughunt/fixture-tls/server.crt",
                        "/var/lib/bughunt/fixture-tls/server.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"https fixture on https://fixture.local:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    run()
