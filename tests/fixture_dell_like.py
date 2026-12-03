"""Dell-like HTTPS login fixture for secure-injection regression tests.

This fixture is local and test-only.  It models the two details that matter for
the Dell investigation:

* a multi-step sign-in (email -> password -> step-up code), and
* a password field whose submitted value is checked against a framework state
  that is updated only from the browser's ``input`` event.

The password is a non-real test value with leading/trailing spaces and a
non-ASCII character, so a trim or an encoding change fails the test.

Run:
    /opt/watch/bug-hunters/.venv/bin/python tests/fixture_dell_like.py
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "fixture.local"
PORT = int(os.environ.get("DELL_FIXTURE_PORT", "8801"))
EMAIL = "tester@example.test"
PASSWORD = "  Fixture P@ss-\u0394-09  "
OTP = "731944"
STATE: dict[str, object] = {
    "email": None,
    "password": None,
    "submissions": 0,
    "events": [],
    "step": "login",
}


LOGIN_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Sign In | Dell-like fixture</title></head><body>
<h1>Sign In</h1>
<form id="f" method="post" action="/login">
  <label for="email">Email or Mobile Number</label>
  <input id="email" name="email" type="email" autocomplete="username">
  <button id="next" type="submit">Continue</button>
</form></body></html>"""

PASSWORD_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Verify Your Identity | Dell-like fixture</title></head><body>
<h1>Verify Your Identity</h1>
<p id="who">Sign In as tester@example.test</p>
<form id="f" method="post" action="/password">
  <label for="pwd">Password</label>
  <input id="userPwd_UserInputSecret" name="userPwd_UserInputSecret"
         type="password" autocomplete="current-password">
  <input id="events" name="events" type="hidden">
  <p id="err" role="alert"></p>
  <button id="signin" type="submit" disabled>Sign In</button>
</form>
<script>
(function () {
  const input = document.getElementById('userPwd_UserInputSecret');
  const button = document.getElementById('signin');
  const error = document.getElementById('err');
  // A controlled component: state changes only when the input event fires.
  let state = '';
  window.__fixture = {events: [], state: () => state};
  const note = (name) => window.__fixture.events.push({name, value: input.value, state});
  input.addEventListener('beforeinput', () => note('beforeinput'));
  input.addEventListener('input', () => {
    state = input.value;
    button.disabled = state.length === 0;
    note('input');
  });
  input.addEventListener('keydown', () => note('keydown'));
  document.getElementById('f').addEventListener('submit', (event) => {
    note('submit');
    document.getElementById('events').value = JSON.stringify(window.__fixture.events);
    if (state !== input.value) {
      event.preventDefault();
      error.textContent = 'framework state mismatch';
    }
  });
})();
</script></body></html>"""

OTP_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Step-up verification | Dell-like fixture</title></head><body>
<h1>Verify your identity</h1>
<p>We sent a 6-digit code to your email address.</p>
<form id="f" method="post" action="/otp">
  <label for="otp">Verification code</label>
  <input id="otp" name="otp" autocomplete="one-time-code" inputmode="numeric" maxlength="6">
  <button type="submit">Verify</button>
</form></body></html>"""

PREMIER_ERROR_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Dell Technologies || My Account - Store Selector</title></head><body>
<h1>Something went wrong</h1>
<p id="err_description">Please check your login credentials and try again. If you are
still unable to access your Premier account, it could be because: 1. You have not
been added to your company’s Premier account. 2. Your company does not have a
Premier account. 3. SSO (Single Sign-On): If using SSO please make sure you are
logged out of your Dell.com consumer account and use the “Premier Sign In” option
from the Dell.com “Sign In” menu.</p></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "DellLikeFixture/1.0"

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str, headers: dict | None = None,
              content_type: str = "text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("content-type", content_type)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            return self._send(200, LOGIN_PAGE)
        if path == "/password":
            if STATE.get("step") != "password":
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, PASSWORD_PAGE)
        if path == "/stepup":
            if STATE.get("step") != "stepup":
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, OTP_PAGE)
        if path == "/error":
            # The exact kind of page Dell's Premier store selector rendered.
            return self._send(200, PREMIER_ERROR_PAGE)
        if path == "/private":
            return self._send(200, "<h1>Authenticated dashboard</h1>")
        if path == "/state":
            return self._send(200, json.dumps(STATE, ensure_ascii=False),
                              content_type="application/json")
        if path == "/health":
            return self._send(200, "ok")
        return self._send(404, "not found")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if path == "/events":
            try:
                payload = json.loads(raw.decode("utf-8"))
                STATE["events"] = payload.get("events") or []
            except Exception:
                pass
            return self._send(204, "")
        form = urllib.parse.parse_qs(raw.decode("utf-8"), keep_blank_values=True)
        if path == "/login":
            STATE["email"] = (form.get("email") or [""])[0]
            if STATE["email"] != EMAIL:
                return self._send(401, LOGIN_PAGE)
            STATE["step"] = "password"
            return self._send(302, "", {"Location": "/password"})
        if path == "/password":
            value = (form.get("userPwd_UserInputSecret") or [""])[0]
            STATE["password"] = value
            try:
                STATE["events"] = json.loads((form.get("events") or ["[]"])[0])
            except Exception:
                STATE["events"] = []
            STATE["submissions"] = int(STATE["submissions"]) + 1
            if value != PASSWORD:
                STATE["step"] = "password"
                return self._send(401, PASSWORD_PAGE)
            STATE["step"] = "stepup"
            return self._send(302, "", {"Location": "/stepup"})
        if path == "/otp":
            code = (form.get("otp") or [""])[0]
            if code != OTP:
                return self._send(401, OTP_PAGE)
            STATE["step"] = "private"
            return self._send(302, "", {"Location": "/private"})
        return self._send(404, "not found")


def run():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/var/lib/bughunt/fixture-tls/server.crt",
                        "/var/lib/bughunt/fixture-tls/server.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"https Dell-like fixture on https://{HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    run()
