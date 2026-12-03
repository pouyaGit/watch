"""Local HTTPS fixture for the optional Dell Playwright backend.

It mirrors the selectors of the proven Hermes Dell flow:

    #SignInModel_EmailAddress, input[name="ImageText"], #btnContinue,
    #userPwd_UserInputSecret, #btnSignIn,
    #otpBoxmfaOtpBox1..6, #btnVerify,
    addpasskey -> addmobile -> myaccount

It is test-only.  The passwords are fake and are also written to a test Vault
entry by the test; the OTP is written to the existing fixture OTP file.
"""
from __future__ import annotations

import json
import os
import ssl
import struct
import urllib.parse
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "fixture.local"
PORT = int(os.environ.get("DELL_PLAYWRIGHT_FIXTURE_PORT", "8803"))
OTP_FILE = Path(os.environ.get("FIXTURE_OTP_FILE", "/var/lib/bughunt/state/fixture-otp.json"))
ACCOUNTS = {
    "alpha@example.test": {
        "label": "pw-alpha",
        "password": "  Alpha Fake P@ss-\u0394-01  ",
        "otp": "731944",
        "probe": "alpha",
    },
    "beta@example.test": {
        "label": "pw-beta",
        "password": "Beta Fake P@ss-02",
        "otp": "482913",
        "probe": "beta",
    },
}
CAPTCHA = "ABCDE"
SESSIONS: dict[str, dict] = {}


def _png(width: int = 160, height: int = 50) -> bytes:
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            if 6 < x < width - 6 and 6 < y < height - 6:
                row.extend((245, 245, 245))
            else:
                row.extend((20, 20, 20))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data +
                struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


CAPTCHA_PNG = _png()


def _session(handler) -> dict | None:
    cookie = handler.headers.get("Cookie") or ""
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith("sid="):
            return SESSIONS.get(part[4:])
    return None


def _cookie(name: str, value: str) -> str:
    return f"{name}={value}; Path=/; Secure; SameSite=Lax"


class Handler(BaseHTTPRequestHandler):
    server_version = "DellPlaywrightFixture/1.0"

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str | bytes, headers: dict | None = None,
              content_type: str = "text/html; charset=utf-8"):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _login_page(self, error: str = "") -> str:
        return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Sign In | Dell US</title></head><body>
<h1>Sign In</h1>
<form method="post" action="/login">
  <label for="SignInModel_EmailAddress">Email or Mobile Number</label>
  <input id="SignInModel_EmailAddress" name="email" type="email" autocomplete="username">
  <p>Please enter the characters that appear in the image.</p>
  <img id="captcha-image-test" src="/captcha.png" alt="CAPTCHA">
  <button type="button" id="btnrefresh">Refresh</button>
  <label for="imageText">Enter the text displayed above</label>
  <input id="imageText" name="ImageText" type="text" autocomplete="off">
  <p id="error" role="alert">{error}</p>
  <button id="btnContinue" type="submit">Continue</button>
</form>
<p>Don't have a Dell account? Create an account</p>
</body></html>"""

    def _password_page(self, error: str = "") -> str:
        return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Verify Your Identity | Dell US</title></head><body>
<h1>Verify Your Identity</h1>
<form method="post" action="/password">
  <label for="userPwd_UserInputSecret">Password</label>
  <input id="userPwd_UserInputSecret" name="password" type="password"
         autocomplete="current-password">
  <p id="error" role="alert">{error}</p>
  <button id="btnSignIn" type="submit">Sign In</button>
</form></body></html>"""

    def _mfa_page(self, error: str = "") -> str:
        boxes = "".join(
            f'<input id="otpBoxmfaOtpBox{n}" name="otp{n}" inputmode="numeric" maxlength="1">'
            for n in range(1, 7))
        return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Verify your identity | Dell US</title></head><body>
<h1>Verify your identity</h1>
<p>We sent a 6-digit code to your email address.</p>
<form method="post" action="/mfa">{boxes}
  <p id="error" role="alert">{error}</p>
  <button id="btnVerify" type="submit">Verify</button>
</form></body></html>"""

    def _final_page(self, email: str) -> str:
        return f"""<!doctype html><html><head><meta charset="utf-8">
<title>My Account | Dell US</title></head><body>
<h1>My Account</h1>
<p>Signed in as {email}</p>
<label for="trusted">Don't ask for codes on this device</label>
<input id="trusted" type="checkbox">
<a href="/private">Private area</a>
</body></html>"""

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        session = _session(self)
        if path == "/captcha.png":
            return self._send(200, CAPTCHA_PNG, content_type="image/png")
        if path in ("/myaccount/en-us", "/myaccount/en-us/overview"):
            if session and session.get("stage") == "authenticated":
                return self._send(200, self._final_page(session["email"]))
            return self._send(200, self._login_page())
        if path == "/myaccount/en-us/overview-anon":
            if not session or session.get("stage") != "authenticated":
                return self._send(200, self._login_page())
            return self._send(200, """<!doctype html><html><head>
                <title>My Account | Dell US</title></head><body>
                <h1>My Account</h1><p>Welcome back</p>
                <a href="/private">Private area</a></body></html>""")
        if path == "/account/api/me":
            if not session or session.get("stage") != "authenticated":
                return self._send(401, '{"error":"not authenticated"}',
                                  content_type="application/json")
            return self._send(200, json.dumps({"email": session["email"]}),
                              content_type="application/json")
        if path == "/account/api/anonymous":
            if not session or session.get("stage") != "authenticated":
                return self._send(401, '{"error":"not authenticated"}',
                                  content_type="application/json")
            return self._send(200, '{"account":"unknown"}',
                              content_type="application/json")
        if path == "/test-login":
            email = (urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query).get("email") or [""])[0]
            if email not in ACCOUNTS:
                return self._send(400, "unknown fixture account")
            sid = uuid.uuid4().hex
            SESSIONS[sid] = {"email": email, "stage": "authenticated",
                             "probe": ACCOUNTS[email]["probe"]}
            return self._send(302, "", {
                "Location": "/myaccount/en-us/overview",
                "Set-Cookie": _cookie("sid", sid),
            })
        if path == "/password":
            if not session or session.get("stage") != "password":
                return self._send(302, "", {"Location": "/myaccount/en-us"})
            return self._send(200, self._password_page())
        if path == "/di/trustelevation/mfa":
            if not session or session.get("stage") != "mfa":
                return self._send(302, "", {"Location": "/myaccount/en-us"})
            return self._send(200, self._mfa_page())
        if path == "/di/trustelevation/addpasskey":
            if not session or session.get("stage") != "addpasskey":
                return self._send(302, "", {"Location": "/myaccount/en-us"})
            return self._send(200, """<html><body><h1>Add a passkey</h1>
                <a href="/di/trustelevation/addmobile">mot de passe</a></body></html>""")
        if path == "/di/trustelevation/addmobile":
            if not session or session.get("stage") not in {"addpasskey", "addmobile"}:
                return self._send(302, "", {"Location": "/myaccount/en-us"})
            session["stage"] = "addmobile"
            return self._send(200, """<html><body><h1>Add a mobile number</h1>
                <form method="post" action="/addmobile">
                <button id="btnSkip_AddMobilePage" type="submit">Skip</button>
                </form></body></html>""")
        if path == "/private":
            if not session or session.get("stage") != "authenticated":
                return self._send(302, "", {"Location": "/myaccount/en-us"})
            return self._send(200, f"<html><body>private for {session['email']}</body></html>")
        if path == "/probe":
            probe = (session or {}).get("probe", "")
            return self._send(200, probe, content_type="text/plain")
        if path == "/denied":
            return self._send(403, """<!doctype html><html><head>
                <title>Access Denied</title></head><body>
                <h1>Access Denied</h1>
                <p>You don't have permission to access this server.</p>
                </body></html>""")
        if path == "/empty":
            return self._send(200, "<html><body>Unexpected page</body></html>")
        if path == "/health":
            return self._send(200, "ok", content_type="text/plain")
        return self._send(404, "not found")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"),
                                     keep_blank_values=True)
        session = _session(self)
        if path == "/login":
            email = (form.get("email") or [""])[0].strip()
            captcha = (form.get("ImageText") or [""])[0].strip()
            account = ACCOUNTS.get(email)
            if not account or captcha.upper() != CAPTCHA:
                return self._send(401, self._login_page("Invalid captcha or email"))
            sid = uuid.uuid4().hex
            SESSIONS[sid] = {"email": email, "stage": "password",
                             "probe": account["probe"]}
            return self._send(302, "", {
                "Location": "/password",
                "Set-Cookie": _cookie("sid", sid),
            })
        if path == "/password":
            if not session or session.get("stage") != "password":
                return self._send(401, self._password_page("session expired"))
            account = ACCOUNTS.get(session["email"])
            password = (form.get("password") or [""])[0]
            if not account or password != account["password"]:
                return self._send(401, self._password_page("Please check your login credentials"))
            session["stage"] = "mfa"
            OTP_FILE.parent.mkdir(parents=True, exist_ok=True)
            OTP_FILE.write_text(json.dumps({
                "target": "fixture.local",
                "account": account["label"],
                "code": account["otp"],
            }))
            os.chmod(OTP_FILE, 0o600)
            return self._send(302, "", {"Location": "/di/trustelevation/mfa"})
        if path == "/mfa":
            if not session or session.get("stage") != "mfa":
                return self._send(401, self._mfa_page("session expired"))
            account = ACCOUNTS.get(session["email"])
            code = "".join((form.get(f"otp{n}") or [""])[0] for n in range(1, 7))
            if not account or code != account["otp"]:
                return self._send(401, self._mfa_page("The code does not match"))
            session["stage"] = "addpasskey"
            return self._send(302, "", {"Location": "/di/trustelevation/addpasskey"})
        if path == "/addmobile":
            if not session or session.get("stage") != "addmobile":
                return self._send(401, "not on addmobile")
            session["stage"] = "authenticated"
            return self._send(302, "", {"Location": "/myaccount/en-us"})
        return self._send(404, "not found")


def run():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/var/lib/bughunt/fixture-tls/server.crt",
                        "/var/lib/bughunt/fixture-tls/server.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"https Dell Playwright fixture on https://{HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    run()
