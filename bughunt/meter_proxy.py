"""Loopback metering transport for Task-bound Dalfox/Nuclei runs.

The production Guard CONNECT tunnel is a blind TLS relay: it sees one tunnel
regardless of how many HTTP requests the scanner sends through it.  A scanner
therefore cannot use that tunnel when the owner has bound the run to a
per-request Task envelope.

This process is the missing transport.  It accepts the scanner's ordinary
HTTP proxy requests, enforces the armed envelope, and forwards exactly one
absolute-form URL to the Guard's forward-proxy endpoint for every request.
The Guard remains authoritative for live scope, Task ownership and budget;
this process only makes the exchanges visible and countable.

No TLS interception is needed: the Task Runner points the scanner at an
``http://`` copy of an ``https://`` surface.  The proxy lifts the scheme back
to ``https`` before the Guard exchange, so the target still receives TLS.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import socketserver
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, urlunsplit

ARM_TTL_SECONDS = int(os.environ.get("BUGHUNT_METER_ARM_TTL", "900"))
MAX_BODY = 2 * 1024 * 1024
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "content-length", "host",
}
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass
class Arm:
    run_id: str
    task_id: str
    role: str
    host: str
    scheme: str
    limit: int
    forwarded: int = 0
    refused: int = 0
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + ARM_TTL_SECONDS)
    notes: list[str] = field(default_factory=list)

    def expired(self) -> bool:
        return time.time() > self.expires_at


ARMS: dict[str, Arm] = {}
ARM_LOCK = threading.Lock()


def _arm_for_host(host: str) -> Arm | None:
    with ARM_LOCK:
        arm = ARMS.get(host)
        if arm and arm.expired():
            ARMS.pop(host, None)
            return None
        return arm


def _arm_for_task(task_id: str, run_id: str) -> Arm | None:
    with ARM_LOCK:
        for arm in list(ARMS.values()):
            if arm.expired():
                ARMS.pop(arm.host, None)
                continue
            if arm.task_id == task_id and (not run_id or arm.run_id == run_id):
                return arm
    return None


def _public(arm: Arm) -> dict:
    return {
        "ok": True, "run_id": arm.run_id, "task_id": arm.task_id,
        "host": arm.host, "scheme": arm.scheme, "limit": arm.limit,
        "forwarded": arm.forwarded, "refused": arm.refused,
        "remaining": max(0, arm.limit - arm.forwarded),
        "expires_in": max(0, int(arm.expires_at - time.time())),
        "role": arm.role,
    }


class MeterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "WatchMeter/1"
    sys_version = ""

    # -- small response helpers -------------------------------------------------
    def log_message(self, fmt: str, *args) -> None:
        # Keep the journal useful without a second log file.  Query strings are
        # omitted from request logs so scanner payloads are not sprayed around.
        return

    def _send(self, status: int, body: bytes, content_type: str = "application/json",
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()

    def _json(self, status: int, payload: dict,
              extra: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json", extra)

    # -- request body -----------------------------------------------------------
    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > MAX_BODY:
            raise ValueError("body_too_large")
        return self.rfile.read(length) if length else b""

    # -- control plane ----------------------------------------------------------
    def _control(self, target: str) -> bool:
        parsed = urlsplit(target)
        if parsed.path == "/__watch_meter":
            if self.command != "GET":
                self._json(405, {"ok": False, "error": "GET required"})
                return True
            query = parse_qs(parsed.query)
            task_id = (query.get("task_id") or [""])[0]
            run_id = (query.get("run_id") or [""])[0]
            arm = _arm_for_task(task_id, run_id) if task_id else None
            if not arm:
                self._json(404, {"ok": False, "error": "not_armed"})
            else:
                self._json(200, _public(arm))
            return True
        if parsed.path == "/__watch_meter/arm":
            if self.command != "POST":
                self._json(405, {"ok": False, "error": "POST required"})
                return True
            try:
                payload = json.loads(self._body().decode("utf-8", "replace") or "{}")
            except (ValueError, TypeError):
                self._json(400, {"ok": False, "error": "invalid_json"})
                return True
            task_id = str(payload.get("task_id") or "").strip()
            run_id = str(payload.get("run_id") or "").strip()
            role = str(payload.get("role") or "").strip()
            host = str(payload.get("host") or "").strip().lower().rstrip(".")
            scheme = str(payload.get("scheme") or "https").lower()
            try:
                limit = max(1, int(payload.get("limit") or 0))
            except (TypeError, ValueError):
                limit = 0
            if not task_id or not run_id or not role or not host or not limit:
                self._json(400, {"ok": False,
                                 "error": "task_id, run_id, role, host, limit required"})
                return True
            if not SAFE_HOST_RE.match(host):
                self._json(400, {"ok": False, "error": "invalid_host"})
                return True
            if scheme not in {"http", "https"}:
                self._json(400, {"ok": False, "error": "invalid_scheme"})
                return True
            ttl = payload.get("ttl_seconds")
            with ARM_LOCK:
                existing = ARMS.get(host)
                if existing and not existing.expired() and (
                        existing.task_id != task_id or existing.run_id != run_id):
                    self._json(409, {"ok": False, "error": "host_already_armed",
                                     "task_id": existing.task_id,
                                     "run_id": existing.run_id})
                    return True
                arm = Arm(run_id=run_id, task_id=task_id, role=role,
                          host=host, scheme=scheme, limit=limit)
                try:
                    arm.expires_at = time.time() + max(30, int(ttl or ARM_TTL_SECONDS))
                except (TypeError, ValueError):
                    pass
                ARMS[host] = arm
            self._json(200, _public(arm))
            return True
        if parsed.path == "/__watch_meter/disarm":
            if self.command != "POST":
                self._json(405, {"ok": False, "error": "POST required"})
                return True
            try:
                payload = json.loads(self._body().decode("utf-8", "replace") or "{}")
            except (ValueError, TypeError):
                payload = {}
            task_id = str(payload.get("task_id") or "").strip()
            with ARM_LOCK:
                removed = [host for host, arm in ARMS.items()
                           if arm.task_id == task_id]
                for host in removed:
                    ARMS.pop(host, None)
            self._json(200, {"ok": True, "disarmed": len(removed)})
            return True
        return False

    # -- forwarding -------------------------------------------------------------
    def _proxy(self) -> None:
        target = self.path
        if self._control(target):
            return
        if self.command == "CONNECT":
            self._json(405, {"ok": False,
                             "error": "CONNECT is not used by the metered transport"})
            return
        parsed = urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            self._json(400, {"ok": False, "error": "absolute_url_required"})
            return
        host = parsed.hostname.lower().rstrip(".")
        arm = _arm_for_host(host)
        if not arm:
            self._json(407, {"ok": False, "error": "no_armed_envelope_for_host"})
            return
        if arm.forwarded >= arm.limit:
            with ARM_LOCK:
                arm.refused += 1
            self._json(429, {"ok": False, "error": "request_limit_reached",
                             "forwarded": arm.forwarded, "limit": arm.limit},
                       {"X-Watch-Meter-Limit": str(arm.limit)})
            return
        try:
            body = self._body()
        except ValueError:
            self._json(413, {"ok": False, "error": "body_too_large"})
            return
        # Count before the forward: a failed/ambiguous delivery still left the
        # process and must consume the envelope, exactly as the Guard does.
        with ARM_LOCK:
            if arm.expired():
                ARMS.pop(arm.host, None)
                self._json(403, {"ok": False, "error": "arm_expired"})
                return
            arm.forwarded += 1
            forwarded = arm.forwarded
        if arm.scheme == "https" and parsed.scheme == "http":
            guard_url = urlunsplit(("https", parsed.netloc,
                                    parsed.path or "/", parsed.query, ""))
        else:
            guard_url = urlunsplit((arm.scheme, parsed.netloc,
                                    parsed.path or "/", parsed.query, ""))
        headers = {key: value for key, value in self.headers.items()
                   if key.lower() not in HOP_HEADERS}
        headers["Host"] = parsed.netloc
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(
            f"{arm.task_id}:{arm.role}".encode()).decode()
        headers["Connection"] = "close"
        headers["X-Watch-Meter-Forwarded"] = str(forwarded)
        started = time.monotonic()
        status = 502
        try:
            conn = http.client.HTTPConnection(
                self.server.guard_host, self.server.guard_port,
                timeout=float(os.environ.get("BUGHUNT_METER_UPSTREAM_TIMEOUT", "60")))
            try:
                conn.request(self.command, guard_url, body=body or None,
                             headers=headers)
                response = conn.getresponse()
                status = response.status
                payload = response.read()
                reason = response.reason or ""
                out_headers = [(key, value) for key, value in response.getheaders()
                               if key.lower() not in HOP_HEADERS | {"content-length"}]
            finally:
                conn.close()
            self.send_response(status, reason)
            for key, value in out_headers:
                if key.lower() == "content-length":
                    continue
                if key.lower() == "location" and arm.scheme == "https":
                    # Keep a same-host redirect inside the metered transport.
                    # The scanner sees http://, sends another proxy request,
                    # and the proxy restores https for the Guard exchange.
                    target = urlsplit(value)
                    if (target.scheme == "https" and
                            (target.hostname or "").lower() == arm.host):
                        value = urlunsplit(("http", target.netloc,
                                            target.path or "/", target.query,
                                            target.fragment))
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.send_header("X-Watch-Meter-Forwarded", str(forwarded))
            self.send_header("X-Watch-Meter-Limit", str(arm.limit))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            self.wfile.flush()
        except Exception as exc:
            self._json(502, {"ok": False, "error": "guard_transport_failed",
                             "detail": type(exc).__name__,
                             "forwarded": forwarded})
        finally:
            _audit({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "task_id": arm.task_id, "run_id": arm.run_id,
                    "role": arm.role, "method": self.command,
                    "host": host, "path": parsed.path or "/",
                    "scheme": arm.scheme, "status": status,
                    "forwarded": forwarded, "limit": arm.limit,
                    "elapsed_ms": round((time.monotonic() - started) * 1000)})

    do_GET = _proxy
    do_HEAD = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_PATCH = _proxy
    do_DELETE = _proxy
    do_OPTIONS = _proxy
    do_CONNECT = _proxy


def _audit(row: dict) -> None:
    path = os.environ.get("BUGHUNT_METER_AUDIT_LOG", "").strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass


class MeterServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, guard_host: str, guard_port: int):
        self.guard_host = guard_host
        self.guard_port = guard_port
        super().__init__(address, handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Watch metered scanner proxy")
    parser.add_argument("--listen", default="127.0.0.1:8898")
    parser.add_argument("--guard", default="127.0.0.1:8899")
    args = parser.parse_args()
    host, _, port_text = args.listen.rpartition(":")
    guard_host, _, guard_port_text = args.guard.rpartition(":")
    server = MeterServer((host or "127.0.0.1", int(port_text)),
                         MeterHandler, guard_host=guard_host or "127.0.0.1",
                         guard_port=int(guard_port_text))
    print(f"watch meter proxy listening on {host}:{port_text} -> guard "
          f"{guard_host}:{guard_port_text}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
