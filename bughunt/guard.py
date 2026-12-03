"""Agent-side bindings for the root-owned execution boundary.

Agents keep choosing what to test.  These helpers only make the destination,
budget and evidence checks apply to the transport they chose.  No task-specific
scan script or endpoint is embedded here.
"""
from __future__ import annotations

import json
import os
import socket
import urllib.request
import urllib.error
from pathlib import Path

BROKER_KEY = Path('/etc/bughunt/broker-guard.key')
BROKER_PATH = '/__watch_guard_broker_request'
AUTH_REQUEST_VERSION = 'task-bound-auth-v1'


def request_digest(spec: dict) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=False).encode()).hexdigest()


def request_plan_command(spec: dict) -> str:
    """A native, metadata-only command attests these exact request parameters."""
    import shlex
    command = ['/opt/watch/bug-hunters/bin/bb', 'auth', 'request',
        '--task-id', spec['task_id'], '--target', spec['target'],
        '--account', spec['account'], '--method', spec['method'], '--url', spec['url'],
        '--max-bytes', str(spec['max_bytes']), '--approval-sha256', request_digest(spec), '--prepare']
    if spec.get('headers'):
        command += ['--headers-json', json.dumps(spec['headers'],sort_keys=True,separators=(',',':'))]
    if spec.get('body') is not None:
        command += ['--body', spec['body']]
    if spec.get('follow_redirects'):
        command += ['--follow-redirects']
    return shlex.join(command)


class AdmissionDenied(RuntimeError):
    def __init__(self, code: str, status: int = 403):
        super().__init__(code)
        self.code, self.status = code, status


def broker_exchange(binding: dict, *, headers: dict | None = None,
                    body: bytes | None = None, check_only: bool = False) -> dict:
    """Root Broker -> existing Guard. Never fall back to a target transport."""
    import base64
    import stat

    if os.geteuid() != 0:
        raise AdmissionDenied('root_broker_transport_required')
    try:
        fd = os.open(BROKER_KEY, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(fd)
            if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
                raise OSError('unsafe Broker/Guard key permissions')
            key = os.read(fd, 256).decode().strip()
        finally:
            os.close(fd)
        payload = {**binding, 'mode': 'check' if check_only else 'request',
                   'headers': headers or {},
                   'body_b64': base64.b64encode(body or b'').decode()}
        req = urllib.request.Request(PROXY_URL + BROKER_PATH,
            data=json.dumps(payload).encode(), method='POST',
            headers={'Content-Type': 'application/json', 'X-Watch-Broker-Key': key})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=60) as response:
            result = json.load(response)
        if result.get('version') != AUTH_REQUEST_VERSION or result.get('decision') != 'ADMITTED':
            raise AdmissionDenied('guard_admission_unverified', 503)
        return result
    except urllib.error.HTTPError as error:
        try:
            code = json.load(error).get('error', 'guard_request_denied')
        except (ValueError, TypeError):
            code = 'guard_request_denied'
        raise AdmissionDenied(str(code), error.code) from None
    except AdmissionDenied:
        raise
    except Exception:
        raise AdmissionDenied('guard_unavailable_no_direct_fallback', 503) from None

PROXY_HOST = os.environ.get("WATCH_GUARD_PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("WATCH_GUARD_PROXY_PORT", "8899"))
PROXY_URL = f"http://{PROXY_HOST}:{PROXY_PORT}"
HEALTH_PATH = "/__watch_guard_health"


def enabled() -> bool:
    """The guard is active when its socket is reachable."""
    try:
        with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=1.5):
            return True
    except OSError:
        return False


def _role() -> str:
    return os.environ.get("WATCH_AGENT_ROLE", "").strip()


def role() -> str:
    return _role() or "unknown"


def proxies_for(task_id: str, *, role: str | None = None) -> dict[str, str] | None:
    """Per-Task proxy credentials understood by ``requests`` and ``curl``.

    The password is the caller's WATCH_* role.  The guard checks it against the
    Task role, so an Agent cannot spend another specialist's Task by editing a
    prompt or passing only a Task ID.
    """
    if not task_id:
        return None
    credential = role or _role() or "unknown"
    value = f"http://{task_id}:{credential}@{PROXY_HOST}:{PROXY_PORT}"
    return {"http": value, "https": value}


def proxy_argument(task_id: str, *, role: str | None = None) -> str:
    """Proxy URL for Go scanners (Dalfox/Nuclei) and ``curl -x``."""
    credential = role or _role() or "unknown"
    return f"http://{task_id}:{credential}@{PROXY_HOST}:{PROXY_PORT}"


def proxy_env(task_id: str) -> dict[str, str]:
    value = proxy_argument(task_id)
    return {
        "HTTP_PROXY": value, "HTTPS_PROXY": value, "ALL_PROXY": value,
        "NO_PROXY": "127.0.0.1,localhost,::1",
        "NO_PROXY_LOWER": "127.0.0.1,localhost,::1",
    }


def usage(task_id: str) -> dict:
    """Read the authoritative request accounting for a Task."""
    try:
        with urllib.request.urlopen(
                f"http://{PROXY_HOST}:{PROXY_PORT}/__watch_guard_usage?"
                f"task_id={task_id}", timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8", "replace") or "{}")
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def health() -> dict:
    """Unauthenticated liveness/read-only view of the guard process."""
    try:
        with urllib.request.urlopen(
                f"http://{PROXY_HOST}:{PROXY_PORT}{HEALTH_PATH}", timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8", "replace") or "{}")
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
