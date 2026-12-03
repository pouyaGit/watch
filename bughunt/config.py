"""Configuration for the Watch bug-hunter agent team.

Secrets live in /etc/bughunt/*.env and are never written to reports, logs or
agent prompts.  Agents (user ``openbot``) read the same file, but the database
user it names has only ``read`` on ``watch`` and ``readWrite`` on ``bughunt``.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(os.environ.get("BUGHUNT_ROOT", "/opt/watch/bug-hunters"))
REPORTS = Path(os.environ.get("BUGHUNT_REPORTS", "/opt/watch/reports/bug-hunters"))
STATE = Path(os.environ.get("BUGHUNT_STATE", "/var/lib/bughunt"))
ETC = Path(os.environ.get("BUGHUNT_ETC", "/etc/bughunt"))
VAULT = Path(os.environ.get("BUGHUNT_VAULT", str(STATE / "vault")))
PROFILES = Path(os.environ.get("BUGHUNT_PROFILES", str(STATE / "profiles")))
SESSIONS = Path(os.environ.get("BUGHUNT_SESSIONS", str(STATE / "state")))

ENV_FILES = (
    Path("/etc/bughunt/agent.env"),
    Path("/etc/bughunt/service.env"),
)

DEFAULTS = {
    "BUGHUNT_DB": "bughunt",
    "WATCH_DB": "watch",
    "BUGHUNT_MAX_RUNNING": "2",
    "BUGHUNT_MAX_PER_PROGRAM": "1",
    "BUGHUNT_TASK_TIMEOUT_MINUTES": "45",
    "BUGHUNT_TASK_MAX_ATTEMPTS": "2",
    "BUGHUNT_DISPATCH_PER_TICK": "2",
    "BUGHUNT_AUTH_OVERFLOW": "1",
    "BUGHUNT_DISPATCH_RECOVERY_SECONDS": "120",
    # Artificial daily task caps are disabled. 0 means unlimited. Optional
    # owner-set caps still work when given a positive value.
    "BUGHUNT_MAX_TASKS_PER_DAY": "0",
    "BUGHUNT_MAX_WORK_MINUTES_PER_DAY": "0",
    "BUGHUNT_MAX_TASKS_PER_HOST_PER_DAY": "0",
    "BUGHUNT_PROGRAM_DAILY_CAP_DEFAULT": "0",
    "BUGHUNT_PROGRAM_DAILY_CAPS": "",
    # Queue depth is a throughput target, not a daily budget. The scheduler
    # refills it after every dispatch as long as valid hypotheses exist.
    "BUGHUNT_READY_TARGET": "8",
    "BUGHUNT_BATCH_MAX": "8",
    "BUGHUNT_SESSION_VERIFY_BUDGET": "12",
    "BUGHUNT_SCAN_WINDOW": "20000",
    "BUGHUNT_PRIORITY_WEIGHTS":
        "business_impact=25,existence=25,auth_context=20,testability=15,"
        "freshness=10,coverage=5",
    "BUGHUNT_RESEARCH_TASK_INTERVAL_HOURS": "6",
    # Bounded discovery from existing recon: at most two open tasks and a
    # small read-only candidate list per task.  This is not a wordlist scan.
    "BUGHUNT_DISCOVERY_MAX_OPEN": "2",
    "BUGHUNT_DISCOVERY_MAX_PATHS": "12",
    "BUGHUNT_DISCOVERY_MAX_PER_DAY": "12",
    "BUGHUNT_DISCOVERY_INTERVAL_HOURS": "12",
    "BUGHUNT_DISCOVERY_REFRESH_HOURS": "12",
    # Dell's browser-bound session maintenance is deliberately infrequent and
    # closes its Chromium context after each pass; two idle contexts otherwise
    # pin ~1 GB of RSS in the Broker cgroup.
    "BUGHUNT_DELL_MAINTENANCE_SECONDS": "1800",
    # Production scanners must be attached to an admitted Task.  The legacy
    # unbound pilot remains readable in tool_runs but cannot start new work.
    "BUGHUNT_TOOL_REQUIRE_TASK": "1",
    # ZAP active scanning lacks per-request Task/Guard metering; passive
    # observed-request import is the supported route.
    "BUGHUNT_ALLOW_ZAP_ACTIVE": "0",
    "BUGHUNT_INVESTIGATION_INTERVAL_HOURS": "24",
    "BUGHUNT_INVESTIGATION_MAX_PER_DAY": "8",
    "BUGHUNT_HTTP_UA_PROFILE": "curl",
    "BUGHUNT_CURL_USER_AGENT": "curl/8.5.0",
    # Task-bound scanners may only use a transport that counts each HTTP
    # exchange.  The legacy Guard CONNECT tunnel cannot see requests inside
    # TLS, so scanner execution is refused unless an explicit metered proxy is
    # configured here.  Empty means "no metered scanner transport".
    "BUGHUNT_METERED_SCANNER_PROXY": "",
    "BUGHUNT_BROWSER_USER_AGENT": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "BUGHUNT_BROKER_URL": "http://127.0.0.1:8787",
    "BUGHUNT_BROKER_TOKEN_FILE": "/etc/bughunt/broker.token",
    "BUGHUNT_VAULT_KEY_FILE": "/etc/bughunt/master.key",
    "BUGHUNT_GMAIL_CREDENTIALS": "/etc/bughunt/gmail/credentials.json",
    "BUGHUNT_GMAIL_TOKEN": "/etc/bughunt/gmail/token.json",
    "BUGHUNT_GMAIL_ALLOWLIST": "",
    "BUGHUNT_TIMEZONE": "Asia/Tehran",
    "BUGHUNT_OWNER_AGENT": "WATCH_COORDINATOR",
    # Authentication is fail-closed. Accounts listed here are held from
    # automatic login until an operator reviews site/factor behavior.
    # Operator review complete (2026-11-15): all three target programs
    # (dell/digicert/wien, two accounts each) are cleared for automatic
    # session renewal - wien is password-only (auto_login confirmed), digicert
    # uses healthy Gmail OTP mailboxes. Default is empty so no context silently
    # holds them; the production env files already set this to "".
    "BUGHUNT_LOGIN_AUTOMATION_BLOCKED_ACCOUNTS": "",
    "BUGHUNT_LOGIN_FAILURE_BACKOFF_MINUTES": "360",
    "BUGHUNT_LOGIN_BROWSER_BACKOFF_MINUTES": "5",
    "BUGHUNT_LOGIN_MAX_RETRYABLE_FAILURES": "2",
    # Artificial credential-count quotas are disabled by default. Set a
    # positive value only when an operator deliberately configures a policy.
    # Zero means unlimited; account lockouts, cooldowns and remote 429 handling
    # remain active independently of these counters.
    "BUGHUNT_LOGIN_MAX_DAILY_ATTEMPTS": "0",
    "BUGHUNT_LOGIN_MAX_ATTEMPTS_PER_15M": "0",
    "BUGHUNT_LOGIN_DAILY_WINDOW_HOURS": "24",
}


def _load_env_files() -> None:
    for path in ENV_FILES:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key and key not in os.environ:
                os.environ[key] = value.strip().strip('"').strip("'")


_load_env_files()


def get(key: str, default: str | None = None) -> str:
    return os.environ.get(key, DEFAULTS.get(key, default) or "")


def get_int(key: str, default: int = 0) -> int:
    try:
        return int(get(key, str(default)))
    except ValueError:
        return default


def mongo_uri() -> str:
    uri = os.environ.get("BUGHUNT_MONGO_URI", "").strip()
    if not uri:
        raise SystemExit(
            "BUGHUNT_MONGO_URI is not configured (expected in /etc/bughunt/agent.env)"
        )
    return uri


def mongo_db() -> str:
    return get("BUGHUNT_DB", "bughunt")


def watch_db() -> str:
    return get("WATCH_DB", "watch")


def ensure_dirs() -> None:
    """Create only the shared directories used by non-root hunting workers."""
    for path in (REPORTS, REPORTS / "deployment", REPORTS / "findings",
                 REPORTS / "daily", REPORTS / "evidence"):
        path.mkdir(parents=True, exist_ok=True)


def ensure_private_dirs() -> None:
    """Create root-only broker storage without relaxing existing permissions."""
    STATE.mkdir(parents=True, exist_ok=True, mode=0o750)
    for path in (VAULT, PROFILES, SESSIONS, STATE / "logs", STATE / "evidence"):
        path.mkdir(parents=True, exist_ok=True, mode=0o700)


def sensitive_field(name: str) -> bool:
    """Recognize secret-bearing field/header names without hiding resource IDs."""
    import re

    name = re.sub(r"[^a-z0-9]", "", str(name).lower())
    return (any(part in name for part in
                ("password", "passwd", "secret", "token", "cookie", "authorization",
                 "apikey", "otp")) or
            name in {"pwd", "session", "sessions", "sessionid", "sessionkey", "sid",
                     "jsessionid", "phpsessid", "verificationcode", "securitycode",
                     "authcode", "authorizationcode", "onetimecode", "samlresponse",
                     "samlrequest", "csrf", "xsrf", "credential", "credentials"} or
            name.endswith("sessionid"))


def redact(text: str) -> str:
    """Redact structured secrets and labelled text; never load the Vault."""
    import json
    import re
    from urllib.parse import unquote

    def scrub_text(value: str) -> str:
        value = re.sub(r"mongodb(\+srv)?://[^\s\"'`]+", "mongodb://<redacted>", value)
        value = re.sub(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{12,}", r"\1 <redacted>", value)
        value = re.sub(r"(?im)^(\s*(?:cookie|set-cookie|authorization|proxy-authorization)\s*:\s*).+$",
                       r"\1<redacted>", value)

        def query(match):
            key = unquote(match.group("key"))
            if sensitive_field(key) or key.lower() == "code":
                return match.group("prefix") + match.group("key") + "=<redacted>"
            return match.group(0)

        value = re.sub(r"(?P<prefix>\?|&(?:amp;)?|#)(?P<key>[^=&#\s<>\"']+)="
                       r"(?P<value>[^&#\s<>\"']*)", query, value)

        def field(match):
            if not sensitive_field(match.group("key")):
                return match.group(0)
            original = match.group("value")
            replacement = (original[0] + "<redacted>" + original[0]
                           if original.startswith(('"', "'")) else "<redacted>")
            return match.group(0)[:match.start("value") - match.start()] + replacement

        value = re.sub(r"\b(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)[\"']?\s*[:=]\s*"
                       r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;&<>\"']+)",
                       field, value)
        return re.sub(r"(?i)\b(otp|totp|(?:one[- ]time|verification|security|authenticator) code)"
                      r"\s*(?:is\s*|[:=]\s*)\d{4,12}\b", r"\1 <redacted>", value)

    def scrub(value):
        if isinstance(value, dict):
            return {key: ("<redacted>" if sensitive_field(key) or
                          (str(key).lower() == "code" and
                           re.fullmatch(r"\d{4,12}", str(item))) else scrub(item))
                    for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        return scrub_text(value) if isinstance(value, str) else value

    try:
        structured = json.loads(text)
    except RecursionError:
        return "<redacted: deeply nested structured response>"
    except (ValueError, TypeError):
        return scrub_text(text)
    try:
        return json.dumps(scrub(structured), ensure_ascii=False)
    except RecursionError:
        return "<redacted: deeply nested structured response>"
