"""Root-owned admission boundary for all Agent-generated target HTTP.

This is deliberately a small forward proxy, not another scheduler.  Agents keep
choosing tools and endpoints; this process only decides whether a concrete
request is inside the live Task/Program scope, charges it against the Task and
per-host budgets, pins the DNS answer, and records evidence *before* dispatch.

Kernel egress rules (``deploy/watch-agent-egress.sh``) make this the only path:

* the ``watch-agent-shell`` cgroup may reach loopback only (so Mongo, the broker
  and this proxy stay reachable, but no target does);
* the whole ``openbot`` uid is denied direct access to the private lab address,
  which also covers the OpenBot browser;
* this service runs as root outside that cgroup and performs the permitted
  connection to the pinned address.

Run: /opt/watch/bug-hunters/.venv/bin/python -m bughunt.guard_server
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import socketserver
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from pymongo import MongoClient

from . import lab_hold, run_budget

BROKER_KEY = Path('/etc/bughunt/broker-guard.key')
BROKER_PATH = '/__watch_guard_broker_request'
AUTH_REQUEST_VERSION = 'task-bound-auth-v1'


def _broker_key_matches(supplied: str) -> bool:
    import stat
    try:
        fd = os.open(BROKER_KEY, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            meta = os.fstat(fd)
            if meta.st_uid != 0 or stat.S_IMODE(meta.st_mode) != 0o600:
                return False
            expected = os.read(fd,256).decode().strip()
        finally:
            os.close(fd)
        return bool(expected) and hmac.compare_digest(supplied,expected)
    except (OSError,ValueError):
        return False

# Discover every registered lab env at startup.  Production env files carry
# no BUGHUNT_EXECUTION_CONTEXT and are deliberately ignored.  A lab without a
# root-owned scope pin still loads but fails closed through ``pin_problem``.
LAB_ENV_FILES = tuple(sorted(
    path for path in Path("/etc/bughunt").glob("*.env")
    if path.name not in {"agent.env", "service.env", "watch-publisher.env"}
))
PIN_DIR = Path("/etc/bughunt")
PROD_ENV = Path("/etc/bughunt/agent.env")
STATE = Path(os.environ.get("WATCH_GUARD_STATE", "/var/lib/watch-guard"))
LEDGER = STATE / "ledger.sqlite3"
LISTEN = os.environ.get("WATCH_GUARD_LISTEN", "127.0.0.1")
PORT = int(os.environ.get("WATCH_GUARD_PORT", "8899"))
TOTAL_LIMIT = int(os.environ.get("WATCH_GUARD_TASK_LIMIT", "200"))
HOST_LIMIT = int(os.environ.get("WATCH_GUARD_HOST_LIMIT", "60"))
HOST_WINDOW = int(os.environ.get("WATCH_GUARD_HOST_WINDOW", "3600"))
MAX_BODY = 8 * 1024 * 1024
TIMEOUT = 25
def _lab_profiles() -> dict[str, dict[str, str | int | re.Pattern]]:
    profiles: dict[str, dict[str, str | int | re.Pattern]] = {}
    for path in LAB_ENV_FILES:
        env = load_env(path)
        context = env.get("BUGHUNT_EXECUTION_CONTEXT", "")
        host = env.get("BUGHUNT_LAB_HOST", "")
        if not context or not host:
            continue
        profile = {
            "context": context,
            "program": env.get("BUGHUNT_LAB_PROGRAM", context),
            "host": host.lower().rstrip("."),
            "ip": env.get("BUGHUNT_LAB_IP", ""),
            "port": int(env.get("BUGHUNT_LAB_PORT", "80")),
            "base_url": env.get("BUGHUNT_LAB_BASE_URL", ""),
            "reports": env.get("BUGHUNT_REPORTS", "/opt/watch/reports/bug-hunters"),
            "mongo_uri": env.get("BUGHUNT_MONGO_URI", ""),
            "db": env.get("BUGHUNT_DB", "bughunt_lab"),
            "watch_db": env.get("WATCH_DB", "watch_lab"),
            "env": str(path),
            "reference": re.compile(env.get(
                "BUGHUNT_LAB_REFERENCE_REGEX",
                r"challenge|score.?board|hacking.?instructor|tutorial|solution"), re.I),
        }
        # A root-owned pin is authoritative.  Editing the Agent-readable env
        # (or /etc/hosts) is not a scope-pin change; it makes the profile fail
        # closed until an explicit authorised pin update.
        pin_path = PIN_DIR / f"{context}.scope.json"
        try:
            pin = json.loads(pin_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pin = None
        if pin:
            expected = {
                "context": context, "program": str(pin.get("program") or ""),
                "host": str(pin.get("host") or "").lower().rstrip("."),
                "ip": str(pin.get("ip") or ""), "port": int(pin.get("port") or 0),
            }
            actual = {key: profile[key] for key in ("context", "program", "host", "ip", "port")}
            if expected != actual:
                profile["pin_problem"] = (
                    "scope pin mismatch: env/profile does not match the root-owned "
                    f"{pin_path}")
            else:
                profile.update(expected)
        elif os.environ.get("WATCH_GUARD_ALLOW_UNPINNED") != "1":
            profile["pin_problem"] = f"scope pin missing: {pin_path}"
        profiles[context] = profile
    return profiles


DENY_PORTS = {22, 23, 25, 110, 143, 445, 1433, 1521, 2375, 2376, 3306,
              3389, 5432, 5900, 6379, 9200, 9300, 11211, 27017, 27018}
ALLOW_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
HOP_HEADERS = {"connection", "proxy-connection", "keep-alive", "te", "trailer",
               "upgrade", "proxy-authorization", "x-watch-task", "x-watch-agent"}
REDACT_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization",
                  "x-csrf-token", "x-xsrf-token"}


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def log(message: str) -> None:
    print(f"{utc()} {message}", flush=True)


def load_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


LAB_PROFILES = _lab_profiles()
LAB_HOSTS = {str(p["host"]): p for p in LAB_PROFILES.values()}
LAB_IPS = {str(p["ip"]): p for p in LAB_PROFILES.values()}
_JUICE_PROFILE = LAB_PROFILES.get("juice-shop-blind", {})
LAB_HOST = str(_JUICE_PROFILE.get("host", "watch-blind-lab"))
LAB_IP = str(_JUICE_PROFILE.get("ip", "172.29.118.10"))
LAB_PORT = int(_JUICE_PROFILE.get("port", 3000))
LAB_PROGRAM = str(_JUICE_PROFILE.get("program", "juice-shop-blind"))
LAB_REFERENCE = _JUICE_PROFILE.get("reference") or re.compile(
    r"challenge|score.?board|hacking.?instructor|tutorial|solution", re.I)


class Stores:
    """Read-only Task/Scope lookups from the two isolated Mongo namespaces."""

    def __init__(self) -> None:
        self.prod_env = load_env(PROD_ENV)
        # Environment values were loaded once while constructing profiles;
        # keep the corresponding Mongo clients and databases isolated by lab.
        self.lab_clients = {
            context: self._client({
                "BUGHUNT_MONGO_URI": str(profile.get("mongo_uri", "")),
                "BUGHUNT_DB": str(profile.get("db", "bughunt_lab")),
            }) for context, profile in LAB_PROFILES.items()
        }
        self.prod_client = self._client(self.prod_env)
        self.lab_dbs = {
            context: client[str(LAB_PROFILES[context].get("db", "bughunt_lab"))]
            for context, client in self.lab_clients.items() if client is not None
        }
        self.prod_db = (self.prod_client[self.prod_env.get("BUGHUNT_DB", "bughunt")]
                        if self.prod_client else None)
        self.prod_watch = (self.prod_client[self.prod_env.get("WATCH_DB", "watch")]
                           if self.prod_client else None)
        self._lock = threading.Lock()
        self._scope_cache: dict[tuple[str, str], tuple[float, bool]] = {}

    def _client(self, env: dict[str, str]):
        uri = env.get("BUGHUNT_MONGO_URI", "").strip()
        if not uri:
            return None
        try:
            return MongoClient(uri, serverSelectionTimeoutMS=3000,
                               connectTimeoutMS=3000, maxPoolSize=5, tz_aware=False)
        except Exception as exc:  # pragma: no cover - runtime protection
            log(f"mongo client failed: {type(exc).__name__}")
            return None

    def lab_task(self, task_id: str) -> dict | None:
        if not task_id:
            return None
        for context, database in self.lab_dbs.items():
            profile = LAB_PROFILES[context]
            try:
                task = database["tasks"].find_one(
                    {"task_id": task_id, "lab_context": context,
                     "program_name": profile["program"],
                     "asset": profile["host"], "status": "running"}, {"_id": 0})
                if task:
                    task["_guard_lab_context"] = context
                    return task
            except Exception:
                continue
        return None

    def lab_database_for_task(self, task_id: str):
        task = self.lab_task(task_id)
        if task:
            return self.lab_dbs.get(str(task.get("_guard_lab_context")))
        return None

    def hold(self, context: str) -> dict | None:
        # The root-owned hold file is authoritative and outside the
        # Agent-writable lab database.
        return lab_hold.state_for(context)

    def prod_task(self, task_id: str) -> dict | None:
        if self.prod_db is None or not task_id:
            return None
        try:
            return self.prod_db["tasks"].find_one(
                {"task_id": task_id, "status": {"$in": ["running", "assigned"]}},
                {"_id": 0})
        except Exception:
            return None

    def auth_metadata(self, origin: str, account: str) -> tuple[dict, dict]:
        if self.prod_db is None:
            return {}, {}
        query = {'target': origin, 'account': account}
        return (self.prod_db['auth_accounts'].find_one(query, {'_id':0,'target':1,'account':1,'program':1,'allowed_hosts':1,'browser_profile_id':1}) or {},
                self.prod_db['auth_sessions'].find_one(query, {'_id':0,'status':1,'expires_at':1,'source':1,'native_state_retired':1,'auth_material':1,'renewal':1,'session_scope':1,'portal':1,'browser_profile_id':1,'session_id':1}) or {})

    def actor_matches(self, task: dict, agent_id: str, delivery_id: str,
                      spec: dict) -> tuple[str | None, str]:
        """Check assignment against the mapped Agent and live native delivery."""
        if self.prod_db is None:
            return None, 'task_store_unavailable'
        mapping = self.prod_db['agents'].find_one({'role': task.get('agent_role')}) or {}
        if mapping.get('agent_id') != agent_id:
            return None, 'task_role_mapping_mismatch'
        from . import openbot
        from .guard import request_plan_command
        plan_command = request_plan_command(spec)
        rows = openbot._query(
            "select h.item_key,h.item_json from projection_deliveries d "
            "join projection_threads t on t.agent_id=d.recipient_agent_id and t.active_turn_id=d.turn_id "
            "join projection_turns v on v.turn_id=d.turn_id "
            "join provider_history_staging h on h.session_id=v.provider_session_id and h.turn_id=v.turn_id "
            "where d.delivery_id=? and d.recipient_agent_id=? and d.status='running' "
            "and json_extract(h.item_json,'$.type')='toolCall' "
            "and json_extract(h.item_json,'$.status')='completed' "
            "and json_extract(h.item_json,'$.arguments.command') is not null "
            "order by h.item_index desc limit 100",
            (delivery_id, agent_id))
        failed_plan = False
        for row in rows:
            item = json.loads(row['item_json'])
            attests = openbot.shell_command_attests(
                (item.get('arguments') or {}).get('command'), plan_command)
            if not attests:
                continue
            if ((item.get('result') or {}).get('metadata') or {}).get('exit') == 0:
                return row['item_key'], ''
            failed_plan = True
        current = openbot._query(
            "select p.external_session_id,v.started_at from projection_deliveries d "
            "join projection_threads t on t.agent_id=d.recipient_agent_id and t.active_turn_id=d.turn_id "
            "join projection_turns v on v.turn_id=d.turn_id "
            "join projection_provider_sessions p on p.id=v.provider_session_id "
            "where d.delivery_id=? and d.recipient_agent_id=? and d.status='running' "
            "and p.provider='opencode' limit 1", (delivery_id,agent_id))
        if current:
            receipt = openbot.native_request_receipt(
                current[0]['external_session_id'], plan_command,
                current[0]['started_at'])
            if receipt:
                return receipt, ''
            if failed_plan:
                return None, 'native_request_plan_execution_failed'
            return None, 'native_request_plan_receipt_missing'
        if failed_plan:
            return None, 'native_request_plan_execution_failed'
        return None, 'native_delivery_not_running_or_active_turn_missing'

    def resource_ready(self) -> bool:
        if self.prod_db is None:
            return False
        state = self.prod_db['state']
        if (state.find_one({'_id': 'paused'}) or {}).get('value'):
            return False
        row = (state.find_one({'_id': 'resource_guard'}) or {}).get('value') or {}
        try:
            age = (datetime.now(timezone.utc).replace(tzinfo=None) - row['at'].replace(tzinfo=None)).total_seconds()
            return 0 <= age < 600 and int(row.get('dispatch_ceiling', 0)) > 0
        except (KeyError, TypeError, ValueError):
            return False

    def charge_auth(self, task: dict, used: int) -> bool:
        """Mirror the shared Guard ledger into the still-running Task."""
        result = self.prod_db['tasks'].update_one(
            {'task_id': task['task_id'], 'status': 'running',
             'agent_id': task['agent_id'], 'delivery_id': task['delivery_id'],
             'agent_role': task['agent_role'], 'program_name': task['program_name'],
             'asset': task['asset'], 'endpoint': task['endpoint'],
             'scope_hosts': task.get('scope_hosts'), 'method': task.get('method'),
             'auth_required': True, 'budget.max_requests': task['budget']['max_requests'],
             'auth_target': task['auth_target'], 'auth_account': task['auth_account'],
             'deadline': {'$gt': datetime.now(timezone.utc).replace(tzinfo=None), '$eq': task['deadline']}},
            {'$max': {'budget.requests_used': used, 'request_count': used}})
        return result.matched_count == 1

    def charge_refresh(self, task: dict, used: int) -> bool:
        result = self.prod_db['tasks'].update_one(
            {'task_id': task['task_id'], 'status': 'session_lifecycle',
             'category': 'AUTH_SESSION_REFRESH', 'created_by': 'broker-session-lifecycle',
             'auth_target': task['auth_target'], 'auth_account': task['auth_account'],
             'endpoint': task['endpoint'], 'method': 'POST',
             'budget.max_requests': task['budget']['max_requests'],
             'deadline': {'$gt': datetime.now(timezone.utc).replace(tzinfo=None)}},
            {'$max': {'budget.requests_used': used, 'request_count': used}})
        return result.matched_count == 1

    def scope_ok(self, program: str, host: str, *, fresh: bool = False) -> bool:
        key = (program, host)
        now = time.monotonic()
        with self._lock:
            hit = self._scope_cache.get(key)
            if not fresh and hit and now - hit[0] < 30:
                return hit[1]
        allowed = False
        try:
            doc = self.prod_watch["programs"].find_one({"program_name": program})
            if doc:
                def covers(scope: str) -> bool:
                    scope = (scope or "").strip().lower().removeprefix("*.").lstrip(".")
                    return bool(scope) and (host == scope or host.endswith("." + scope))
                active = (doc.get('active') is not False and doc.get('enabled') is not False and
                          str(doc.get('status') or '').lower() not in {'inactive','disabled','paused','closed','archived','retired'})
                allowed = bool(active) and any(
                    covers(s) for s in (doc.get("scopes") or [])) and not any(
                    covers(s) for s in (doc.get("ooscopes") or []))
        except Exception:
            allowed = False
        with self._lock:
            self._scope_cache[key] = (now, allowed)
        return allowed


STORES = Stores()


class Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.Lock()
        self.con = sqlite3.connect(str(path), check_same_thread=False,
                                   isolation_level=None, timeout=15)
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("""CREATE TABLE IF NOT EXISTS budgets(
            task_id TEXT PRIMARY KEY, used INTEGER NOT NULL DEFAULT 0,
            limit_value INTEGER NOT NULL, created_at TEXT, updated_at TEXT)""")
        self.con.execute("""CREATE TABLE IF NOT EXISTS host_budgets(
            task_id TEXT, host TEXT, used INTEGER NOT NULL DEFAULT 0,
            window_start REAL NOT NULL, PRIMARY KEY(task_id, host))""")
        self.con.execute("""CREATE TABLE IF NOT EXISTS requests(
            id TEXT PRIMARY KEY, at TEXT, task_id TEXT, program TEXT, host TEXT,
            method TEXT, url TEXT, kind TEXT, decision TEXT, reason TEXT,
            status INTEGER, bytes INTEGER, source TEXT, agent TEXT,
            refunded INTEGER NOT NULL DEFAULT 0)""")
        self.con.execute('CREATE TABLE IF NOT EXISTS authenticated_invocations '
                         '(binding TEXT PRIMARY KEY, request_id TEXT NOT NULL)')
        try:
            self.con.execute("ALTER TABLE requests ADD COLUMN refunded INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError:
            pass

    def reserve(self, *, task_id: str, program: str, host: str, limit: int,
                method: str, url: str, kind: str, agent: str,
                used_floor: int = 0, invocation: str = '') -> tuple[bool, str, str]:
        rid = "G-" + hashlib.sha256(
            f"{task_id}{time.time_ns()}{os.getpid()}".encode()).hexdigest()[:16]
        now = time.time()
        limit = max(1, min(TOTAL_LIMIT, int(limit or TOTAL_LIMIT)))
        with self.lock:
            self.con.execute("BEGIN IMMEDIATE")
            try:
                if invocation:
                    try:
                        self.con.execute('INSERT INTO authenticated_invocations(binding,request_id) VALUES(?,?)', (invocation,rid))
                    except sqlite3.IntegrityError:
                        self.con.execute('ROLLBACK')
                        return False, 'native_request_plan_already_used', rid
                self.con.execute(
                    "INSERT OR IGNORE INTO budgets(task_id,used,limit_value,created_at,updated_at)"
                    " VALUES(?,0,?,?,?)", (task_id, limit, utc(), utc()))
                self.con.execute('UPDATE budgets SET used=MAX(used,?), '
                                 'limit_value=MIN(limit_value,?) WHERE task_id=?',
                                 (max(0, int(used_floor)), limit, task_id))
                cur = self.con.execute(
                    "UPDATE budgets SET used=used+1,updated_at=? "
                    "WHERE task_id=? AND used < MIN(limit_value,?)",
                    (utc(), task_id, TOTAL_LIMIT))
                if cur.rowcount != 1:
                    self.con.execute(
                        "INSERT INTO requests(id,at,task_id,program,host,method,url,kind,decision,reason,status,bytes,source,agent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (rid, utc(), task_id, program, host, method, url, kind,
                         "DENIED", "task budget exhausted", None, 0, "guard", agent))
                    self.con.execute("COMMIT")
                    return False, "task budget exhausted", rid
                row = self.con.execute(
                    "SELECT used,window_start FROM host_budgets WHERE task_id=? AND host=?",
                    (task_id, host)).fetchone()
                if not row or now - float(row[1]) >= HOST_WINDOW:
                    self.con.execute(
                        "INSERT INTO host_budgets(task_id,host,used,window_start)"
                        " VALUES(?,?,1,?) ON CONFLICT(task_id,host) DO UPDATE SET"
                        " used=1,window_start=excluded.window_start",
                        (task_id, host, now))
                else:
                    if int(row[0]) >= HOST_LIMIT:
                        self.con.execute('UPDATE budgets SET used=used-1 WHERE task_id=?', (task_id,))
                        self.con.execute(
                            "INSERT INTO requests(id,at,task_id,program,host,method,url,kind,decision,reason,status,bytes,source,agent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (rid, utc(), task_id, program, host, method, url, kind,
                             "DENIED", "per-host budget exhausted", None, 0,
                             "guard", agent))
                        self.con.execute("COMMIT")
                        return False, "per-host budget exhausted", rid
                    self.con.execute(
                        "UPDATE host_budgets SET used=used+1 WHERE task_id=? AND host=?",
                        (task_id, host))
                self.con.execute(
                    "INSERT INTO requests(id,at,task_id,program,host,method,url,kind,decision,reason,status,bytes,source,agent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rid, utc(), task_id, program, host, method, url, kind,
                     "ADMITTED", "", None, 0, "guard", agent))
                self.con.execute("COMMIT")
                return True, "", rid
            except Exception:
                self.con.execute("ROLLBACK")
                raise

    def deny(self, *, task_id: str, program: str, host: str, method: str,
             url: str, kind: str, reason: str, agent: str) -> str:
        rid = "G-" + hashlib.sha256(
            f"{task_id}{time.time_ns()}{os.getpid()}".encode()).hexdigest()[:16]
        with self.lock:
            self.con.execute(
                "INSERT INTO requests(id,at,task_id,program,host,method,url,kind,decision,reason,status,bytes,source,agent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, utc(), task_id, program, host, method, url, kind,
                 "DENIED", reason[:300], None, 0, "guard", agent))
        return rid

    def finish(self, rid: str, status: int | None, size: int,
               reason: str = "") -> None:
        with self.lock:
            self.con.execute(
                "UPDATE requests SET status=?,bytes=?,reason=CASE WHEN ?='' "
                "THEN reason ELSE ? END WHERE id=?",
                (status, size, reason, reason[:300], rid))

    def refund(self, rid: str, task_id: str, host: str, reason: str) -> bool:
        """Release a reservation when no application response was received.

        A stopped frontend or a DNS/connect failure is not a tested request;
        it must not consume the Task's meaningful request allowance.
        """
        with self.lock:
            self.con.execute("BEGIN IMMEDIATE")
            try:
                row = self.con.execute(
                    "SELECT refunded FROM requests WHERE id=?", (rid,)).fetchone()
                if not row or int(row[0] or 0):
                    self.con.execute("ROLLBACK")
                    return False
                self.con.execute(
                    "UPDATE budgets SET used=MAX(0,used-1) WHERE task_id=?",
                    (task_id,))
                self.con.execute(
                    "UPDATE host_budgets SET used=MAX(0,used-1) "
                    "WHERE task_id=? AND host=?", (task_id, host))
                self.con.execute(
                    "UPDATE requests SET refunded=1, reason=? WHERE id=?",
                    (("transport failure refunded: " + reason)[:300], rid))
                self.con.execute("COMMIT")
                return True
            except Exception:
                self.con.execute("ROLLBACK")
                raise

    def usage(self, task_id: str) -> dict:
        with self.lock:
            row = self.con.execute(
                "SELECT used,limit_value FROM budgets WHERE task_id=?",
                (task_id,)).fetchone()
            hosts = self.con.execute(
                "SELECT host,used FROM host_budgets WHERE task_id=? ORDER BY host",
                (task_id,)).fetchall()
        with self.lock:
            counts = dict(self.con.execute(
                "SELECT decision,count(*) FROM requests WHERE task_id=? GROUP BY decision",
                (task_id,)).fetchall())
            refunded = self.con.execute(
                "SELECT count(*) FROM requests WHERE task_id=? AND refunded=1",
                (task_id,)).fetchone()[0]
        return {"task_id": task_id,
                "used": int(row[0]) if row else 0,
                "limit": int(row[1]) if row else TOTAL_LIMIT,
                "hosts": {h: int(u) for h, u in hosts},
                "admitted": int(counts.get("ADMITTED", 0)),
                "denied": int(counts.get("DENIED", 0)),
                "refunded": int(refunded or 0)}


LEDGER = Ledger(LEDGER)


def evidence_path(lab: bool, task_id: str) -> Path:
    if lab:
        task = STORES.lab_task(task_id)
        context = str((task or {}).get("_guard_lab_context") or "")
        profile = LAB_PROFILES.get(context) or {}
        return (Path(str(profile.get("reports", "/opt/watch/reports/bug-hunters")))
                / "evidence" / task_id / "guard-audit.txt")
    return Path("/opt/watch/reports/bug-hunters/evidence") / task_id / "guard-audit.txt"


def write_audit(*, lab: bool, task_id: str, rid: str, line: dict) -> None:
    path = evidence_path(lab, task_id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            import grp
            gid = grp.getgrnam("openbot").gr_gid
            # The Task directory may have been created by this root process
            # first; the owning Agent must still be able to append its own
            # Observer evidence there.
            os.chown(path.parent, 0, gid)
            os.chmod(path.parent, 0o2770)
        except (KeyError, OSError):
            pass
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"request_id": rid, **line},
                                    ensure_ascii=False, sort_keys=True) + "\n")
        os.chmod(path, 0o640)
        try:
            import grp
            os.chown(path, 0, grp.getgrnam("openbot").gr_gid)
        except (KeyError, OSError):
            pass
    except OSError as exc:
        log(f"evidence write failed {path}: {type(exc).__name__}")

    db = STORES.lab_database_for_task(task_id) if lab else STORES.prod_db
    if db is not None:
        try:
            db["guard_requests"].insert_one({
                "request_id": rid, "at": datetime.now(timezone.utc),
                "task_id": task_id, **line})
        except Exception as exc:
            log(f"mongo audit write failed: {type(exc).__name__}")


def resolve_pinned(host: str, port: int, *, lab: bool,
                   profile: dict | None = None) -> tuple[str, list[str]]:
    """Return one pinned IP after rejecting private/rebinding destinations."""
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for row in answers:
        ip = row[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise ValueError("DNS returned no address")
    if lab:
        pinned_ip = str((profile or {}).get("ip") or "")
        if not pinned_ip or ips != [pinned_ip]:
            raise ValueError("lab DNS resolution differs from the pinned address")
        return pinned_ip, ips
    for raw in ips:
        address = ipaddress.ip_address(raw)
        if (address.is_private or address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_reserved
                or address.is_unspecified
                or raw == "169.254.169.254"):
            raise ValueError("destination resolves to a non-public address")
    return ips[0], ips


# --- clean SOCKS5 egress for WAF-blocked hosts --------------------------------
# Some targets (e.g. wien) WAF-403 this datacenter IP at the network level, so
# neither the scanner nor the Guard-proxied browser can reach them. For those
# hosts only, the Guard opens the target connection through a clean SOCKS5 exit;
# every other host keeps the direct, DNS-pinned connection unchanged.
_PROXY_CFG = None
_WAF_DOMAINS = None


def _proxy_cfg() -> dict:
    global _PROXY_CFG
    if _PROXY_CFG is None:
        cfg = {}
        try:
            with open("/etc/bughunt/proxy.env", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        cfg[k.strip()] = v.strip()
        except OSError:
            pass
        _PROXY_CFG = cfg
    return _PROXY_CFG


def _waf_domains() -> tuple:
    """Domain suffixes whose IP-reputation WAF the clean SOCKS5 exit bypasses
    (wien). Must stay in sync with http_policy._waf_egress_proxies, which uses
    the same env var."""
    global _WAF_DOMAINS
    if _WAF_DOMAINS is None:
        raw = _proxy_cfg().get("HUNT_PROXY_DOMAINS", "wien.gv.at,wien.at")
        _WAF_DOMAINS = tuple(d.strip().lower() for d in raw.split(",") if d.strip())
    return _WAF_DOMAINS


def _host_uses_waf_egress(host: str) -> bool:
    h = (host or "").lower().strip()
    if not h:
        return False
    return any(h == d or h.endswith("." + d) for d in _waf_domains())


def _target_socket(task: dict):
    """A connected socket to the target: via the clean SOCKS5 exit for a
    WAF-blocked host, else the existing direct DNS-pinned connection."""
    host = str(task.get("_host") or "").lower()
    port = int(task["_port"])
    cfg = _proxy_cfg()
    if (host and cfg.get("HUNT_PROXY_HOST") and not task.get("_lab")
            and _host_uses_waf_egress(host)):
        import socks
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, cfg["HUNT_PROXY_HOST"],
                    int(cfg.get("HUNT_PROXY_PORT", "1080")), rdns=True,
                    username=cfg.get("HUNT_PROXY_USER") or None,
                    password=cfg.get("HUNT_PROXY_PASS") or None)
        s.settimeout(TIMEOUT)
        s.connect((host, port))  # SOCKS5h: the exit resolves + connects
        return s
    return socket.create_connection((task["_pinned_ip"], task["_port"]),
                                    timeout=TIMEOUT)


def task_context(task_id: str, host: str) -> tuple[bool, dict | None, str]:
    """Resolve the task and decide which isolated namespace owns it.

    A private lab host can only ever use a lab Task.  A lab Task ID can never
    be used to reach a public host (its audit stays in the lab namespace).  A
    public host can never inherit the lab exception.
    """
    lab_task = STORES.lab_task(task_id)
    if lab_task:
        return True, lab_task, str(lab_task.get("_guard_lab_context") or
                                    lab_task.get("lab_context") or "lab")
    if host in LAB_HOSTS or host in LAB_IPS:
        return True, None, "lab"
    return False, STORES.prod_task(task_id), "production"


def allowed_hosts(task: dict, lab: bool) -> set[str]:
    if lab:
        profile = LAB_PROFILES.get(str(task.get("_guard_lab_context") or
                                        task.get("lab_context") or "")) or {}
        return {str(profile.get("host") or "")}
    hosts = {(task.get("asset") or "").strip().lower().rstrip(".")}
    endpoint = urlsplit(task.get("endpoint") or "")
    if endpoint.hostname:
        hosts.add(endpoint.hostname.lower().rstrip("."))
    for item in task.get("scope_hosts") or []:
        if isinstance(item, str):
            hosts.add(item.lower().rstrip("."))
    hosts.discard("")
    return hosts


def check_url(url: str, task_id: str, agent: str, *, authenticated: bool = False) -> tuple[dict | None, str, bool]:
    """Validate one absolute URL and charge it.  Returns (task, reason, lab)."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        return None, "unsupported scheme", False
    if parsed.username or parsed.password or parsed.fragment:
        return None, "URL userinfo or fragment is not admitted", False
    host = (parsed.hostname or "").lower()
    if not host:
        return None, "URL has no host", False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    lab, task, context = task_context(task_id, host)
    if not task:
        return None, f"no running {context} Task owns this request", lab
    if not lab and task.get('auth_required') and not authenticated:
        return None, 'authenticated Tasks require the task-bound Broker transport', False
    if lab:
        profile = LAB_PROFILES.get(str(task.get("_guard_lab_context") or
                                       task.get("lab_context") or ""))
        if not profile:
            return None, "lab authorization profile is unavailable", True
        if profile.get("pin_problem"):
            return None, str(profile["pin_problem"]), True
        held = STORES.hold(str(profile["context"]))
        if held:
            return None, ("operator hold active; target request denied: " +
                          str(held.get("reason") or "owner/operator hold")), True
        if host != profile["host"]:
            return None, "URL is outside the exact lab origin", True
        if parsed.scheme != "http" or port != profile["port"]:
            return None, "URL is outside the exact lab origin", True
        if task.get("program_name") != profile["program"]:
            return None, "Task is not a lab Program Task", True
        reference = profile.get("reference") or re.compile(
            r"challenge|score.?board|hacking.?instructor|tutorial|solution", re.I)
        if reference.search(parsed.path or ""):
            return None, "blind-evaluation reference material is not available", True
    else:
        program = str(task.get("program_name") or "")
        if host not in allowed_hosts(task, False):
            return None, "host is outside this Task's authorized asset", False
        scoped = STORES.scope_ok(program, host, fresh=True) if authenticated else STORES.scope_ok(program, host)
        if not scoped:
            return None, "host outside live Program scope", False
        if port in DENY_PORTS:
            return None, "destination port is not admitted", False
        if not re.match(r"^[A-Za-z0-9._-]+$", host):
            return None, "invalid hostname", False
    try:
        pinned, _ = resolve_pinned(host, port, lab=lab,
                                   profile=LAB_PROFILES.get(context) if lab else None)
    except (OSError, ValueError) as exc:
        return None, str(exc), lab
    task["_pinned_ip"] = pinned
    task["_port"] = port
    task["_host"] = host
    task["_lab"] = bool(lab)
    task["_program"] = task.get("program_name") or ""
    task["_agent"] = agent
    return task, "", lab


def ownership_problem(task: dict, password: str) -> str | None:
    role = str(task.get("agent_role") or task.get("role") or "").strip()
    if not role:
        return "Task has no owning role"
    if (password or "").strip() != role:
        return "Task ownership credential does not match the Task role"
    return None


def refundable_http_failure(stage: str) -> bool:
    """True only when no request could have reached the target.

    ``prepare`` covers client-body/header failures before any target socket.
    ``connect`` covers DNS/refused/unreachable/connect-timeout.  Once
    ``connected``, ``send`` or ``receive`` is reached, delivery is ambiguous or
    proven and the request is charged.
    """
    return str(stage or "") in {"prepare", "connect"}


def refundable_connect_failure(total: int, tunnel_established: bool) -> bool:
    """A CONNECT is refundable only if no target TCP connection was made."""
    return int(total or 0) == 0 and not bool(tunnel_established)


def budget_limit(task: dict, lab: bool) -> int:
    configured = (task.get("budget") or {}).get("max_requests")
    if configured is None:
        return TOTAL_LIMIT
    try:
        value = int(configured)
    except (TypeError, ValueError):
        return TOTAL_LIMIT
    # An explicit 0 is a real ceiling (analysis/interactive Task with no target
    # traffic).  Clamping it up to 1 granted a request the Task never asked for.
    if value <= 0:
        return 0
    return min(TOTAL_LIMIT, value)


SCANNER_TOOLS = {"dalfox", "nuclei"}


def scanner_transport_problem(task: dict) -> str:
    """A scanner CONNECT is a blind tunnel, not a metered HTTP exchange.

    Tool Runner refuses first; this is defence in depth for a direct proxy
    call or a historical Task that predates the scanner marker.
    """
    meta = task.get("metadata") or {}
    if meta.get("scanner_transport") or str(meta.get("tool_plan") or "") in SCANNER_TOOLS:
        return "scanner_transport_unmetered"
    return ""


COMPARISON_CATEGORIES = {"WATCH_IDOR_BAC", "WATCH_BUSINESS_LOGIC"}


def comparison_account_allowed(task: dict, account: str) -> bool:
    """Allow the second configured principal only in an explicit read-only compare Task.

    The owner account remains the Task attachment.  The second account is
    admitted only when the Scheduler marked this Task as a read-only
    two-account comparison, the Task is a GET, and the account is the single
    recorded comparison peer.  The Broker still loads that account's own
    encrypted session; no cookie is shared across accounts.
    """
    meta = task.get("metadata") or {}
    if str(meta.get("comparison_mode") or "") != "read_only_two_account":
        return False
    if str(task.get("category") or "").upper() not in COMPARISON_CATEGORIES:
        return False
    if str(task.get("method") or "GET").upper() != "GET":
        return False
    owner = str(task.get("auth_account") or "")
    other = str(meta.get("comparison_other_account") or "")
    if not owner or not other or owner == other:
        return False
    if str(task.get("owner_account") or "") != other:
        return False
    resource = str(meta.get("comparison_resource") or "")
    if resource and resource != str(task.get("endpoint") or ""):
        return False
    return account == other


def charge_run_budget(task: dict, source: str) -> tuple[bool, str]:
    """Charge one actual request against the Task's owner run, if any."""
    if task.get("lab_context"):
        # The lab has its own task/scope budget; never charge a production run.
        return True, ""
    run_id = run_budget.run_id_for_task(task)
    if not run_id:
        return True, ""
    if not run_budget.task_admission_ready(
            run_id, str(task.get("task_id") or "")):
        current = run_budget.get(run_id)
        if (current.get("status") == "open"
                and run_budget.available(current) < 1):
            return False, "run_budget_exhausted"
        return False, "run_task_not_attached_or_run_closed"
    try:
        ok, why, _ = run_budget.charge(
            run_id, 1, task_id=str(task.get("task_id") or ""), source=source)
        return ok, why
    except Exception:
        # Fail closed only for a run-bound Task; an unbudgeted Task keeps the
        # existing Guard behaviour.
        return False, "run_budget_unavailable"


def parse_proxy_auth(headers: dict[str, str]) -> tuple[str, str]:
    raw = headers.get("proxy-authorization", "")
    if raw.lower().startswith("basic "):
        try:
            value = base64.b64decode(raw.split(None, 1)[1]).decode("utf-8", "replace")
            user, _, password = value.partition(":")
            return user.strip(), password
        except Exception:
            return "", ""
    return headers.get("x-watch-task", "").strip(), ""


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: ("<redacted>" if k.lower() in REDACT_HEADERS else v[:500])
            for k, v in headers.items()}


def send_response(handler, status: int, body: bytes, content_type: str,
                  extra: dict[str, str] | None = None) -> None:
    reason = {200: "OK", 403: "Forbidden", 407: "Proxy Authentication Required",
              502: "Bad Gateway"}.get(status, "Error")
    lines = [f"HTTP/1.1 {status} {reason}",
             f"Content-Type: {content_type}",
             f"Content-Length: {len(body)}",
             "Connection: close"]
    for key, value in (extra or {}).items():
        lines.append(f"{key}: {value}")
    handler.wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    handler.wfile.flush()


def deny_response(handler, rid: str, reason: str, status: int = 403) -> None:
    body = json.dumps({"error": reason, "request_id": rid,
                       "boundary": "watch-guard"}).encode()
    send_response(handler, status, body, "application/json",
                  {"X-Watch-Guard-Request": rid,
                   "X-Watch-Guard-Decision": "DENIED"})


def read_headers(handler) -> tuple[str, dict[str, str]]:
    request_line = handler.rfile.readline(65536).decode("latin-1").strip()
    headers: dict[str, str] = {}
    while True:
        line = handler.rfile.readline(65536).decode("latin-1")
        if line in ("\r\n", "\n", ""):
            break
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return request_line, headers


def read_body(handler, headers: dict[str, str]) -> bytes:
    if headers.get("transfer-encoding", "").lower() == "chunked":
        chunks, total = [], 0
        while True:
            line = handler.rfile.readline(65536).strip()
            size = int(line.split(b";", 1)[0] or b"0", 16)
            if size == 0:
                handler.rfile.readline(65536)
                break
            data = handler.rfile.read(size)
            handler.rfile.read(2)
            total += len(data)
            if total > MAX_BODY:
                raise ValueError("request body too large")
            chunks.append(data)
        return b"".join(chunks)
    length = int(headers.get("content-length") or 0)
    if length > MAX_BODY:
        raise ValueError("request body too large")
    return handler.rfile.read(length) if length else b""


def read_upstream(conn: socket.socket, method: str) -> tuple[int, list[tuple[str, str]], bytes]:
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        chunk = conn.recv(65536)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > 1024 * 1024:
            raise ValueError("response headers too large")
    head, _, rest = buffer.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1]) if len(lines[0].split()) > 1 else 0
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.strip(), value.strip()))
    lookup = {k.lower(): v for k, v in headers}
    body = rest
    if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
        return status, headers, b""
    if lookup.get("transfer-encoding", "").lower() == "chunked":
        data = body
        out = b""
        while True:
            while b"\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return status, headers, out
                data += chunk
            line, data = data.split(b"\r\n", 1)
            size = int(line.split(b";", 1)[0] or b"0", 16)
            if size == 0:
                break
            while len(data) < size + 2:
                chunk = conn.recv(65536)
                if not chunk:
                    return status, headers, out
                data += chunk
            out += data[:size]
            data = data[size + 2:]
            if len(out) > MAX_BODY:
                break
        return status, headers, out
    length = int(lookup.get("content-length") or -1)
    if length >= 0:
        if length > MAX_BODY:
            raise ValueError('response body too large')
        while len(body) < length:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
        return status, headers, body[:length]
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body += chunk
        if len(body) > MAX_BODY:
            break
    return status, headers, body


def refresh_binding(payload: dict) -> dict:
    """Root Broker capability for the exact observed account-portal renewal.

    The completed owner login delegates only renewal to its bounded lifecycle
    Task. It grants no application access and cannot authorize a hunting request.
    """
    from . import session_refresh as sr
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    task = STORES.prod_db['tasks'].find_one({'task_id': str(payload.get('task_id') or ''),
        'status': 'session_lifecycle'}) or {}
    origin, account = payload.get('origin'), payload.get('account')
    def require(ok, code):
        if not ok:
            raise ValueError(code)
    require(payload.get('url') == sr.URL and payload.get('method') == 'POST' and
            origin == sr.ORIGIN, 'refresh_exact_endpoint_required')
    require(task.get('status') == 'session_lifecycle' and task.get('category') == 'AUTH_SESSION_REFRESH' and
            task.get('created_by') == 'broker-session-lifecycle' and
            task.get('agent_role') == 'WATCH_AUTH_SESSION' and
            task.get('auth_required') is True and task.get('method') == 'POST' and
            task.get('endpoint') == sr.URL and task.get('asset') == origin and
            task.get('auth_target') == origin and task.get('auth_account') == account and
            task.get('agent_id') == payload.get('agent_id') and
            task.get('delivery_id') == payload.get('delivery_id'), 'refresh_task_binding_mismatch')
    require(sr._future(task.get('deadline'), now) and sr._future(task.get('lease_until'), now),
            'refresh_task_expired')
    acc, session = STORES.auth_metadata(origin, account)
    renewal = session.get('renewal') or {}
    attempt_id = (task.get('metadata') or {}).get('approved_login_attempt')
    lifecycle_meta = task.get('metadata') or {}
    approved_login_task = lifecycle_meta.get('parent_login_task') or task.get('parent_task_id')
    previous_refresh_task = lifecycle_meta.get('previous_refresh_task')
    attempt = STORES.prod_db['login_attempts'].find_one({'attempt_id': attempt_id}) or {}
    require(session.get('status') == 'active' and session.get('portal') is True and
            session.get('session_scope') == 'portal' and session.get('native_state_retired') is True and
            sr._future(session.get('expires_at'), now), 'refresh_session_unavailable')
    require(renewal.get('enabled') is True and renewal.get('mechanism') == sr.MECHANISM and
            renewal.get('status') != 'failed' and renewal.get('task_id') == task['task_id'] and
            renewal.get('login_attempt_id') == attempt_id and
            renewal.get('lease_token') == payload.get('refresh_nonce') and
            bool(payload.get('refresh_nonce')) and sr._future(renewal.get('lease_until'), now) and
            sr._future(renewal.get('refresh_expires_at'), now), 'refresh_lease_or_credential_invalid')
    require(attempt.get('state') == 'AUTHENTICATED' and attempt.get('target') == origin and
            attempt.get('account') == account and attempt.get('task_id') == approved_login_task and
            task.get('parent_task_id') == (previous_refresh_task or approved_login_task) and
            (attempt.get('portal_approval') or {}).get('host') == origin and
            (attempt.get('portal_approval') or {}).get('source', '').startswith('owner') and
            attempt.get('browser_profile_id') == session.get('browser_profile_id') ==
            renewal.get('browser_profile_id') and
            (attempt.get('session') or {}).get('session_id') == session.get('session_id'),
            'refresh_approved_login_binding_mismatch')
    material = session.get('auth_material') or {}
    require(material.get('origin') == origin and material.get('account') == account and
            material.get('portal') is True and material.get('host') == origin and
            acc.get('browser_profile_id') == session.get('browser_profile_id') and
            bool(acc.get('browser_profile_id')), 'refresh_account_material_binding_mismatch')
    # No other account/profile or application session may use this capability.
    require(acc.get('target') == origin and acc.get('account') == account and
            STORES.scope_ok(task.get('program_name'), origin, fresh=True), 'refresh_scope_denied')
    require(STORES.resource_ready(), 'resource_guard_unavailable_or_paused')
    limit = int((task.get('budget') or {}).get('max_requests') or 0)
    used = max(int((task.get('budget') or {}).get('requests_used') or 0), int(task.get('request_count') or 0))
    require(0 <= used < limit <= 200, 'refresh_task_request_budget_exhausted')
    pinned, _ = resolve_pinned(origin, 443, lab=False)
    task.update({'_pinned_ip': pinned, '_port': 443, '_program': task['program_name'],
        '_agent': task['agent_role'], '_auth_used': used, '_auth_limit': limit,
        '_auth_host': origin, '_auth_receipt': payload['refresh_nonce'], '_refresh': True})
    return task


def authenticated_binding(payload: dict) -> dict:
    """Admission for stored-session HTTP; a broker token is never sufficient."""
    def deny(code):
        raise ValueError(code)
    task_id = str(payload.get('task_id') or '')
    agent_id = str(payload.get('agent_id') or '')
    delivery_id = str(payload.get('delivery_id') or '')
    origin, account = str(payload.get('origin') or ''), str(payload.get('account') or '')
    if not task_id or not agent_id or not delivery_id:
        deny('task_agent_and_delivery_required')
    task = STORES.prod_task(task_id)
    if not task or task.get('status') != 'running':
        deny('running_task_required')
    from .guard import request_digest
    spec = payload.get('request_spec')
    if (not isinstance(spec, dict) or any(spec.get(k) != payload.get(k) for k in
            ('task_id','agent_id','delivery_id','account')) or spec.get('target') != origin or
            payload.get('request_digest') != request_digest(spec)):
        deny('native_request_plan_binding_required')
    receipt, receipt_reason = STORES.actor_matches(task, agent_id, delivery_id, spec)
    if task.get('agent_id') != agent_id:
        deny('task_native_agent_mismatch')
    if task.get('delivery_id') != delivery_id:
        deny('task_native_delivery_mismatch')
    if not receipt:
        deny(receipt_reason or 'native_request_plan_receipt_missing')
    if task.get('category') == 'AUTH_LOGIN' or task.get('auth_required') is not True:
        deny('authenticated_task_attachment_required')
    if task.get('quality_gate_passed') is not True:
        deny('task_quality_gate_required')
    role = task.get('agent_role') or ''
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    deadline = task.get('deadline')
    if not isinstance(deadline, datetime) or deadline.replace(tzinfo=None) <= now:
        deny('task_deadline_expired_or_missing')
    if task.get('lease_until') and task['lease_until'].replace(tzinfo=None) <= now:
        deny('task_lease_expired')
    if not origin or not account or task.get('auth_target') != origin:
        deny('task_session_attachment_mismatch')
    if (task.get('auth_account') != account
            and not comparison_account_allowed(task, account)):
        deny('task_session_attachment_mismatch')
    program = str(task.get('program_name') or '')
    if not program or (task.get('auth_program') and task['auth_program'] != program):
        deny('task_program_mismatch')
    acc, session = STORES.auth_metadata(origin, account)
    if (not acc or acc.get('target') != origin or acc.get('account') != account or
            (acc.get('program') and acc['program'] != program) or
            not STORES.scope_ok(program, origin, fresh=True)):
        deny('session_program_or_account_mismatch')
    expiry = session.get('expires_at')
    if (session.get('status') != 'active' or not isinstance(expiry, datetime) or
            expiry.replace(tzinfo=None) <= now):
        deny('session_expired_or_inactive')
    from . import auth_material
    material_reason = auth_material.metadata_reason(session, origin, account, now)
    if material_reason:
        deny(material_reason)
    if session.get('source') == 'openbot_browser' and session.get('native_state_retired') is not True:
        deny('native_session_retirement_required')
    parsed, endpoint = urlsplit(str(payload.get('url') or '')), urlsplit(str(task.get('endpoint') or ''))
    try:
        port, endpoint_port = parsed.port or (443 if parsed.scheme == 'https' else 80), endpoint.port or (443 if endpoint.scheme == 'https' else 80)
    except ValueError:
        deny('invalid_target_port')
    if (parsed.scheme not in {'http', 'https'} or parsed.scheme != endpoint.scheme or
            port != endpoint_port or parsed.username or parsed.password or parsed.fragment or
            (parsed.path or '/') != (endpoint.path or '/')):
        deny('request_outside_task_endpoint')
    method = str(payload.get('method') or '').upper()
    if method != str(task.get('method') or 'GET').upper() or method not in ALLOW_METHODS:
        deny('request_method_outside_task')
    try:
        limit = int((task.get('budget') or {}).get('max_requests', 0))
        used = max(int((task.get('budget') or {}).get('requests_used', 0)), int(task.get('request_count') or 0))
    except (ValueError, TypeError):
        deny('task_request_budget_invalid')
    if limit <= 0 or used < 0 or used >= limit:
        deny('task_request_budget_exhausted')
    if not STORES.resource_ready():
        deny('resource_guard_unavailable_or_paused')
    if (parsed.hostname or '') not in allowed_hosts(task, False):
        deny('request_host_outside_task')
    checked, reason, lab = check_url(str(payload['url']), task_id, role, authenticated=True)
    if not checked or lab:
        deny('target_dns_or_scope_not_admitted')
    for field in ('status','agent_id','agent_role','delivery_id','program_name','asset','endpoint',
                  'scope_hosts','method','auth_required','auth_target','auth_account','deadline'):
        if task.get(field) != checked.get(field):
            deny('task_changed_during_admission')
    if task.get('budget',{}).get('max_requests') != checked.get('budget',{}).get('max_requests'):
        deny('task_budget_changed_during_admission')
    host = parsed.hostname or ''
    if (origin == auth_material.DIGICERT_ORIGIN and host != origin and
            (host not in session.get('captured_auth_hosts', []) or
             not (session.get('auth_material') or {}).get('application') or
             (session.get('auth_material') or {}).get('host') != host)):
        deny('AUTH_APPLICATION_HOST_NOT_APPROVED')
    if acc.get('allowed_hosts'):
        from .broker import _host_allowed
        if not _host_allowed(payload['url'], acc):
            deny('account_host_scope_denied')
    # Preserve the full, freshly checked Task for the admission/charge step.
    task.update({k: checked[k] for k in ('_pinned_ip', '_port', '_program', '_agent')})
    task['_auth_used'], task['_auth_limit'], task['_auth_host'] = used, limit, host
    task['_auth_receipt'] = receipt
    return task


def authenticated_exchange(payload: dict) -> dict:
    """Exactly one HTTP request, one Guard reservation, no CONNECT or replay."""
    task = refresh_binding(payload) if payload.get('purpose') == 'session_refresh' else authenticated_binding(payload)
    if payload.get('mode') == 'check':
        return {'version': AUTH_REQUEST_VERSION, 'decision': 'ADMITTED',
                'program': task['program_name'], 'role': task['agent_role']}
    if payload.get('mode') != 'request':
        raise ValueError('invalid_guard_mode')
    body = base64.b64decode(str(payload.get('body_b64') or ''), validate=True)
    if len(body) > MAX_BODY:
        raise ValueError('request_body_too_large')
    parsed = urlsplit(payload['url'])
    method, host = payload['method'].upper(), task['_auth_host']
    # Auth audit retains origin and binding, never headers, body or query values.
    audit_url = f'{parsed.scheme}://{host}:{task["_port"]}/[authenticated-request]'
    headers = payload.get('headers') or {}
    if not isinstance(headers, dict):
        raise ValueError('invalid_request_headers')
    for key, value in headers.items():
        if not re.fullmatch(r'[A-Za-z0-9-]+', key) or '\r' in str(value) or '\n' in str(value):
            raise ValueError('invalid_request_headers')
    ok, reason, rid = LEDGER.reserve(task_id=task['task_id'], program=task['program_name'],
        host=host, limit=task['_auth_limit'], used_floor=task['_auth_used'], method=method,
        url=audit_url, kind='authenticated-http', agent=task['agent_id'],
        invocation=f'{task["task_id"]}:{task["delivery_id"]}:{task["_auth_receipt"]}:{int(payload.get("hop",0))}')
    if not ok:
        raise ValueError(reason.replace(' ', '_'))
    charge_ok, charge_reason = charge_run_budget(task, "guard.authenticated")
    if not charge_ok:
        LEDGER.refund(rid, task['task_id'], host,
                      "run budget exhausted before delivery")
        raise ValueError(charge_reason)
    used = LEDGER.usage(task['task_id'])['used']
    if not (STORES.charge_refresh(task, used) if task.get('_refresh') else STORES.charge_auth(task, used)):
        LEDGER.finish(rid, None, 0, 'Task changed before delivery; no request sent')
        raise ValueError('task_changed_before_delivery')
    status, size = None, 0
    try:
        path = parsed.path or '/'
        if parsed.query:
            path += '?' + parsed.query
        out = {k: str(v) for k, v in headers.items() if k.lower() not in HOP_HEADERS | {'host', 'content-length', 'accept-encoding'}}
        out.update({'Host': parsed.netloc, 'Connection': 'close', 'Accept-Encoding': 'identity', 'Content-Length': str(len(body))})
        head = f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k,v in out.items()) + '\r\n'
        # Pin the validated DNS address; verify TLS and SNI against the real host.
        with _target_socket(task) as raw:
            connection = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if parsed.scheme == 'https' else raw
            with connection:
                connection.sendall(head.encode('latin-1') + body)
                status, response_headers, response_body = read_upstream(connection, method)
        size = len(response_body)
        return {'version': AUTH_REQUEST_VERSION, 'decision': 'ADMITTED', 'request_id': rid,
                'status': status, 'headers': response_headers,
                'body_b64': base64.b64encode(response_body).decode(), 'used': used}
    finally:
        # Ambiguous delivery stays charged. No transport failure is auto-replayed.
        LEDGER.finish(rid, status, size, '' if status else 'authenticated transport failed; no retry')
        write_audit(lab=False, task_id=task['task_id'], rid=rid, line={
            'at': utc(), 'task_id': task['task_id'], 'agent_id': task['agent_id'],
            'program': task['program_name'], 'host': host, 'method': method,
            'url': audit_url, 'decision': 'ADMITTED', 'status': status, 'bytes': size})


class ProxyHandler(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self) -> None:
        try:
            self._handle()
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            return
        except Exception as exc:
            log(f"handler error: {type(exc).__name__}: {exc}")
            try:
                send_response(self, 502, b'{"error":"guard transport error"}',
                              "application/json")
            except Exception:
                pass

    def _auth(self, headers: dict[str, str], rid: str) -> tuple[str, str] | None:
        task_id, password = parse_proxy_auth(headers)
        if task_id:
            return task_id, password
        body = b'{"error":"Task-bound proxy credentials required"}'
        send_response(self, 407, body, "application/json",
                      {"Proxy-Authenticate": 'Basic realm="Watch Guard"',
                       "X-Watch-Guard-Request": rid})
        return None

    def _handle(self) -> None:
        request_line, headers = read_headers(self)
        if not request_line:
            return
        parts = request_line.split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]

        if target == BROKER_PATH:
            # Private root Broker channel on the existing Guard, not an Agent API.
            try:
                supplied = headers.get('x-watch-broker-key', '')
                if method != 'POST' or not _broker_key_matches(supplied):
                    send_response(self, 403, b'{"error":"root_broker_authorization_required"}', 'application/json')
                    return
                payload = json.loads(read_body(self, headers))
                result = authenticated_exchange(payload)
                send_response(self, 200, json.dumps(result).encode(), 'application/json')
            except ValueError as exc:
                # Admission reasons contain fixed codes, never request secrets.
                code = str(exc) if re.fullmatch(r'[A-Za-z0-9_ :.-]{1,200}', str(exc)) else 'authenticated_admission_denied'
                send_response(self, 403, json.dumps({'error': code}).encode(), 'application/json')
            except Exception:
                send_response(self, 503, b'{"error":"guard_authenticated_transport_unavailable"}', 'application/json')
            return

        if target.startswith("/__watch_guard_usage"):
            query = parse_qs(urlsplit(target).query)
            task_id = (query.get("task_id") or [""])[0]
            if not task_id:
                send_response(self, 400, b'{"error":"task_id required"}',
                              "application/json")
                return
            body = json.dumps(LEDGER.usage(task_id), sort_keys=True).encode()
            send_response(self, 200, body, "application/json")
            return

        if target == "/__watch_guard_health" or target.startswith("/__watch_guard_health?"):
            body = json.dumps({"ok": True, "at": utc(),
                               "listen": f"{LISTEN}:{PORT}",
                               "ledger": str(LEDGER.path),
                               "task_limit": TOTAL_LIMIT,
                               "host_limit": HOST_LIMIT}).encode()
            send_response(self, 200, body, "application/json")
            return

        if method == "CONNECT":
            self._connect(target, headers)
            return

        if not target.startswith("http://") and not target.startswith("https://"):
            send_response(self, 403, b'{"error":"absolute URL required"}',
                          "application/json")
            return

        task_id, password = parse_proxy_auth(headers)
        if not task_id:
            self._auth(headers, "G-none")
            return
        task, reason, lab = check_url(target, task_id, headers.get("x-watch-agent", ""))
        if not task:
            rid = LEDGER.deny(task_id=task_id, program="", host="",
                              method=method, url=target, kind="http",
                              reason=reason, agent=headers.get("x-watch-agent", ""))
            write_audit(lab=lab, task_id=task_id, rid=rid, line={
                "at": utc(), "task_id": task_id, "method": method, "url": target,
                "decision": "DENIED", "reason": reason, "program": ""})
            deny_response(self, rid, reason)
            return
        owner_problem = ownership_problem(task, password)
        if owner_problem:
            rid = LEDGER.deny(task_id=task_id, program=task["_program"],
                              host=(urlsplit(target).hostname or "").lower(),
                              method=method, url=target, kind="http",
                              reason=owner_problem,
                              agent=headers.get("x-watch-agent", ""))
            write_audit(lab=lab, task_id=task_id, rid=rid, line={
                "at": utc(), "task_id": task_id, "method": method, "url": target,
                "decision": "DENIED", "reason": owner_problem,
                "program": task["_program"]})
            deny_response(self, rid, owner_problem)
            return
        host = (urlsplit(target).hostname or "").lower()
        ok, why, rid = LEDGER.reserve(
            task_id=task_id, program=task["_program"], host=host,
            limit=budget_limit(task, lab), method=method, url=target, kind="http",
            agent=task["_agent"])
        if not ok:
            write_audit(lab=lab, task_id=task_id, rid=rid, line={
                "at": utc(), "task_id": task_id, "method": method, "url": target,
                "decision": "DENIED", "reason": why, "program": task["_program"]})
            deny_response(self, rid, why, 429)
            return

        started = time.monotonic()
        size = 0
        status = None
        error = ""
        stage = "prepare"
        try:
            body = read_body(self, headers)
            parsed = urlsplit(target)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            out_headers = {k: v for k, v in headers.items()
                           if k not in HOP_HEADERS and k != "host"}
            out_headers["host"] = host if parsed.port in (None, 80, 443) else f"{host}:{parsed.port}"
            out_headers["connection"] = "close"
            if body:
                out_headers["content-length"] = str(len(body))
            head = f"{method} {path} HTTP/1.1\r\n" + "".join(
                f"{k}: {v}\r\n" for k, v in out_headers.items()) + "\r\n"
            stage = "connect"
            with _target_socket(task) as conn:
                # From this point a TCP connection exists.  A later timeout or
                # failed send is ambiguous: the peer may have received the
                # request, so the budget is consumed and is never auto-replayed.
                stage = "connected"
                conn.settimeout(TIMEOUT)
                stage = "send"
                conn.sendall(head.encode("latin-1") + body)
                stage = "receive"
                status, resp_headers, resp_body = read_upstream(conn, method)
            size = len(resp_body)
            lines = [f"HTTP/1.1 {status} {self._reason(status)}"]
            for key, value in resp_headers:
                if key.lower() in {"transfer-encoding", "connection", "content-length"}:
                    continue
                lines.append(f"{key}: {value}")
            lines.extend([f"Content-Length: {len(resp_body)}", "Connection: close",
                          f"X-Watch-Guard-Request: {rid}",
                          "X-Watch-Guard-Decision: ADMITTED"])
            self.wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            self.wfile.write(resp_body)
            self.wfile.flush()
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
            try:
                send_response(self, 502,
                              json.dumps({"error": "target request failed",
                                          "detail": error, "request_id": rid}).encode(),
                              "application/json", {"X-Watch-Guard-Request": rid})
            except Exception:
                pass
        finally:
            refunded = False
            # Only a provably pre-delivery failure is refundable.  Once a TCP
            # connection or any request bytes exist, delivery is uncertain and
            # the reservation stays consumed.  The Guard never replays it.
            if status is None and error and refundable_http_failure(stage):
                refunded = LEDGER.refund(rid, task_id, host,
                                         f"pre-delivery {stage}: {error}")
            LEDGER.finish(rid, status, size,
                          error + (f" [stage={stage}]" if error else "") +
                          (" [budget refunded]" if refunded else ""))
            write_audit(lab=lab, task_id=task_id, rid=rid, line={
                "at": utc(), "task_id": task_id, "program": task["_program"],
                "host": host, "method": method, "url": target,
                "decision": "ADMITTED", "status": status, "bytes": size,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "error": error, "refunded": refunded})

    @staticmethod
    def _reason(status: int) -> str:
        return {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently",
                302: "Found", 304: "Not Modified", 400: "Bad Request",
                401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                405: "Method Not Allowed", 500: "Internal Server Error"}.get(status, "")

    def _connect(self, target: str, headers: dict[str, str]) -> None:
        task_id, password = parse_proxy_auth(headers)
        if not task_id:
            self._auth(headers, "G-none")
            return
        if ":" in target:
            host, _, port_text = target.rpartition(":")
            try:
                port = int(port_text)
            except ValueError:
                send_response(self, 403, b'{"error":"invalid CONNECT port"}',
                              "application/json")
                return
        else:
            host, port = target, 443
        host = host.strip().lower().strip("[]")
        profile = LAB_HOSTS.get(host) or LAB_IPS.get(host)
        if profile:
            rid = LEDGER.deny(task_id=task_id, program=str(profile["program"]), host=host,
                              method="CONNECT", url=target, kind="connect",
                              reason="lab traffic must use the exact HTTP origin",
                              agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, "lab traffic must use the exact HTTP origin")
            return
        task = STORES.prod_task(task_id)
        if not task:
            rid = LEDGER.deny(task_id=task_id, program="", host=host, method="CONNECT",
                              url=target, kind="connect",
                              reason="no running production Task owns this request",
                              agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, "no running production Task owns this request")
            return
        scanner_problem = scanner_transport_problem(task)
        if scanner_problem:
            rid = LEDGER.deny(
                task_id=task_id, program=task.get("program_name") or "",
                host=host, method="CONNECT", url=target, kind="connect",
                reason=scanner_problem,
                agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, scanner_problem)
            return
        # Owner-authorized object-population is the one sanctioned use of the
        # authenticated browser proxy: the owner explicitly authorizes writes to
        # their OWN account to build owned-object IDOR test state. Admit only an
        # explicit populate task bound to its own auth_account; the route-level
        # admission below still enforces asset/program scope, ownership and budget
        # for every request, and the session cookies are the owner's own.
        _populate = bool((task.get('metadata') or {}).get('populate_intent')
                         and task.get('auth_account'))
        if task.get('auth_required') and not _populate:
            deny_response(self, 'G-auth-closed', 'authenticated Tasks require the task-bound Broker transport')
            return
        owner_problem = ownership_problem(task, password)
        if owner_problem:
            rid = LEDGER.deny(task_id=task_id, program=task.get("program_name") or "",
                              host=host, method="CONNECT", url=target, kind="connect",
                              reason=owner_problem,
                              agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, owner_problem)
            return
        if host not in allowed_hosts(task, False):
            rid = LEDGER.deny(task_id=task_id, program=task.get("program_name") or "",
                              host=host, method="CONNECT", url=target, kind="connect",
                              reason="host is outside this Task's authorized asset",
                              agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, "host is outside this Task's authorized asset")
            return
        if not STORES.scope_ok(task.get("program_name") or "", host):
            rid = LEDGER.deny(task_id=task_id, program=task.get("program_name") or "",
                              host=host, method="CONNECT", url=target, kind="connect",
                              reason="host outside live Program scope",
                              agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, "host outside live Program scope")
            return
        try:
            pinned, _ = resolve_pinned(host, port, lab=False)
        except (OSError, ValueError) as exc:
            rid = LEDGER.deny(task_id=task_id, program=task.get("program_name") or "",
                              host=host, method="CONNECT", url=target, kind="connect",
                              reason=str(exc), agent=headers.get("x-watch-agent", ""))
            deny_response(self, rid, str(exc))
            return
        ok, why, rid = LEDGER.reserve(
            task_id=task_id, program=task.get("program_name") or "", host=host,
            limit=budget_limit(task, False), method="CONNECT", url=target,
            kind="connect", agent=headers.get("x-watch-agent", ""))
        if not ok:
            deny_response(self, rid, why, 429)
            return
        started = time.monotonic()
        total = 0
        tunnel_established = False
        try:
            upstream = socket.create_connection((pinned, port), timeout=TIMEOUT)
            # The TCP connection itself reached the target.  If the client
            # never sends bytes, treat that as consumed rather than replaying
            # or refunding an ambiguous connection.
            tunnel_established = True
            upstream.settimeout(TIMEOUT)
            self.wfile.write(
                ("HTTP/1.1 200 Connection Established\r\n"
                 f"X-Watch-Guard-Request: {rid}\r\n"
                 "X-Watch-Guard-Decision: ADMITTED\r\n\r\n").encode())
            self.wfile.flush()
            self.connection.settimeout(TIMEOUT)
            sockets = [self.connection, upstream]
            import select
            while True:
                readable, _, _ = select.select(sockets, [], [], TIMEOUT)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    total += len(data)
                    (upstream if sock is self.connection else self.connection).sendall(data)
                    if total > MAX_BODY * 4:
                        return
        except Exception as exc:
            LEDGER.finish(rid, None, total, f"{type(exc).__name__}: {str(exc)[:200]}")
        finally:
            try:
                upstream.close()
            except Exception:
                pass
            refunded = False
            # Refund only when the upstream connection was never established.
            # A connected-but-silent tunnel is ambiguous and stays charged.
            if refundable_connect_failure(total, tunnel_established):
                refunded = LEDGER.refund(rid, task_id, host,
                                         "CONNECT failed before target connection")
            LEDGER.finish(rid, None, total,
                          ("[budget refunded]" if refunded else
                           "[tunnel ambiguous; budget consumed]"
                           if total == 0 and tunnel_established else ""))
            write_audit(lab=False, task_id=task_id, rid=rid, line={
                "at": utc(), "task_id": task_id,
                "program": task.get("program_name") or "", "host": host,
                "method": "CONNECT", "url": f"{host}:{port}",
                "decision": "ADMITTED", "status": None, "bytes": total,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "refunded": refunded})


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(STATE, 0o700)
    except OSError:
        pass
    with Server((LISTEN, PORT), ProxyHandler) as server:
        log(f"watch-guard listening on {LISTEN}:{PORT}; ledger={LEDGER.path}")
        server.serve_forever()


if __name__ == "__main__":
    main()
