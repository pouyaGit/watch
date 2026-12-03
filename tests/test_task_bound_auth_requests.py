"""Stored-session boundary tests. No production Task, Vault or target is used."""
from __future__ import annotations

import base64
import copy
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault('WATCH_GUARD_STATE', tempfile.mkdtemp(prefix='watch-auth-test-ledger-'))
from bughunt import auth, authorization, broker, cdp, cli, config, db, guard, guard_server as gs, login, openbot, readiness, tasks, tick

OLD = 'SYNTHETIC_COOKIE_20261108_OLD_ONLY'
NEW = 'SYNTHETIC_COOKIE_20261108_NEW_ONLY'
ORIGIN, HOST, ACCOUNT = 'accounts.example.test', 'app.example.test', 'fixture-owner'
AGENT, DELIVERY, TASK = 'agent-fixture-idor', 'delivery-fixture', 'T-LOCAL-AUTH-BOUND'
REAL_IDOR_AGENT = 'agent-462b7b45-09cd-4146-95a2-5cf555ce8f63'
SCHEDULER_ROLE = 'ZZ_NATIVE_WRAPPER_DELIVERY'


class MappingCollection:
    def __init__(self, stores):
        self.stores = stores

    def find_one(self, query):
        agent_id = self.stores.mapping_agents.get(query.get('role'))
        return {'agent_id': agent_id} if agent_id else None

    def insert_one(self, row):
        return None


class FixtureStores(gs.Stores):
    def __init__(self, task, session, account):
        self.task, self.session, self.account = task, session, account
        self.mapping_agents = {'WATCH_IDOR_BAC': AGENT}
        self.prod_db = {'agents': MappingCollection(self),
                        'guard_requests': MappingCollection(self)}
        self.ready = True
        self.lock = threading.Lock()

    def prod_task(self, task_id):
        with self.lock:
            return copy.deepcopy(self.task) if task_id == self.task['task_id'] else None

    def lab_task(self, task_id):
        return None

    def scope_ok(self, program, host, **kwargs):
        return program == 'fixture' and host in {ORIGIN, HOST, 'other.example.test'}

    def resource_ready(self):
        return self.ready

    def auth_metadata(self, origin, account):
        if (origin, account) != (ORIGIN, ACCOUNT):
            return {}, {}
        return copy.deepcopy(self.account), copy.deepcopy(self.session)

    def charge_auth(self, task, used):
        with self.lock:
            if (self.task['status'] != 'running' or self.task['agent_id'] != task['agent_id'] or
                    self.task['deadline'] <= db.utcnow().replace(tzinfo=None)):
                return False
            self.task['request_count'] = max(self.task.get('request_count',0), used)
            self.task['budget']['requests_used'] = max(self.task['budget'].get('requests_used',0), used)
            return True


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        cookie = self.headers.get('Cookie') or ''
        self.server.calls.append({'path': self.path, 'cookie_received': bool(cookie),
                                       'cookie': cookie})
        if self.path == '/protected?redirect=1':
            body = b''
            self.send_response(302)
            self.send_header('Location', '/protected?after=1')
        elif (getattr(self.server, 'mode', '') == 'protected'
              and 'BOB_COOKIE' in cookie):
            body = json.dumps({'error': 'forbidden'}).encode()
            self.send_response(403)
        elif (getattr(self.server, 'mode', '') == 'other_object'
              and 'BOB_COOKIE' in cookie):
            body = json.dumps({'object_id': 'fixture-object-other',
                               'echo': OLD, 'access_token': NEW}).encode()
            self.send_response(200)
        else:
            body = json.dumps({'object_id': 'fixture-object-123456', 'echo': OLD,
                               'fresh_echo': NEW, 'access_token': NEW}).encode()
            self.send_response(200)
        self.send_header('Set-Cookie', f'sid={NEW}; Path=/; HttpOnly')
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TaskBoundIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_dir = tempfile.TemporaryDirectory(prefix='watch-auth-local-tls-')
        directory = Path(cls.cert_dir.name)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-keyout',str(directory/'key.pem'),'-out',str(directory/'cert.pem'),
            '-subj','/CN=app.example.test','-addext','subjectAltName=DNS:app.example.test'],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        cls.cert_dir.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='watch-auth-fixture-')
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.root = root
        self.target = ThreadingHTTPServer(('127.0.0.1',0), TargetHandler)
        self.target.calls = []
        self.target_thread = threading.Thread(target=self.target.serve_forever,kwargs={'poll_interval':.01},daemon=True)
        self.target_thread.start()
        self.addCleanup(self.target.server_close)
        self.addCleanup(self.target.shutdown)
        self.url = f'http://{HOST}:{self.target.server_port}/protected'
        self.task = {'task_id': TASK,'program_name':'fixture','asset':HOST,'endpoint':self.url,
            'method':'GET','agent_id':AGENT,'agent_role':'WATCH_IDOR_BAC','delivery_id':DELIVERY,
            'status':'running','category':'WATCH_IDOR_BAC','auth_required':True,'quality_gate_passed':True,
            'auth_target':ORIGIN,'auth_account':ACCOUNT,'auth_program':'fixture',
            'deadline':db.utcnow().replace(tzinfo=None)+timedelta(minutes=10),
            'budget':{'max_requests':4,'requests_used':0},'request_count':0}
        self.session = {'target':ORIGIN,'account':ACCOUNT,'status':'active','source':'synthetic',
            'expires_at':db.utcnow().replace(tzinfo=None)+timedelta(hours=1)}
        self.account = {'target':ORIGIN,'account':ACCOUNT,'program':'fixture','allowed_hosts':[]}
        self.state = {'cookies':[{'name':'sid','value':OLD,'domain':HOST,'path':'/','expires':-1,
                                 'httpOnly':True,'secure':False}],'origins':[]}
        self.stores = FixtureStores(self.task,self.session,self.account)
        self.native_db = root/'native.db'
        with sqlite3.connect(self.native_db) as con:
            con.executescript('''CREATE TABLE projection_threads(thread_id TEXT,agent_id TEXT,active_turn_id TEXT);
                CREATE TABLE projection_turns(turn_id TEXT,provider_session_id TEXT,started_at TEXT);
                CREATE TABLE projection_provider_sessions(id TEXT,external_session_id TEXT,provider TEXT);
                CREATE TABLE projection_deliveries(delivery_id TEXT,recipient_agent_id TEXT,status TEXT,turn_id TEXT);
                CREATE TABLE provider_history_staging(item_key TEXT,item_json TEXT,item_index INTEGER,session_id TEXT,turn_id TEXT);''')
            con.execute('INSERT INTO projection_threads VALUES(?,?,?)',('thread',AGENT,'turn'))
            con.execute('INSERT INTO projection_turns VALUES(?,?,?)',('turn','session',db.iso()))
            con.execute('INSERT INTO projection_provider_sessions VALUES(?,?,?)',('session','ses_fixture','opencode'))
            con.execute('INSERT INTO projection_deliveries VALUES(?,?,?,?)',(DELIVERY,AGENT,'running','turn'))
        self.receipts = 0
        self.ledger = gs.Ledger(root/'ledger.sqlite3')
        self.addCleanup(self.ledger.con.close)
        key = root/'broker-guard.key'
        key.write_text('synthetic-root-channel-key-not-an-owner-credential')
        key.chmod(0o600)
        self.guard_server = gs.Server(('127.0.0.1',0),gs.ProxyHandler)
        self.guard_thread = threading.Thread(target=self.guard_server.serve_forever,kwargs={'poll_interval':.01},daemon=True)
        self.guard_thread.start()
        self.addCleanup(self.guard_server.server_close)
        self.addCleanup(self.guard_server.shutdown)
        self.guard_url = f'http://127.0.0.1:{self.guard_server.server_address[1]}'
        patches = [mock.patch.object(gs,'STORES',self.stores),mock.patch.object(gs,'LEDGER',self.ledger),
            mock.patch.object(gs,'BROKER_KEY',key),mock.patch.object(guard,'BROKER_KEY',key),
            mock.patch.object(guard,'PROXY_URL',self.guard_url),
            mock.patch.object(gs,'resolve_pinned',return_value=('127.0.0.1',['127.0.0.1'])),
            mock.patch.object(openbot,'_query',side_effect=self.query_native),
            mock.patch.object(config,'REPORTS',root/'reports'),
            mock.patch.object(gs,'evidence_path',side_effect=lambda lab,task:root/'reports'/'evidence'/task/'guard-audit.txt'),
            mock.patch.object(broker.auth,'resolve_identity',side_effect=self.identity),
            mock.patch.object(broker.auth,'host_in_program_scope',side_effect=self.stores.scope_ok),
            mock.patch.object(broker,'_account',return_value=self.account),
            mock.patch.object(broker,'_session',return_value=self.session),
            mock.patch.object(broker.vault,'get_state',side_effect=lambda key:copy.deepcopy(self.state)),
            mock.patch.object(broker.vault,'put_state'),
            mock.patch.object(broker.db,'auth_sessions',return_value=mock.Mock()),
            mock.patch.object(openbot,'native_request_receipt',return_value=None)]
        self.mocks=[p.start() for p in patches]
        for patch in reversed(patches):self.addCleanup(patch.stop)
        self.scheduler_task_ids=[]

    def tearDown(self):
        if self.scheduler_task_ids:
            db.tasks().delete_many({'task_id':{'$in':self.scheduler_task_ids}})
            db.task_events().delete_many({'task_id':{'$in':self.scheduler_task_ids}})
            db.coverage().delete_many({'task_id':{'$in':self.scheduler_task_ids}})

    def identity(self,target,account=None):
        if target not in {ORIGIN,HOST} or account not in (None,ACCOUNT):return None
        return {'origin':ORIGIN,'account':ACCOUNT,'program':'fixture','doc':self.account}

    def query_native(self,sql,params):
        with sqlite3.connect(f'file:{self.native_db}?mode=ro',uri=True) as con:
            con.row_factory=sqlite3.Row
            return [dict(row) for row in con.execute(sql,params)]

    def payload(self, **changes):
        values = dict(target=ORIGIN, account=ACCOUNT, url=self.url,
                      task_id=TASK, agent_id=AGENT, delivery_id=DELIVERY)
        values.update(changes)
        return broker.RequestIn(**values)

    def prepare(self,payload,*,native_agent=AGENT,exit_code=0):
        spec=broker._auth_binding(payload,ORIGIN,payload.account,
                                  payload.url,payload.method)['request_spec']
        payload.approval_sha256=guard.request_digest(spec)
        self.receipts+=1
        turn,session=('turn','session') if native_agent==AGENT else ('other-turn','other-session')
        row={'type':'toolCall','status':'completed','arguments':{'command':guard.request_plan_command(spec)},
             'result':{'metadata':{'exit':exit_code}}}
        with sqlite3.connect(self.native_db) as con:
            con.execute('INSERT INTO provider_history_staging VALUES(?,?,?,?,?)',
                ('native-plan-'+str(self.receipts),json.dumps(row),self.receipts,session,turn))
        return payload

    def native_command(self,command,*,
                       native_agent=AGENT,session='session',turn='turn',exit_code=0):
        """Record a provider-owned shell tool call exactly as OpenBot stored it."""
        self.receipts+=1
        row={'type':'toolCall','status':'completed','name':command,
             'arguments':{'command':command},
             'result':{'metadata':{'status':'completed','exit':exit_code}}}
        with sqlite3.connect(self.native_db) as con:
            con.execute('INSERT INTO provider_history_staging VALUES(?,?,?,?,?)',
                ('native-shell-'+str(self.receipts),json.dumps(row),self.receipts,
                 session,turn))
        return f'native-shell-{self.receipts}'

    def request(self,payload=None):
        return broker.authenticated_request(payload or self.prepare(self.payload()),'fixture-agent-auth')

    def deny(self,payload,code=None):
        before=len(self.target.calls)
        with self.assertRaises(broker.HTTPException) as error:self.request(payload)
        if code:self.assertIn(code,str(error.exception.detail))
        self.assertEqual(len(self.target.calls),before)
        return error.exception

    def test_correct_native_agent_running_task_and_session_allowed_and_charged(self):
        result=self.request()
        self.assertEqual(result['status'],200)
        self.assertTrue(self.target.calls[0]['cookie_received'])
        self.assertEqual(result['task_id'],TASK)
        self.assertEqual(result['agent_role'],'WATCH_IDOR_BAC')
        self.assertEqual(self.ledger.usage(TASK)['used'],1)
        self.assertEqual(self.task['budget']['requests_used'],1)
        self.assertEqual(self.task['request_count'],1)
        self.assertEqual(result['request_count'],1)
        public=json.dumps(result)+'\n'+Path(result['evidence_path']).read_text()
        audit=(self.root/'reports'/'evidence'/TASK/'guard-audit.txt').read_text()
        for secret in (OLD,NEW):
            self.assertNotIn(secret,public)
            self.assertNotIn(secret,audit)
        self.assertIn('fixture-object-123456',public)

    def test_expired_account_tokens_with_six_live_edge_cookies_never_dispatch(self):
        expired = (db.utcnow() - timedelta(minutes=30)).timestamp()
        self.state['cookies'] = [
            {'name': name, 'value': OLD, 'domain': HOST, 'path': '/', 'expires': expired}
            for name in ('access.token.accounts.prod.us', 'refresh.token.accounts.prod.us')]
        self.state['cookies'] += [
            {'name': name, 'value': OLD, 'domain': HOST, 'path': '/', 'expires': -1}
            for name in ('visid_incap_1', 'visid_incap_2', 'incap_ses_1',
                         'incap_ses_2', 'nlbi_1', 'nlbi_2')]
        self.deny(self.prepare(self.payload()), 'AUTH_MATERIAL_EXPIRED')
        self.assertEqual(self.ledger.usage(TASK)['used'], 0)
        self.assertEqual(self.task['budget']['requests_used'], 0)

    def test_guard_freshness_deadline_overrides_active_administrative_ttl(self):
        from bughunt import auth_material
        self.session['auth_material'] = {
            'version': auth_material.VERSION, 'origin': ORIGIN, 'account': ACCOUNT,
            'cookie_names': ['sid'], 'usable': True,
            'usable_until': db.utcnow() - timedelta(seconds=1)}
        self.deny(self.prepare(self.payload()), 'AUTH_MATERIAL_EXPIRED')
        self.assertEqual(self.ledger.usage(TASK)['used'], 0)

    def test_guard_rejects_auth_material_bound_to_a_different_account(self):
        from bughunt import auth_material
        self.session['auth_material'] = {
            'version': auth_material.VERSION, 'origin': ORIGIN, 'account': 'another',
            'cookie_names': ['sid'], 'usable': True, 'usable_until': None}
        self.deny(self.prepare(self.payload()), 'AUTH_MATERIAL_BINDING_MISMATCH')

    def test_edge_only_session_does_not_dispatch(self):
        self.state['cookies'][0]['name'] = 'incap_ses_1'
        self.deny(self.prepare(self.payload()), 'AUTH_MATERIAL_AUXILIARY_ONLY')
        self.assertEqual(self.ledger.usage(TASK)['used'], 0)

    def test_captured_application_cookie_rotation_remains_task_bound_and_charged_once(self):
        from bughunt import auth_material
        self.session['auth_material'] = auth_material.assess(self.state, self.url,
            origin=ORIGIN, account=ACCOUNT, application=True, required_names=['sid'])
        self.session['captured_auth_hosts'] = [ORIGIN, HOST]
        result = self.request()
        self.assertEqual(result['status'], 200)
        self.assertEqual(self.ledger.usage(TASK)['used'], 1)
        self.assertEqual(self.task['budget']['requests_used'], 1)
        broker.vault.put_state.assert_called_once()
        fields = broker.db.auth_sessions().update_one.call_args.args[1]['$set']
        self.assertTrue(fields['auth_material']['usable'])
        self.assertEqual(fields['auth_material']['host'], HOST)

    def test_natural_scheduler_delivery_with_real_idor_agent_and_shell_wrapper(self):
        """Scheduler lease/send/claim -> real CLI -> Broker + Guard -> local fixture."""
        import shlex
        from bughunt import interactive
        task, _ = tasks.create(
            program='fixture', asset=HOST, endpoint=self.url,
            category='WATCH_DISCOVERY', agent_role=SCHEDULER_ROLE,
            title='Synthetic natural delivery', brief='Local fixture only.',
            priority=50, auth_required=True, auth_target=ORIGIN,
            auth_account=ACCOUNT, quality_gate_passed=True,
            created_by='operator-test', test_mode=True,
            max_requests=1, timeout_minutes=15,
            metadata={'kind': 'owner_access_verification'}, force=True)
        self.scheduler_task_ids.append(task['task_id'])
        resolved = {'agent_id': REAL_IDOR_AGENT, 'name': 'IDOR Hunter',
                    'allow_automation': True}
        with mock.patch.object(tasks.db, 'acquire_lock', return_value='test-lock'), \
             mock.patch.object(tasks.db, 'release_lock'), \
             mock.patch.object(tasks, '_running_counts', return_value=(0, {}, {}, 0)), \
             mock.patch.object(tasks.db, 'get_state',
                               side_effect=lambda key, default=None:
                               {'dispatch_ceiling': 2}
                               if key == 'resource_guard' else default), \
             mock.patch.object(auth, 'session_active', return_value=True), \
             mock.patch.object(auth, 'host_in_program_scope', return_value=True), \
             mock.patch.object(readiness, 'session_readiness',
                               return_value={'state': 'ACTIVE'}), \
             mock.patch.object(openbot, 'resolve', return_value=resolved):
            plan = tasks.dispatch_plan(limit=1, roles={SCHEDULER_ROLE},
                                       include_test=True)
        self.assertEqual([row['task_id'] for row in plan], [task['task_id']])
        with mock.patch.object(openbot, 'resolve', return_value=resolved), \
             mock.patch.object(openbot, 'send_message',
                               return_value={'deliveries': [{'id': DELIVERY}]}):
            entries = tick.deliver_plan(plan, auto_send=True)
        self.assertEqual(entries[0]['delivery_id'], DELIVERY)
        with mock.patch.object(openbot, 'delivery_is_active_for_agent',
                               return_value=True):
            claimed = tasks.claim(task['task_id'], REAL_IDOR_AGENT)
        self.assertEqual(claimed['status'], 'running')

        task = tasks.get(task['task_id'])
        self.task, self.stores.task = task, task
        self.stores.mapping_agents[SCHEDULER_ROLE] = REAL_IDOR_AGENT
        with sqlite3.connect(self.native_db) as con:
            con.execute('UPDATE projection_deliveries SET recipient_agent_id=? '
                        'WHERE delivery_id=?', (REAL_IDOR_AGENT, DELIVERY))
            con.execute('UPDATE projection_threads SET agent_id=? WHERE agent_id=?',
                        (REAL_IDOR_AGENT, AGENT))
        parser = cli.build_parser()
        base = ['auth', 'request', '--task-id', task['task_id'],
                '--target', ORIGIN, '--account', ACCOUNT, '--method', 'GET',
                '--url', self.url]
        who = {'agent_id': REAL_IDOR_AGENT, 'role': SCHEDULER_ROLE}
        with mock.patch.object(interactive, 'actor', return_value=who), \
             mock.patch.object(openbot, 'delivery_is_active_for_agent',
                               return_value=True), \
             mock.patch.object(cli, '_print') as output, \
             mock.patch.object(auth, 'broker_call') as broker_call:
            cli.cmd_auth(parser.parse_args(base + ['--describe-binding']))
            described = output.call_args.args[0]
            cli.cmd_auth(parser.parse_args(
                shlex.split(described['prepare_command'])[1:]))
            self.assertTrue(output.call_args.args[0]['prepared'])
            broker_call.assert_not_called()

        # This is the real provider shape: the canonical plan command inside a
        # short shell wrapper, exactly as the retained OpenBot trace shows.
        executable, *arguments = shlex.split(described['prepare_command'])
        wrapped = (f'export BB={executable}\n$BB ' + shlex.join(arguments) +
                   ' 2>&1 | head -n 30')
        self.native_command(wrapped)
        payload = broker.RequestIn(
            target=ORIGIN, account=ACCOUNT, url=self.url,
            task_id=task['task_id'], agent_id=REAL_IDOR_AGENT,
            delivery_id=DELIVERY,
            approval_sha256=described['request_digest'])
        result = broker.authenticated_request(payload, 'fixture-agent-auth')
        self.assertEqual(result['status'], 200)
        self.assertTrue(self.target.calls[0]['cookie_received'])
        self.assertEqual(self.ledger.usage(task['task_id'])['used'], 1)
        self.assertEqual(self.task['budget']['requests_used'], 1)
        self.assertEqual(len(self.target.calls), 1)

    def test_forged_correct_ids_without_native_receipt_denied(self):
        payload=self.payload()
        spec=broker._auth_binding(payload,ORIGIN,ACCOUNT,payload.url,payload.method)['request_spec']
        payload.approval_sha256=guard.request_digest(spec)
        self.deny(payload,'native_request_plan_receipt_missing')
        self.mocks[13].assert_not_called()

    def test_wrong_native_sender_cannot_impersonate_assigned_agent(self):
        self.deny(self.prepare(self.payload(),native_agent='other-agent'),'native_request_plan_receipt_missing')

    def test_wrong_agent_denied(self):
        payload=self.payload();payload.agent_id='other-agent'
        self.deny(self.prepare(payload),'task_native_agent_mismatch')

    def test_wrong_assigned_role_denied(self):
        self.task['agent_role']='WATCH_XSS'
        self.deny(self.prepare(self.payload()),'task_role_mapping_mismatch')

    def test_wrong_task_denied(self):
        payload=self.payload();payload.task_id='T-NOT-REAL'
        self.deny(self.prepare(payload),'running_task_required')

    def test_missing_task_or_agent_or_delivery_denied(self):
        for field in ('task_id','agent_id','delivery_id'):
            payload=self.payload();setattr(payload,field,'')
            self.deny(payload,'task_agent_and_delivery_required')

    def test_wrong_delivery_denied(self):
        payload=self.payload();payload.delivery_id='wrong-delivery'
        self.deny(self.prepare(payload),'task_native_delivery_mismatch')

    def test_stale_or_completed_delivery_denied(self):
        with sqlite3.connect(self.native_db) as con:
            con.execute("UPDATE projection_deliveries SET status='completed' "
                        "WHERE delivery_id=?",(DELIVERY,))
        self.deny(self.prepare(self.payload()),'native_delivery_not_running_or_active_turn_missing')
        self.assertEqual(self.target.calls,[])
        self.assertEqual(self.ledger.usage(TASK)['used'],0)

    def test_replayed_delivery_cannot_send_or_charge_twice(self):
        payload=self.prepare(self.payload())
        first=self.request(payload)
        self.assertEqual(first['status'],200)
        self.deny(payload,'native_request_plan_already_used')
        self.assertEqual(len(self.target.calls),1)
        self.assertEqual(self.ledger.usage(TASK)['used'],1)
        self.assertEqual(self.task['budget']['requests_used'],1)

    def test_completed_cancelled_queued_assigned_or_failed_task_denied(self):
        for state in ('completed','cancelled','queued','assigned','failed','blocked_auth'):
            self.task['status']=state
            self.deny(self.prepare(self.payload()),'running_task_required')

    def test_wrong_program_denied(self):
        self.task['program_name']='other-program';self.task['auth_program']='other-program'
        self.deny(self.prepare(self.payload()),'session_program_or_account_mismatch')

    def test_wrong_account_attachment_denied(self):
        self.task['auth_account']='other-account'
        self.deny(self.prepare(self.payload()),'attachment_mismatch')

    def test_login_task_or_anonymous_task_cannot_use_stored_session(self):
        self.task['category']='AUTH_LOGIN'
        self.deny(self.prepare(self.payload()),'authenticated_task_attachment_required')
        self.task['category']='WATCH_IDOR_BAC';self.task['auth_required']=False
        self.deny(self.prepare(self.payload()),'authenticated_task_attachment_required')

    def test_task_without_quality_admission_denied(self):
        self.task['quality_gate_passed']=False
        self.deny(self.prepare(self.payload()),'task_quality_gate_required')

    def test_watch_discovery_access_verification_is_admitted_without_hypothesis(self):
        # Owner-approved read-only access verification is not a vulnerability
        # hunt. WATCH_DISCOVERY deliberately has no four-part attack hypothesis;
        # quality_gate_passed is the operator admission flag, not a finding claim.
        self.task.update({'category':'WATCH_DISCOVERY',
            'title':'Owner-approved CA read/list access verification',
            'metadata':{'kind':'owner_access_verification','security_finding':False}})
        self.task.pop('hypothesis',None)
        result=self.request()
        self.assertEqual(result['status'],200)
        self.assertEqual(self.ledger.usage(TASK)['used'],1)
        self.assertEqual(self.task['budget']['requests_used'],1)

    def test_expired_session_denied_before_vault(self):
        self.session['expires_at']=db.utcnow().replace(tzinfo=None)-timedelta(seconds=1)
        self.deny(self.prepare(self.payload()),'session_expired_or_inactive')
        self.mocks[13].assert_not_called()

    def test_expired_task_deadline_and_lease_denied(self):
        self.task['deadline']=db.utcnow().replace(tzinfo=None)-timedelta(seconds=1)
        self.deny(self.prepare(self.payload()),'task_deadline_expired')
        self.task['deadline']=db.utcnow().replace(tzinfo=None)+timedelta(minutes=1)
        self.task['lease_until']=db.utcnow().replace(tzinfo=None)-timedelta(seconds=1)
        self.deny(self.prepare(self.payload()),'task_lease_expired')

    def test_exhausted_task_budget_denied(self):
        self.task['budget']['requests_used']=4
        self.deny(self.prepare(self.payload()),'task_request_budget_exhausted')

    def test_exhausted_shared_guard_budget_cannot_be_reset_by_mongo_counter(self):
        self.ledger.reserve(task_id=TASK,program='fixture',host=HOST,limit=1,
            method='GET',url='fixture',kind='fixture-seed',agent=AGENT)
        self.deny(self.prepare(self.payload()),'task_budget_exhausted')

    def test_request_plan_cannot_be_replayed(self):
        payload=self.prepare(self.payload());self.request(payload)
        self.deny(payload,'native_request_plan_already_used')
        self.assertEqual(self.ledger.usage(TASK)['used'],1)

    def test_changed_request_after_native_prepare_denied(self):
        payload=self.prepare(self.payload());payload.url+='?changed=1'
        self.deny(payload,'native_request_plan_binding_required')

    def test_failed_native_prepare_receipt_denied(self):
        self.deny(self.prepare(self.payload(),exit_code=1),'native_request_plan_execution_failed')

    def test_wrong_task_host_denied(self):
        payload=self.payload();payload.url=self.url.replace(HOST,'other.example.test')
        self.deny(self.prepare(payload),'request_host_outside_task')

    def test_origin_cookie_does_not_authorize_sibling_application(self):
        self.state['cookies'][0]['domain']=ORIGIN
        self.deny(self.prepare(self.payload()),'AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH')

    def test_cookie_path_secure_and_expiry_respected(self):
        for changes in ({'path':'/different'},{'secure':True},{'expires':1}):
            self.state['cookies'][0].update({'path':'/','secure':False,'expires':-1},**changes)
            self.deny(self.prepare(self.payload()), 'AUTH_MATERIAL_EXPIRED' if 'expires' in changes
                      else 'AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH')

    def test_account_allowed_host_scope_denied(self):
        self.account['allowed_hosts']=['=other.example.test']
        self.deny(self.prepare(self.payload()),'account_host_scope_denied')

    def test_resource_guard_no_capacity_denied(self):
        self.stores.ready=False
        self.deny(self.prepare(self.payload()),'resource_guard_unavailable_or_paused')

    def test_legacy_native_session_without_retirement_is_not_admitted(self):
        self.session['source']='openbot_browser'
        self.deny(self.prepare(self.payload()),'native_session_retirement_required')

    def test_caller_cookie_authorization_and_proxy_headers_denied(self):
        for header in ('Cookie','Authorization','X-Watch-Task','Host','Proxy-Authorization'):
            payload=self.payload();payload.headers={header:'synthetic-caller-value'}
            self.deny(self.prepare(payload),'caller_auth_or_transport_headers_forbidden')

    def test_redirects_each_charge_shared_budget(self):
        payload=self.payload(follow_redirects=True);payload.url+='?redirect=1'
        result=self.request(self.prepare(payload))
        self.assertEqual(result['request_count'],2)
        self.assertEqual(self.task['budget']['requests_used'],2)
        self.assertEqual(self.ledger.usage(TASK)['used'],2)
        self.assertEqual(len(self.target.calls),2)

    def test_redirect_cannot_exceed_task_budget(self):
        self.task['budget']['max_requests']=1
        payload=self.payload(follow_redirects=True);payload.url+='?redirect=1'
        with self.assertRaises(broker.HTTPException):self.request(self.prepare(payload))
        self.assertEqual(len(self.target.calls),1)
        self.assertEqual(self.ledger.usage(TASK)['used'],1)

    def test_no_unguarded_context_or_browser_fallback(self):
        with mock.patch('playwright.sync_api.sync_playwright') as factory:
            with self.assertRaisesRegex(RuntimeError,'unguarded_authenticated_transport_disabled'):
                broker._request_context(self.state)
            for state in (self.state,{}):
                with self.assertRaisesRegex(RuntimeError,'authenticated_browser_not_task_metered'):
                    cdp.browser_surface(state,self.url)
            factory.assert_not_called()
        with self.assertRaises(broker.HTTPException) as error:
            broker.browser_render(broker.BrowserIn(target=ORIGIN,account=ACCOUNT,url=self.url))
        self.assertIn('not_task_metered',str(error.exception.detail))
        self.mocks[13].assert_not_called()

    def test_resource_reference_and_persistent_dell_fail_closed(self):
        payload=self.payload(resource_ref='rid_fixture',resource_owner_account='other')
        self.deny(self.prepare(payload),'resource_reference_transport_not_task_metered')
        self.account['login_backend']='playwright_dell'
        # The persistent Dell transport is gone: every Dell-account request is
        # task-bound and first refused outside the approved Dell origin.
        self.deny(self.prepare(self.payload()),'dell_request_outside_approved_origin')

    def test_guard_failure_has_no_direct_transport_fallback(self):
        with mock.patch.object(guard,'PROXY_URL','http://127.0.0.1:1'):
            self.deny(self.prepare(self.payload()),'guard_unavailable_no_direct_fallback')
        self.mocks[13].assert_not_called()

    def test_private_guard_channel_rejects_broker_token_or_no_root_key(self):
        binding=broker._auth_binding(self.prepare(self.payload()),ORIGIN,ACCOUNT,self.url,'GET')
        request=urllib.request.Request(self.guard_url+gs.BROKER_PATH,
            data=json.dumps({**binding,'mode':'request'}).encode(),method='POST',
            headers={'X-Watch-Broker-Key':'synthetic-agent-broker-token'})
        with self.assertRaises(urllib.error.HTTPError) as error:urllib.request.urlopen(request)
        self.assertEqual(error.exception.code,403)
        self.assertEqual(self.target.calls,[])

    def test_authenticated_task_cannot_use_legacy_http_or_connect(self):
        basic=base64.b64encode((TASK+':WATCH_IDOR_BAC').encode()).decode()
        for target,method in ((self.url,'GET'),(HOST+':443','CONNECT')):
            with socket.create_connection(self.guard_server.server_address) as connection:
                connection.sendall(f'{method} {target} HTTP/1.1\r\nProxy-Authorization: Basic {basic}\r\n\r\n'.encode())
                response=connection.recv(4096)
            self.assertIn(b'403',response)
        self.assertEqual(self.target.calls,[])

    def test_unbound_host_verification_cannot_read_vault_or_send(self):
        result=broker._verify_host_session(broker.VerifyHostIn(host=HOST,account=ACCOUNT,program='fixture',url=self.url))
        self.assertEqual(result['reason'],'task_binding_required')
        self.mocks[13].assert_not_called()
        self.assertEqual(self.target.calls,[])

    def test_task_bound_protected_resource_verification_is_charged(self):
        payload=self.prepare(self.payload())
        result=broker._verify_host_session(broker.VerifyHostIn(host=HOST,account=ACCOUNT,program='fixture',url=self.url,
            task_id=TASK,agent_id=AGENT,delivery_id=DELIVERY,approval_sha256=payload.approval_sha256))
        self.assertTrue(result['usable'])
        self.assertEqual(self.ledger.usage(TASK)['used'],1)

    def test_https_is_one_tls_request_not_a_connect_tunnel(self):
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        directory=Path(self.cert_dir.name)
        context.load_cert_chain(directory/'cert.pem',directory/'key.pem')
        self.target.socket=context.wrap_socket(self.target.socket,server_side=True)
        self.url=self.url.replace('http://','https://');self.task['endpoint']=self.url
        self.state['cookies'][0]['secure']=True
        original=ssl.create_default_context
        with mock.patch.object(gs.ssl,'create_default_context',side_effect=lambda:original(cafile=directory/'cert.pem')):
            result=self.request()
        self.assertEqual(result['status'],200)
        row=self.ledger.con.execute('select method,kind from requests where decision="ADMITTED"').fetchone()
        self.assertEqual(row,('GET','authenticated-http'))

    def test_tls_hostname_verification_failure_does_not_send_http(self):
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        directory=Path(self.cert_dir.name);context.load_cert_chain(directory/'cert.pem',directory/'key.pem')
        self.target.socket=context.wrap_socket(self.target.socket,server_side=True)
        self.url=self.url.replace('http://','https://');self.task['endpoint']=self.url
        with self.assertRaises(broker.HTTPException):self.request()
        self.assertEqual(self.target.calls,[])
        self.assertEqual(self.ledger.usage(TASK)['used'],1)

    def test_cli_prepare_and_describe_are_metadata_only(self):
        parser=cli.build_parser()
        base=['auth','request','--task-id',TASK,'--target',ORIGIN,'--account',ACCOUNT,'--url',self.url]
        who={'task_id':TASK,'agent_id':AGENT,'delivery_id':DELIVERY}
        with mock.patch.object(cli,'_auth_execution',return_value=who),mock.patch.object(cli,'_print') as output, \
             mock.patch.object(auth,'broker_call') as call:
            cli.cmd_auth(parser.parse_args(base+['--describe-binding']))
            command=output.call_args.args[0]['prepare_command']
            import shlex
            args=parser.parse_args(shlex.split(command)[1:])
            cli.cmd_auth(args)
            self.assertTrue(output.call_args.args[0]['prepared'])
            call.assert_not_called()

    def test_cli_verify_host_describe_and_prepare_are_metadata_only(self):
        parser=cli.build_parser()
        base=['auth','verify-host','--task-id',TASK,'--host',HOST,'--account',ACCOUNT,'--url',self.url]
        who={'task_id':TASK,'agent_id':AGENT,'delivery_id':DELIVERY}
        with mock.patch.object(cli,'_auth_execution',return_value=who),mock.patch.object(cli,'_print') as output, \
             mock.patch.object(auth,'broker_call') as call:
            cli.cmd_auth(parser.parse_args(base+['--describe-binding']))
            command=output.call_args.args[0]['prepare_command']
            import shlex
            args=parser.parse_args(shlex.split(command)[1:])
            cli.cmd_auth(args)
            self.assertTrue(output.call_args.args[0]['prepared'])
            call.assert_not_called()

    def test_replayed_native_plan_race_can_deliver_only_once(self):
        payload=self.prepare(self.payload())
        results=[]
        def execute():
            try:results.append(self.request(payload)['status'])
            except broker.HTTPException:results.append('denied')
        threads=[threading.Thread(target=execute) for _ in range(2)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(5)
        self.assertCountEqual(results,[200,'denied'])
        self.assertEqual(len(self.target.calls),1)
        self.assertEqual(self.ledger.usage(TASK)['used'],1)

    def test_cancel_after_preflight_is_refused_before_delivery(self):
        payload=self.prepare(self.payload())
        original=broker._guarded_exchange
        def exchange(binding,**kwargs):
            result=original(binding,**kwargs)
            if kwargs.get('check_only'):self.task['status']='cancelled'
            return result
        with mock.patch.object(broker,'_guarded_exchange',side_effect=exchange):
            self.deny(payload,'running_task_required')

    def test_method_and_path_outside_task_refused(self):
        payload=self.payload();payload.method='POST'
        self.deny(self.prepare(payload),'request_method_outside_task')
        payload=self.payload();payload.url=self.url.replace('/protected','/different')
        self.deny(self.prepare(payload),'request_outside_task_endpoint')

    def test_shared_counter_floor_and_new_budget_limit_are_preserved(self):
        self.task['budget']['requests_used']=3
        self.request()
        self.assertEqual(self.ledger.usage(TASK)['used'],4)
        self.deny(self.prepare(self.payload()),'task_request_budget_exhausted')

    def test_task_bound_broker_http_route_validates_before_transport(self):
        import asyncio
        payload=self.prepare(self.payload())
        broker.APP.dependency_overrides[broker.agent_auth]=lambda:'synthetic-agent-token'
        self.addCleanup(broker.APP.dependency_overrides.clear)
        async def post(value):
            messages=[]
            async def receive():return {'type':'http.request','body':json.dumps(value).encode(),'more_body':False}
            async def send(message):messages.append(message)
            await broker.APP({'type':'http','asgi':{'version':'3.0'},'http_version':'1.1',
                'method':'POST','scheme':'http','path':'/v1/request','raw_path':b'/v1/request',
                'query_string':b'','root_path':'','headers':[(b'content-type',b'application/json')],
                'client':('127.0.0.1',10000),'server':('127.0.0.1',8787)},receive,send)
            status=next(m['status'] for m in messages if m['type']=='http.response.start')
            body=b''.join(m.get('body',b'') for m in messages if m['type']=='http.response.body')
            return status,json.loads(body)
        denied=asyncio.run(post({'target':ORIGIN,'account':ACCOUNT,'url':self.url}))
        self.assertEqual(denied[0],403)
        allowed=asyncio.run(post(payload.model_dump()))
        self.assertEqual(allowed[0],200)
        self.assertEqual(allowed[1]['status'],200)
        self.assertEqual(len(self.target.calls),1)


    BOB = 'fixture-bob'

    def _bob(self):
        account = {'target': ORIGIN, 'account': self.BOB,
                   'program': 'fixture', 'allowed_hosts': []}
        session = {'target': ORIGIN, 'account': self.BOB, 'status': 'active',
                   'source': 'synthetic',
                   'expires_at': db.utcnow().replace(tzinfo=None) + timedelta(hours=1)}
        state = {'cookies': [{'name': 'sid', 'value': 'BOB_COOKIE',
                              'domain': HOST, 'path': '/', 'expires': -1,
                              'httpOnly': True, 'secure': False}],
                 'origins': []}
        return account, session, state

    def _run_two_account_compare(self, *, vulnerable: bool,
                                 second_session_active: bool = True,
                                 delivery_id: str = DELIVERY):
        bob_account, bob_session, bob_state = self._bob()
        alice_state = self.state
        self.task.update({
            'auth_account': ACCOUNT, 'owner_account': self.BOB,
            'metadata': {'comparison_mode': 'read_only_two_account',
                         'comparison_accounts': [ACCOUNT, self.BOB],
                         'comparison_other_account': self.BOB,
                         'comparison_resource': self.url},
        })

        def auth_meta(origin, account):
            if account == ACCOUNT:
                return copy.deepcopy(self.account), copy.deepcopy(self.session)
            if account == self.BOB:
                return copy.deepcopy(bob_account), copy.deepcopy(bob_session)
            return {}, {}

        def identity(target, account=None):
            if target not in {ORIGIN, HOST} or account not in (None, ACCOUNT, self.BOB):
                return None
            chosen = account or ACCOUNT
            account_doc = self.account if chosen == ACCOUNT else bob_account
            return {'origin': ORIGIN, 'account': chosen, 'program': 'fixture',
                    'doc': account_doc}

        def session_for(target, account):
            return (self.session if account == ACCOUNT else
                    bob_session if account == self.BOB else None)

        def account_for(target, account):
            return (self.account if account == ACCOUNT else
                    bob_account if account == self.BOB else None)

        def state_for(key):
            return alice_state if account_is_alice(key) else bob_state

        def account_is_alice(key):
            return ACCOUNT in str(key)

        owner_payload = self.prepare(self.payload(delivery_id=delivery_id))
        other_payload = self.prepare(self.payload(account=self.BOB,
                                                  delivery_id=delivery_id))

        def compare_request(target, account, url, *, task_id, agent_id,
                            delivery_id, approval_sha256, max_bytes=60000):
            try:
                return broker.authenticated_request(broker.RequestIn(
                    target=target, account=account, url=url, task_id=task_id,
                    agent_id=agent_id, delivery_id=delivery_id,
                    approval_sha256=approval_sha256), 'fixture-agent-auth')
            except Exception as exc:
                return {'http_status': getattr(exc, 'status_code', 500),
                        'detail': getattr(exc, 'detail', str(exc))}

        self.target.mode = 'vulnerable' if vulnerable else 'protected'
        with mock.patch.object(broker.auth, 'resolve_identity', side_effect=identity), \
             mock.patch.object(broker, '_account', side_effect=account_for), \
             mock.patch.object(broker, '_session', side_effect=session_for), \
             mock.patch.object(broker.vault, 'get_state', side_effect=state_for), \
             mock.patch.object(authorization.auth, 'resolve_identity', side_effect=identity), \
             mock.patch.object(authorization.auth, 'session_active',
                               side_effect=lambda target, account:
                               second_session_active or account != self.BOB), \
             mock.patch.object(authorization, '_request', side_effect=compare_request):
            self.stores.auth_metadata = auth_meta
            return authorization.compare(
                target=ORIGIN, url=self.url, owner_account=ACCOUNT,
                other_account=self.BOB, task_id=TASK, agent_id=AGENT,
                delivery_id=delivery_id,
                owner_approval_sha256=owner_payload.approval_sha256,
                other_approval_sha256=other_payload.approval_sha256)

    def test_two_account_protected_resource_is_denied_to_second_principal(self):
        result = self._run_two_account_compare(vulnerable=False)
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result'], 'NO_CROSS_ACCOUNT_ACCESS')
        self.assertEqual(result['conclusion'], 'TESTED_NEGATIVE')
        self.assertEqual(result['positive_control']['status'], 200)
        self.assertEqual(result['negative_control']['status'], 403)
        self.assertEqual(result['request_count'], 2)
        self.assertTrue(Path(result['evidence_path']).exists())

    def test_two_account_vulnerable_resource_returns_owner_object(self):
        result = self._run_two_account_compare(vulnerable=True)
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result'], 'POSSIBLE_CROSS_ACCOUNT_ACCESS')
        self.assertEqual(result['conclusion'], 'CANDIDATE')
        self.assertTrue(result['comparison']['object_identity_equal'])
        self.assertEqual(result['request_count'], 2)






    def test_two_account_missing_entitlement_returns_own_object(self):
        self.target.mode = 'other_object'
        result = self._run_two_account_compare(vulnerable=False)
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result'], 'NO_CROSS_ACCOUNT_ACCESS')
        self.assertEqual(result['conclusion'], 'TESTED_NEGATIVE')
        self.assertNotEqual(result['positive_control']['identity'],
                            result['negative_control']['identity'])

    def test_two_account_expired_second_session_blocks_before_transport(self):
        before = len(self.target.calls)
        result = self._run_two_account_compare(vulnerable=False,
                                               second_session_active=False)
        self.assertFalse(result['ok'])
        self.assertEqual(result['result'], 'BLOCKED_AUTH')
        self.assertEqual(len(self.target.calls), before)

    def test_two_account_wrong_native_delivery_is_denied(self):
        result = self._run_two_account_compare(vulnerable=True,
                                               delivery_id='wrong-delivery')
        self.assertFalse(result['ok'])
        self.assertEqual(result['result'], 'TOOL_ERROR')

    def test_two_account_budget_exhaustion_stops_second_request(self):
        self.task['budget']['max_requests'] = 1
        before = len(self.target.calls)
        result = self._run_two_account_compare(vulnerable=True)
        self.assertFalse(result['ok'])
        self.assertEqual(result['result'], 'TOOL_ERROR')
        self.assertEqual(result['request_count'], 1)
        self.assertEqual(len(self.target.calls), before + 1)

    def test_two_account_cookies_do_not_cross(self):
        result = self._run_two_account_compare(vulnerable=True)
        self.assertTrue(result['ok'], result)
        cookies = [row.get('cookie') or '' for row in self.target.calls]
        self.assertTrue(any(OLD in cookie for cookie in cookies))
        self.assertTrue(any('BOB_COOKIE' in cookie for cookie in cookies))
        self.assertFalse(any(OLD in cookie and 'BOB_COOKIE' in cookie
                             for cookie in cookies))


class HandoffBoundaryTests(unittest.TestCase):
    def test_failed_native_retirement_prevents_session_activation(self):
        from tests.test_digicert_auth_readiness import AdmissionAndHandoffTests
        case=AdmissionAndHandoffTests()
        with self.assertRaisesRegex(login.LoginRefused,'native_state_retirement_unverified'):
            case.commit('Signed in as alice@example.test',
                retirement_error=RuntimeError('synthetic retirement failure'))
        case.session_collection.update_one.assert_not_called()

    def test_private_root_channel_cannot_be_called_from_agent_uid(self):
        with mock.patch.object(guard.os,'geteuid',return_value=999):
            with self.assertRaisesRegex(guard.AdmissionDenied,'root_broker_transport_required'):
                guard.broker_exchange({})

    def test_native_retirement_is_required_in_success_metadata(self):
        from tests.test_digicert_auth_readiness import AdmissionAndHandoffTests
        case=AdmissionAndHandoffTests()
        case.commit('Signed in as alice@example.test')
        fields=case.session_collection.update_one.call_args.args[1]['$set']
        self.assertTrue(fields['native_state_retired'])
        self.assertTrue(fields['task_bound_transport_required'])

    def test_resume_does_not_attach_origin_session_to_sibling_or_wrong_program(self):
        collection=mock.Mock()
        collection.find.return_value=[
            {'task_id':'origin','asset':ORIGIN,'auth_target':ORIGIN,'program_name':'fixture'},
            {'task_id':'sibling','asset':HOST,'auth_target':ORIGIN,'program_name':'fixture'},
            {'task_id':'wrong-program','asset':ORIGIN,'auth_target':ORIGIN,'program_name':'other'},
            {'task_id':'wrong-origin','asset':ORIGIN,'auth_target':'different.example.test','program_name':'fixture'}]
        collection.update_one.return_value.modified_count=1
        with mock.patch.object(tasks.db,'tasks',return_value=collection), \
             mock.patch.object(tasks.db,'resolve_watch_program',return_value='fixture'), \
             mock.patch.object(tasks.db,'event'),mock.patch.object(auth,'session_active',return_value=True), \
             mock.patch.object(auth,'host_in_program_scope',return_value=True):
            self.assertEqual(tasks.resume_after_auth(ORIGIN,ACCOUNT),1)
        self.assertEqual(collection.update_one.call_count,1)
        self.assertEqual(collection.update_one.call_args.args[0]['task_id'],'origin')

    def test_expired_session_cannot_resume_any_task(self):
        with mock.patch.object(tasks.db,'tasks') as collection, \
             mock.patch.object(tasks.db,'resolve_watch_program',return_value='fixture'), \
             mock.patch.object(auth,'session_active',return_value=False):
            self.assertEqual(tasks.resume_after_auth(ORIGIN,ACCOUNT),0)
            collection.assert_not_called()


class NativeReceiptTests(unittest.TestCase):
    def setUp(self):
        self.start=db.utcnow()-timedelta(minutes=1)
        self.command='/opt/watch/bug-hunters/bin/bb auth request --prepare fixture'
        self.tool={'type':'tool','id':'native-call','name':'execute',
            'time':{'created':db.utcnow().timestamp()*1000},
            'state':{'status':'completed','input':{'code':'arbitrary model code'},
                'metadata':{'toolCalls':[{'tool':'tools.bash','status':'completed',
                    'input':{'command':self.command}}]}}}

    def receipt(self):
        with mock.patch.object(openbot,'_native_provider_messages',return_value=[
                {'type':'assistant','content':[self.tool]}]):
            return openbot.native_request_receipt('ses_fixture',self.command,self.start)

    def test_actual_nested_tool_input_attests_command(self):
        self.assertEqual(self.receipt(),'native-call:0')

    def test_model_javascript_or_printed_result_cannot_forge_receipt(self):
        self.tool['state']['metadata']={}
        self.tool['state']['input']['code']=self.command
        self.tool['state']['content']=[{'type':'text','text':self.command}]
        self.assertIsNone(self.receipt())

    def test_failed_or_old_or_changed_native_tool_denied(self):
        self.tool['state']['metadata']['toolCalls'][0]['status']='failed'
        self.assertIsNone(self.receipt())
        self.tool['state']['metadata']['toolCalls'][0]['status']='completed'
        self.tool['time']['created']=(self.start-timedelta(seconds=1)).timestamp()*1000
        self.assertIsNone(self.receipt())
        self.tool['time']['created']=db.utcnow().timestamp()*1000
        self.tool['state']['metadata']['toolCalls'][0]['input']['command']='different command'
        self.assertIsNone(self.receipt())

    def test_direct_native_shell_requires_success_exit(self):
        self.tool.update({'name':'bash'})
        self.tool['state']['input']={'command':self.command}
        self.tool['state']['metadata']={'exit':0}
        self.assertEqual(self.receipt(),'native-call')
        self.tool['state']['metadata']['exit']=1
        self.assertIsNone(self.receipt())


if __name__=='__main__':unittest.main()
