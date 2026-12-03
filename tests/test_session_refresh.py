"""Renewal fixtures: no real credentials, target traffic, or production writes."""
import copy
import tempfile
import os
os.environ.setdefault('WATCH_GUARD_STATE', tempfile.mkdtemp(prefix='watch-refresh-ledger-'))
import unittest
from contextlib import ExitStack
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock
from bughunt import auth, auth_material, db, session_refresh as sr, vault, guard
from bughunt import guard_server as gs
from tests.portal_enforcement_fixture import Store
from tests.authentication_finalization_fixture import cookie

class LeaseStore(Store):
    def update_one(self,q,u,**kw):
        matched=bool(self.find_one(q));r=super().update_one(q,u,**kw)
        r.matched_count=int(matched)
        return r
    def find_one_and_update(self,q,u):
        old=self.find_one(q)
        if old:self.update_one(q,u)
        return old

class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.now=db.utcnow();self.key=auth.session_key(sr.ORIGIN,'A')
        self.state={'cookies':[cookie(auth_material.DIGICERT_ACCESS,'OLD',domain='.digicert.com',minutes=1),
            cookie(sr.COOKIE,'REFRESH_A',domain='.digicert.com',minutes=4)],'origins':[]}
        material=auth_material.assess(self.state,'https://'+sr.ORIGIN+'/app/account/my-services',
            origin=sr.ORIGIN,account='A',portal=True)
        self.session={'target':sr.ORIGIN,'account':'A','session_id':self.key,'storage_state_handle':self.key,
            'status':'active','session_scope':'portal','portal':True,'native_state_retired':True,
            'browser_profile_id':'profile-a','expires_at':self.now+timedelta(hours=1),'auth_material':material,
            'renewal':{'enabled':True,'mechanism':sr.MECHANISM,'generation':0,'task_id':'T-refresh',
                'browser_profile_id':'profile-a','status':'ready'}}
        self.store=LeaseStore(self.session);self.puts=[];self.stack=ExitStack()
        for obj,name,kw in [(db,'auth_sessions',{'return_value':self.store}),
            (db,'auth_accounts',{'return_value':Store({'target':sr.ORIGIN,'account':'A','browser_profile_id':'profile-a'})}),
            (sr.tasks,'get',{'return_value':{'agent_id':'agent-a','delivery_id':'delivery-a'}}),
            (vault,'get_state',{'return_value':self.state}),
            (vault,'put_state',{'side_effect':lambda key,state:self.puts.append((key,state))}),
            (vault,'delete',{}),(guard,'broker_exchange',{'side_effect':self.exchange})]:
            self.stack.enter_context(mock.patch.object(obj,name,**kw))
        self.addCleanup(self.stack.close)
    def exchange(self,binding,**kw):
        self.assertEqual(binding['url'],sr.URL);self.assertEqual(binding['account'],'A')
        self.assertIn('REFRESH_A',kw['headers']['Cookie'])
        return {'status':200,'request_id':'G-fixture','body_b64':'', 'headers':[
            ('Set-Cookie',auth_material.DIGICERT_ACCESS+'=NEW_A; Domain=digicert.com; Path=/; Secure; HttpOnly; Max-Age=300'),
            ('Set-Cookie',sr.COOKIE+'=NEW_REFRESH_A; Domain=digicert.com; Path=/; Secure; HttpOnly; Max-Age=500')]}
    def test_real_rotation_publishes_encrypted_generation_and_actual_expiry(self):
        r=sr.renew(sr.ORIGIN,'A',force=True)
        self.assertTrue(r['ok'],r);self.assertEqual(r['generation'],1)
        saved=self.store.find_one({'account':'A'})
        self.assertEqual(saved['storage_state_handle'],self.puts[0][0])
        self.assertEqual(saved['auth_material']['usable_until'],r['access_expires_at'])
        self.assertEqual(saved['expires_at'],self.session['expires_at'])
        self.assertNotEqual(self.puts[0][0],self.key)
    def test_another_accounts_encrypted_pointer_is_rejected(self):
        self.store.update_one({'account':'A'},{'$set':{'storage_state_handle':auth.session_key(sr.ORIGIN,'B')}})
        with mock.patch.object(guard,'broker_exchange') as network:
            self.assertEqual(sr.renew(sr.ORIGIN,'A',force=True)['reason'],'AUTH_REFRESH_ACCOUNT_BINDING_MISMATCH')
            network.assert_not_called()
    def test_corrupt_vault_is_unavailable_without_login_retry(self):
        with mock.patch.object(vault,'get_state',side_effect=SystemExit('fixture corrupt vault')):
            self.assertEqual(sr.renew(sr.ORIGIN,'A',force=True)['reason'],'AUTH_REFRESH_ENCRYPTED_STATE_UNAVAILABLE')
    def test_expired_refresh_credential_is_rejected_without_network(self):
        self.state['cookies'][1]['expires']=self.now.timestamp()-1
        with mock.patch.object(guard,'broker_exchange') as network:
            r=sr.renew(sr.ORIGIN,'A',force=True)
            self.assertEqual(r['reason'],'AUTH_REFRESH_CREDENTIAL_MISSING_OR_EXPIRED');network.assert_not_called()
        self.assertEqual(self.store.find_one({'account':'A'})['status'],'auth_required')

    def test_transient_guard_resource_denial_is_bounded_and_not_permanent(self):
        with mock.patch.object(guard,'broker_exchange',side_effect=guard.AdmissionDenied(
                'resource_guard_unavailable_or_paused')):
            r=sr.renew(sr.ORIGIN,'A',force=True)
        self.assertEqual(r['reason'],'AUTH_REFRESH_GUARD_resource_guard_unavailable_or_paused')
        row=self.store.find_one({'account':'A'})
        self.assertEqual(row['status'],'active')
        self.assertEqual(row['renewal']['status'],'temporarily_unavailable')
        with mock.patch.object(guard,'broker_exchange') as network:
            second=sr.renew(sr.ORIGIN,'A',force=True)
            self.assertEqual(second['status'],'temporarily_unavailable')
            network.assert_not_called()
    def test_revoked_credential_http_rejection_disables_session(self):
        with mock.patch.object(guard,'broker_exchange',return_value={'status':401}):
            self.assertEqual(sr.renew(sr.ORIGIN,'A',force=True)['reason'],'AUTH_REFRESH_HTTP_401')
        self.assertFalse(sr.renew(sr.ORIGIN,'A',force=True)['ok']);self.assertFalse(self.puts)
    def test_200_without_rotation_never_extends_expiry(self):
        with mock.patch.object(guard,'broker_exchange',return_value={'status':200,'headers':[]}):
            r=sr.renew(sr.ORIGIN,'A',force=True)
        self.assertEqual(r['reason'],'AUTH_REFRESH_NO_FRESH_ACCESS_MATERIAL');self.assertFalse(self.puts)
    def test_other_account_cannot_use_material(self):
        with mock.patch.object(guard,'broker_exchange') as network:
            self.assertFalse(sr.renew(sr.ORIGIN,'B',force=True)['ok']);network.assert_not_called()
    def test_concurrent_lease_is_not_retried(self):
        self.store.update_one({'account':'A'},{'$set':{'renewal.lease_until':self.now+timedelta(minutes=1)}})
        with mock.patch.object(guard,'broker_exchange') as network:
            self.assertEqual(sr.renew(sr.ORIGIN,'A',force=True)['reason'],'AUTH_REFRESH_IN_PROGRESS');network.assert_not_called()
    def test_profile_mismatch_rejects_before_network(self):
        self.store.update_one({'account':'A'},{'$set':{'browser_profile_id':'profile-b'}})
        with mock.patch.object(guard,'broker_exchange') as network:
            self.assertEqual(sr.renew(sr.ORIGIN,'A',force=True)['reason'],'AUTH_REFRESH_PROFILE_BINDING_MISMATCH');network.assert_not_called()
    def test_expired_access_remains_invalid_until_genuine_renewal(self):
        self.state['cookies'][0]['expires']=self.now.timestamp()-5
        self.assertFalse(auth_material.assess(self.state,sr.URL,origin=sr.ORIGIN,account='A',portal=True)['usable'])
        self.assertTrue(sr.renew(sr.ORIGIN,'A',force=True)['ok'])
    def test_atomic_metadata_failure_does_not_publish_new_generation(self):
        real=self.store.update_one
        def write(q,u,**kw):
            if 'storage_state_handle' in u.get('$set',{}):return SimpleNamespace(matched_count=0)
            return real(q,u,**kw)
        with mock.patch.object(self.store,'update_one',side_effect=write):
            self.assertEqual(sr.renew(sr.ORIGIN,'A',force=True)['reason'],'AUTH_REFRESH_COMMIT_FENCE_LOST')
        self.assertEqual(self.store.find_one({'account':'A'})['storage_state_handle'],self.key)

class GuardPolicyTests(unittest.TestCase):
    def test_no_other_route_or_origin_is_a_refresh_capability(self):
        for url in ('https://one.digicert.com/app/imauth/api/v1/refresh',sr.URL+'?x=1',sr.URL+'/other'):
            stores=SimpleNamespace(prod_db={'tasks':Store()})
            with mock.patch.object(gs,'STORES',stores):
                with self.assertRaisesRegex(ValueError,'refresh_exact_endpoint_required'):
                    gs.refresh_binding({'url':url,'origin':sr.ORIGIN,'method':'POST'})
    def test_no_arbitrary_task_can_be_used_for_renewal(self):
        with mock.patch.object(gs,'STORES',SimpleNamespace(prod_db={'tasks':Store()})):
            with self.assertRaisesRegex(ValueError,'refresh_task_binding_mismatch'):
                gs.refresh_binding({'url':sr.URL,'origin':sr.ORIGIN,'method':'POST'})

class GuardBindingTests(unittest.TestCase):
    def setUp(self):
        self.now=db.utcnow()
        self.task={'task_id':'T-refresh','status':'session_lifecycle','category':'AUTH_SESSION_REFRESH',
            'created_by':'broker-session-lifecycle','agent_role':'WATCH_AUTH_SESSION','auth_required':True,
            'method':'POST','endpoint':sr.URL,'asset':sr.ORIGIN,'auth_target':sr.ORIGIN,'auth_account':'A',
            'agent_id':'agent-a','delivery_id':'broker-session-refresh:LA-a','parent_task_id':'T-login',
            'program_name':'digicert','budget':{'max_requests':200},'deadline':self.now+timedelta(hours=1),
            'lease_until':self.now+timedelta(hours=1),'metadata':{'approved_login_attempt':'LA-a'}}
        self.attempt={'attempt_id':'LA-a','state':'AUTHENTICATED','target':sr.ORIGIN,'account':'A',
            'task_id':'T-login','portal_approval':{'host':sr.ORIGIN,'source':'owner'},
            'browser_profile_id':'profile-a','session':{'session_id':auth.session_key(sr.ORIGIN,'A')}}
        self.session={'status':'active','portal':True,'session_scope':'portal','native_state_retired':True,
            'expires_at':self.now+timedelta(hours=1),'browser_profile_id':'profile-a',
            'session_id':auth.session_key(sr.ORIGIN,'A'),
            'auth_material':{'origin':sr.ORIGIN,'account':'A','portal':True,'host':sr.ORIGIN},
            'renewal':{'enabled':True,'mechanism':sr.MECHANISM,'status':'ready','task_id':'T-refresh',
                'login_attempt_id':'LA-a','lease_token':'fixture-lease','lease_until':self.now+timedelta(seconds=60),
                'refresh_expires_at':self.now+timedelta(minutes=5),'browser_profile_id':'profile-a'}}
        self.account={'target':sr.ORIGIN,'account':'A','browser_profile_id':'profile-a'}
        self.payload={'task_id':'T-refresh','agent_id':'agent-a','delivery_id':'broker-session-refresh:LA-a',
            'origin':sr.ORIGIN,'account':'A','url':sr.URL,'method':'POST','refresh_nonce':'fixture-lease'}
        self.stores=SimpleNamespace(prod_db={'tasks':Store(self.task),'login_attempts':Store(self.attempt)},
            auth_metadata=lambda *a:(self.account,self.session),scope_ok=lambda *a,**kw:True,resource_ready=lambda:True)
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(gs,'STORES',self.stores))
        self.stack.enter_context(mock.patch.object(gs,'resolve_pinned',return_value=('203.0.113.1',[])))
    def test_only_bounded_login_linked_lifecycle_task_is_admitted(self):
        r=gs.refresh_binding(self.payload)
        self.assertTrue(r['_refresh']);self.assertEqual(r['_auth_limit'],200)
        self.assertEqual(r['_auth_host'],sr.ORIGIN)
    def test_bounded_continuation_remains_bound_to_original_approved_login(self):
        self.task['task_id']='T-refresh-next'
        self.task['parent_task_id']='T-refresh-old'
        self.task['delivery_id']='broker-session-refresh:LA-a:T-refresh-next'
        self.task['metadata']={'approved_login_attempt':'LA-a',
            'parent_login_task':'T-login','previous_refresh_task':'T-refresh-old'}
        self.stores.prod_db['tasks']=Store(self.task)
        self.session['renewal']['task_id']='T-refresh-next'
        self.payload.update({'task_id':'T-refresh-next',
            'delivery_id':'broker-session-refresh:LA-a:T-refresh-next'})
        r=gs.refresh_binding(self.payload)
        self.assertTrue(r['_refresh'])
    def test_expired_refresh_lease_is_refused(self):
        self.session['renewal']['lease_until']=self.now-timedelta(seconds=1)
        with self.assertRaisesRegex(ValueError,'refresh_lease_or_credential_invalid'):gs.refresh_binding(self.payload)
    def test_revoked_session_is_refused(self):
        self.session['status']='revoked'
        with self.assertRaisesRegex(ValueError,'refresh_session_unavailable'):gs.refresh_binding(self.payload)
    def test_parent_principal_mismatch_is_refused(self):
        self.stores.prod_db['login_attempts']=Store({**self.attempt,'account':'B'})
        with self.assertRaisesRegex(ValueError,'refresh_approved_login_binding_mismatch'):gs.refresh_binding(self.payload)
    def test_refresh_task_budget_is_enforced(self):
        self.stores.prod_db['tasks']=Store({**self.task,'request_count':200})
        with self.assertRaisesRegex(ValueError,'refresh_task_request_budget_exhausted'):gs.refresh_binding(self.payload)
    def test_resource_guard_is_required(self):
        self.stores.resource_ready=lambda:False
        with self.assertRaisesRegex(ValueError,'resource_guard_unavailable_or_paused'):gs.refresh_binding(self.payload)
    def test_session_material_cannot_be_relabelled_to_another_account(self):
        self.session['auth_material']['account']='B'
        with self.assertRaisesRegex(ValueError,'refresh_account_material_binding_mismatch'):gs.refresh_binding(self.payload)
    def test_configured_profile_must_match_the_session(self):
        self.account['browser_profile_id']='profile-b'
        with self.assertRaisesRegex(ValueError,'refresh_account_material_binding_mismatch'):gs.refresh_binding(self.payload)

class ContinuationTaskTests(unittest.TestCase):
    def test_successor_task_preserves_original_owner_and_account_binding(self):
        from datetime import timezone
        class FakeDB:
            def __init__(self, rows): self.rows=rows
            def __getitem__(self, name): return Store(self.rows.get(name))
        now=db.utcnow();login_task='T-owner-login';previous='T-refresh-old'
        attempt={'attempt_id':'LA-bound','state':'AUTHENTICATED','target':sr.ORIGIN,
            'account':'A','task_id':login_task,'browser_profile_id':'profile-a',
            'portal_approval':{'source':'owner-approved'},
            'session':{'session_id':auth.session_key(sr.ORIGIN,'A')}}
        session={'account':'A','session_id':auth.session_key(sr.ORIGIN,'A'),
            'browser_profile_id':'profile-a','renewal':{'login_attempt_id':'LA-bound',
            'parent_login_task':login_task}}
        prev={'task_id':previous,'program_name':'digicert','agent_id':'agent-a',
            'metadata':{}}
        created={'task_id':'T-refresh-next','budget':{'max_requests':200}};store=Store(prev,created)
        with mock.patch.object(db,'db',return_value=FakeDB({'login_attempts':attempt})), \
             mock.patch.object(db,'tasks',return_value=store), \
             mock.patch.object(sr.tasks,'create',return_value=(created,True)) as create:
            task,until=sr._continue_lifecycle(session,prev)
        self.assertEqual(task,created);self.assertGreater(until,now)
        kw=create.call_args.kwargs
        self.assertEqual(kw['parent_task_id'],previous)
        self.assertEqual(kw['auth_account'],'A')
        self.assertEqual(kw['metadata']['parent_login_task'],login_task)
        self.assertEqual(kw['metadata']['previous_refresh_task'],previous)
        saved=store.find_one({'task_id':'T-refresh-next'})
        self.assertEqual(saved['status'],'session_lifecycle')
        self.assertEqual(saved['budget']['max_requests'],200)
