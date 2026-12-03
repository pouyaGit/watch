"""Synthetic state/native fixtures only. No real account, CDP, OTP or HTTP."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cryptography.fernet import Fernet
from bughunt import auth, auth_material as material, broker, cdp, db, interactive, login, openbot, vault

NOW = datetime(2026, 11, 8, 16, 12, 21, tzinfo=timezone.utc)
ORIGIN, APP = material.DIGICERT_ORIGIN, material.DIGICERT_APPLICATION
ACCOUNT, AGENT, TURN = 'fixture-owner', 'fixture-auth-agent', 'fixture-native-turn'
SECRET = 'SYNTHETIC_APPLICATION_COOKIE_NEVER_PRINT_20261108'


def cookie(name, domain='.digicert.com', expires=None, path='/', secure=True):
    return {'name': name, 'value': SECRET, 'domain': domain, 'path': path,
            'expires': (NOW + timedelta(minutes=4)).timestamp() if expires is None else expires,
            'secure': secure, 'httpOnly': True, 'sameSite': 'Lax'}


def state(*cookies):
    return {'cookies': list(cookies), 'origins': []}


class CookieMaterialTests(unittest.TestCase):
    def assess(self, s, **kwargs):
        return material.assess(s, kwargs.pop('url', 'https://' + APP + '/certificate-authority/api/v1/ca'),
                               origin=ORIGIN, account=ACCOUNT, now=NOW, **kwargs)

    def test_demonstrated_expiry_with_six_edge_cookies(self):
        s = state(cookie(material.DIGICERT_ACCESS, expires=NOW.timestamp()-2000),
                  cookie('refresh.token.accounts.prod.us', expires=NOW.timestamp()-1800),
                  *[cookie(n, expires=-1) for n in ('visid_incap_1', 'visid_incap_2',
                      'incap_ses_1', 'incap_ses_2', 'nlbi_1', 'nlbi_2')])
        result = self.assess(s)
        self.assertEqual(result['reason'], 'AUTH_MATERIAL_EXPIRED')
        self.assertFalse(result['usable'])
        self.assertEqual(result['usable_until'].timestamp(), NOW.timestamp()-2000)
        self.assertNotIn(SECRET, json.dumps(result, default=str))

    def test_refresh_alone_cannot_replace_access_cookie(self):
        self.assertEqual(self.assess(state(cookie('refresh.token.accounts.prod.us')))['reason'],
                         'AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH')

    def test_host_only_account_cookie_does_not_cover_sibling(self):
        self.assertFalse(self.assess(state(cookie(material.DIGICERT_ACCESS, ORIGIN)))['usable'])

    def test_path_and_secure_constraints_are_preserved(self):
        s = state(cookie(material.DIGICERT_ACCESS, path='/private'))
        self.assertFalse(self.assess(s)['usable'])
        self.assertTrue(self.assess(s, url='https://' + APP + '/private/list')['usable'])
        self.assertFalse(self.assess(s, url='http://' + APP + '/private/list')['usable'])

    def test_parent_scope_and_auth_deadline_do_not_use_long_lived_edge_cookie(self):
        result = self.assess(state(cookie(material.DIGICERT_ACCESS),
                            cookie('visid_incap_1', expires=NOW.timestamp()+31536000)))
        self.assertTrue(result['usable'])
        self.assertEqual(result['usable_until'], NOW+timedelta(minutes=4))
        self.assertEqual(result['cookie_names'], [material.DIGICERT_ACCESS])

    def test_application_material_preserves_original_host_and_parent_domain_scope(self):
        for domain in (ORIGIN, 'other.digicert.com'):
            self.assertFalse(self.assess(state(cookie('app_session', domain)),
                application=True, required_names=['app_session'])['usable'])
        self.assertTrue(self.assess(state(cookie('app_session', APP)),
            application=True, required_names=['app_session'])['usable'])
        self.assertTrue(self.assess(state(cookie('app_session', '.digicert.com')),
            application=True, required_names=['app_session'])['usable'])

    def test_edge_name_cannot_be_declared_application_authentication(self):
        self.assertFalse(self.assess(state(cookie('incap_ses_1', APP)),
            application=True, required_names=['incap_ses_1'])['usable'])

    def test_session_cookie_has_no_invented_persistent_deadline(self):
        result = self.assess(state(cookie('app_session', APP, expires=-1)),
                             application=True, required_names=['app_session'])
        self.assertTrue(result['usable'])
        self.assertIsNone(result['usable_until'])

    def test_zero_expiry_is_expired_and_invalid_expiry_fails_closed(self):
        self.assertEqual(self.assess(state(cookie(material.DIGICERT_ACCESS, expires=0)))['reason'],
                         'AUTH_MATERIAL_EXPIRED')
        self.assertEqual(self.assess(state(cookie(material.DIGICERT_ACCESS, expires=float('nan'))))['reason'],
                         'AUTH_MATERIAL_INVALID')

    def test_session_active_obeys_material_deadline_without_mutating_vault(self):
        doc = {'session_id': 'fixture', 'status': 'active', 'expires_at': NOW+timedelta(hours=12),
               'auth_material': self.assess(state(cookie(material.DIGICERT_ACCESS, expires=NOW.timestamp()-1)))}
        collection = mock.Mock(); collection.find_one.return_value = doc
        with mock.patch.object(db, 'auth_sessions', return_value=collection), \
             mock.patch.object(db, 'utcnow', return_value=NOW), mock.patch.object(vault, 'get_state') as read:
            self.assertFalse(auth.session_active(ORIGIN, ACCOUNT))
        collection.update_one.assert_not_called(); read.assert_not_called()

    def test_unassessed_digicert_metadata_fails_closed(self):
        self.assertEqual(material.metadata_reason({}, ORIGIN, ACCOUNT, NOW), 'AUTH_MATERIAL_UNASSESSED')

    def test_offline_broker_check_reports_actual_expiry_without_network_or_writes(self):
        collection = mock.Mock()
        with mock.patch.object(broker, '_session', return_value={'status':'active'}), \
             mock.patch.object(vault, 'get_state', return_value=state(cookie(
                 material.DIGICERT_ACCESS, expires=NOW.timestamp()-1))), \
             mock.patch.object(db, 'utcnow', return_value=NOW), \
             mock.patch.object(db, 'auth_sessions', return_value=collection), \
             mock.patch.object(broker, '_guarded_exchange') as exchange:
            result = broker._check_session(ORIGIN, ACCOUNT)
        self.assertEqual(result['reason'], 'AUTH_MATERIAL_EXPIRED')
        self.assertFalse(result['network_request_performed'])
        exchange.assert_not_called(); collection.update_one.assert_not_called()


class ApplicationCommitTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.temp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.stack.enter_context(mock.patch.object(vault, 'VAULT', Path(self.temp)))
        self.stack.enter_context(mock.patch.object(vault, '_key', return_value=Fernet.generate_key()))
        self.attempt = {'attempt_id': 'LA-fixture', 'task_id': 'T-fixture', 'state': 'AUTHENTICATED',
            'target': ORIGIN, 'origin': ORIGIN, 'account': ACCOUNT, 'program': 'digicert',
            'backend': 'openbot', 'login_url': 'https://' + ORIGIN + '/', 'agent_id': AGENT,
            'browser_profile_id': 'fixture-profile',
            'identity_marker': 'fixture@example.test', 'identity_evidence': 'fixture@example.test',
            'application_approval': {'host': APP, 'approved_at': NOW, 'native_turn_id': TURN},
            'application_observation': {'host': APP, 'scope_url': 'https://' + APP + '/certificate-authority',
                'cookie_names': ['app_session'], 'observed_at': NOW}}
        self.task = {'category': 'AUTH_LOGIN', 'agent_role': 'WATCH_AUTH_SESSION', 'status': 'running',
                     'auth_target': ORIGIN, 'auth_account': ACCOUNT, 'agent_id': AGENT}
        self.snapshot = {'scope_url': 'https://' + APP + '/certificate-authority',
            'state': state(cookie(material.DIGICERT_ACCESS), cookie('app_session', APP))}
        self.sessions = mock.Mock(); self.sessions.find_one.return_value = None
        self.requests = mock.Mock(); self.requests.find.return_value = []
        self.attempts = mock.Mock()
        self.events = []
        for patch in (
            mock.patch.object(db, 'utcnow', return_value=NOW),
            mock.patch.object(login, 'get', side_effect=lambda _: copy.deepcopy(self.attempt)),
            mock.patch.object(login, '_account', return_value={'ttl_hours':12,
                'browser_profile_id':'fixture-profile'}),
            mock.patch.object(db, 'auth_sessions', return_value=self.sessions),
            mock.patch.object(db, 'auth_requests', return_value=self.requests),
            mock.patch.object(db, 'db', return_value={'login_attempts':self.attempts}),
            mock.patch.object(login.tasks, 'get', side_effect=lambda _: self.task),
            mock.patch.object(login.tasks, 'resume_after_auth', return_value=0),
            mock.patch.object(login, '_release_account'),
            mock.patch.object(login, 'promote_next'),
            mock.patch.object(openbot, 'resolve', return_value={'agent_id': AGENT}),
            mock.patch.object(openbot, 'active_turn_id', return_value=TURN),
            mock.patch.object(auth, 'host_in_program_scope', return_value=True),
            mock.patch.object(cdp, 'application_snapshot',
                              side_effect=lambda *a, **k: copy.deepcopy(self.snapshot)),
            mock.patch.object(cdp, 'close_tabs_for_host'),
            mock.patch.object(cdp, 'retire_authenticated_origins', side_effect=self.retire),
        ):
            self.stack.enter_context(patch)
        self.sessions.update_one.side_effect = lambda *a, **kw: self.events.append('activate')

    def retire(self, hosts):
        self.assertEqual(hosts, [ORIGIN, APP])
        # Ciphertext must already be present, while activation must not be.
        self.assertTrue(list(Path(self.temp).glob('*.enc')))
        self.assertNotIn('activate', self.events)
        self.events.append('retire')

    def commit(self):
        return login.commit('LA-fixture')

    def test_application_commit_encrypts_then_retires_both_origins_then_activates(self):
        result = self.commit()
        self.assertTrue(result['ok'])
        self.assertEqual(self.events[:2], ['retire', 'activate'])
        blob = next(Path(self.temp).glob('*.enc')).read_bytes()
        self.assertNotIn(SECRET.encode(), blob)
        self.assertEqual(vault.get_state(auth.session_key(ORIGIN, ACCOUNT)), self.snapshot['state'])
        fields = self.sessions.update_one.call_args.args[1]['$set']
        self.assertEqual(fields['captured_auth_hosts'], [ORIGIN, APP])
        self.assertTrue(fields['native_state_retired'])
        self.assertTrue(fields['auth_material']['application'])
        self.assertNotIn(SECRET, json.dumps(result, default=str))

    def test_retirement_failure_does_not_activate_or_resume(self):
        with mock.patch.object(cdp, 'retire_authenticated_origins', side_effect=RuntimeError('fixture')), \
             mock.patch.object(login.tasks, 'resume_after_auth') as resume:
            with self.assertRaisesRegex(login.LoginRefused, 'native_state_retirement_unverified'):
                self.commit()
        self.sessions.update_one.assert_not_called(); resume.assert_not_called()

    def test_replacement_retirement_failure_leaves_prior_metadata_inactive(self):
        self.sessions.find_one.return_value = {'status': 'active', 'session_id': 'fixture-old'}
        self.sessions.update_one.side_effect = None
        with mock.patch.object(cdp, 'retire_authenticated_origins', side_effect=RuntimeError('fixture')):
            with self.assertRaisesRegex(login.LoginRefused, 'native_state_retirement_unverified'): self.commit()
        statuses = [c.args[1]['$set']['status'] for c in self.sessions.update_one.call_args_list]
        self.assertEqual(statuses, ['pending_retirement'])

    def test_application_commit_needs_no_caller_observation(self):
        self.attempt.pop('application_observation')
        result = self.commit()
        self.assertTrue(result['ok'])
        self.assertTrue(list(Path(self.temp).glob('*.enc')))

    def test_cookie_or_storage_import_cannot_bypass_native_application_capture(self):
        with self.assertRaisesRegex(login.LoginRefused, 'AUTH_APPLICATION_NATIVE_CAPTURE_REQUIRED'):
            login.commit('LA-fixture', storage_state=self.snapshot['state'])

    def test_wrong_account_task_agent_native_turn_and_origin_fail_closed(self):
        for field, value, code in (
            ('auth_account', 'other', 'LOGIN_TASK_MISMATCH'),
            ('auth_target', 'other.test', 'LOGIN_TASK_MISMATCH'),
            ('agent_id', 'other', 'LOGIN_TASK_MISMATCH'),
            ('agent_role', 'WATCH_IDOR_BAC', 'LOGIN_TASK_MISMATCH'),
            ('category', 'WATCH_DISCOVERY', 'LOGIN_TASK_MISMATCH')):
            old = self.task[field]; self.task[field] = value
            with self.assertRaisesRegex(login.LoginRefused, code): self.commit()
            self.task[field] = old
        with mock.patch.object(openbot, 'active_turn_id', return_value='wrong'):
            with self.assertRaisesRegex(login.LoginRefused, 'NATIVE_AUTH_AGENT_REQUIRED'): self.commit()
        self.attempt['application_approval']['host'] = 'other.digicert.com'
        with self.assertRaisesRegex(login.LoginRefused, 'APPROVAL_REQUIRED'): self.commit()
        self.sessions.update_one.assert_not_called()

    def test_live_scope_revocation_prevents_capture(self):
        with mock.patch.object(auth, 'host_in_program_scope', return_value=False):
            with self.assertRaisesRegex(login.LoginRefused, 'SCOPE_DENIED'): self.commit()

    def test_expired_or_edge_application_state_cannot_commit(self):
        for cookies in ((cookie('app_session', APP, expires=NOW.timestamp()-1),),
                        (cookie('incap_ses_1', APP),)):
            self.snapshot['state'] = state(*cookies)
            with self.assertRaises(login.LoginRefused): self.commit()
        self.sessions.update_one.assert_not_called()

    def test_observation_exports_metadata_only(self):
        result = login.observe_application('LA-fixture', ['app_session'])
        saved = self.attempts.update_one.call_args.args[1]
        self.assertNotIn(SECRET, json.dumps(result, default=str))
        self.assertNotIn(SECRET, json.dumps(saved, default=str))
        self.assertFalse(result['network_request_performed'])

    def test_cookie_candidate_preview_is_safe_and_does_not_attest_or_commit(self):
        result = login.observe_application('LA-fixture', [])
        self.assertEqual({c['name'] for c in result['cookie_candidates']},
                         {material.DIGICERT_ACCESS, 'app_session'})
        self.assertNotIn(SECRET, json.dumps(result, default=str))
        self.attempts.update_one.assert_not_called()
        self.assertEqual(list(Path(self.temp).glob('*.enc')), [])

    def test_stale_observation_is_ignored_by_fresh_broker_capture(self):
        self.attempt['application_observation']['observed_at'] = NOW-timedelta(minutes=6)
        self.assertTrue(self.commit()['ok'])

    def test_expired_attempt_and_completed_task_cannot_capture(self):
        self.attempt['expires_at'] = NOW-timedelta(seconds=1)
        with self.assertRaisesRegex(login.LoginRefused, 'ATTEMPT_EXPIRED'): self.commit()
        self.attempt.pop('expires_at')
        self.task['status'] = 'completed'
        with self.assertRaisesRegex(login.LoginRefused, 'LOGIN_TASK_MISMATCH'): self.commit()

    def test_abort_cleans_both_origins_before_closing_attempt(self):
        events = []
        with mock.patch.object(cdp, 'retire_authenticated_origins', side_effect=lambda h: events.append(h)), \
             mock.patch.object(login, '_finish', side_effect=lambda *a,**k: events.append('finish')):
            login.abort('LA-fixture', 'AUTH_APPLICATION_SERVICE_ABSENT')
        self.assertEqual(events, [[ORIGIN, APP], 'finish'])


class PortalCommitTests(unittest.TestCase):
    """Portal-only sessions are a distinct, host-limited capability."""

    def setUp(self):
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.temp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.stack.enter_context(mock.patch.object(vault, 'VAULT', Path(self.temp)))
        self.stack.enter_context(mock.patch.object(vault, '_key', return_value=Fernet.generate_key()))
        self.attempt = {
            'attempt_id': 'LA-portal', 'task_id': 'T-portal', 'state': 'AUTHENTICATED',
            'target': ORIGIN, 'origin': ORIGIN, 'account': ACCOUNT, 'program': 'digicert',
            'backend': 'openbot', 'login_url': 'https://' + ORIGIN + '/', 'agent_id': AGENT,
            'identity_marker': 'fixture@example.test',
            'identity_evidence': 'identity=fixture@example.test; /app/account/my-services',
            'identity_status': 'confirmed',
            'portal_approval': {'host': ORIGIN, 'approved_at': NOW,
                                'source': 'owner-chat:fixture', 'native_turn_id': TURN},
            'portal_observation': {
                'host': ORIGIN, 'scope_url': 'https://' + ORIGIN + '/app/account/my-services',
                'cookie_names': [material.DIGICERT_ACCESS], 'observed_at': NOW,
                'identity_confirmed': True, 'transport': 'cookies', 'scope': 'portal'},
        }
        self.attempt.update(delivery_id=TURN, browser_profile_id='fixture-profile', browser_profile_verified_at=NOW,
            portal_workflow={'phase':'observation_verified','allowed_cookie_names':[material.DIGICERT_ACCESS],
                'principal_proof':{'observed_at':NOW,'turn_id':TURN,'account':ACCOUNT,'tab':None}})
        self.task = {'category': 'AUTH_LOGIN', 'agent_role': 'WATCH_AUTH_SESSION',
                     'status': 'running', 'auth_target': ORIGIN,
                     'auth_account': ACCOUNT, 'agent_id': AGENT, 'delivery_id':TURN}
        self.snapshot = {
            'scope_url': 'https://' + ORIGIN + '/app/account/my-services',
            'state': state(cookie(material.DIGICERT_ACCESS))}
        self.sessions = mock.Mock(); self.sessions.find_one.return_value = None
        self.requests = mock.Mock(); self.requests.find.return_value = []
        self.attempts = mock.Mock(); self.attempts.update_one.return_value.modified_count=1
        self.events = []
        for patch in (
            mock.patch.object(db, 'utcnow', return_value=NOW),
            mock.patch.object(login, 'get', side_effect=lambda _: copy.deepcopy(self.attempt)),
            mock.patch.object(login, '_account', return_value={'ttl_hours': 12, 'browser_profile_id':'fixture-profile'}),
            mock.patch.object(db, 'auth_sessions', return_value=self.sessions),
            mock.patch.object(db, 'auth_requests', return_value=self.requests),
            mock.patch.object(db, 'db', return_value={'login_attempts': self.attempts}),
            mock.patch.object(login.tasks, 'get', side_effect=lambda _: self.task),
            mock.patch.object(login.tasks, 'resume_after_auth', return_value=0),
            mock.patch.object(login, '_release_account'),
            mock.patch.object(login.threading, 'Thread'),
            mock.patch.object(openbot, 'resolve', return_value={'agent_id': AGENT}),
            mock.patch.object(openbot, 'active_turn_id', return_value=TURN),
            mock.patch.object(openbot, 'delivery_is_active_for_agent', return_value=True),
            mock.patch.object(auth, 'host_in_program_scope', return_value=True),
            mock.patch.object(cdp, 'portal_snapshot',
                              side_effect=lambda *a, **k: copy.deepcopy(self.snapshot)),
            mock.patch.object(cdp, 'close_tabs_for_host'),
            mock.patch.object(cdp, 'retire_authenticated_origin', side_effect=self.retire),
        ):
            self.stack.enter_context(patch)
        self.sessions.update_one.side_effect = lambda *a, **kw: self.events.append('activate')

    def retire(self, host):
        self.assertEqual(host, ORIGIN)
        self.assertTrue(list(Path(self.temp).glob('*.enc')))
        self.assertNotIn('activate', self.events)
        self.events.append('retire')

    def commit(self):
        return login.commit('LA-portal')

    def test_portal_commit_is_scoped_to_the_portal_origin(self):
        result = self.commit()
        self.assertTrue(result['ok'])
        self.assertEqual(self.events[:2], ['retire', 'activate'])
        fields = self.sessions.update_one.call_args.args[1]['$set']
        self.assertEqual(fields['captured_auth_hosts'], [ORIGIN])
        self.assertEqual(fields['session_scope'], 'portal')
        self.assertTrue(fields['portal'])
        self.assertTrue(fields['auth_material']['portal'])
        self.assertFalse(fields['auth_material']['application'])
        self.assertTrue(fields['native_state_retired'])
        self.assertEqual(vault.get_state(auth.session_key(ORIGIN, ACCOUNT)),
                         self.snapshot['state'])
        self.assertNotIn(SECRET, json.dumps(result, default=str))

    def test_portal_commit_reobserves_the_portal_not_a_stale_observation(self):
        self.attempt['portal_observation']['host'] = APP
        self.assertTrue(self.commit()['ok'])
        fields = self.sessions.update_one.call_args.args[1]['$set']
        self.assertEqual(fields['captured_auth_hosts'], [ORIGIN])
        self.assertEqual(fields['session_scope'], 'portal')

    def test_expired_portal_cookie_is_rejected(self):
        self.snapshot['state'] = state(
            cookie(material.DIGICERT_ACCESS, expires=NOW.timestamp() - 1))
        with self.assertRaisesRegex(login.LoginRefused, 'AUTH_MATERIAL_EXPIRED'):
            self.commit()
        self.sessions.update_one.assert_not_called()

    def test_missing_ui_identity_does_not_block_commit(self):
        self.attempt.pop('identity_status', None)
        self.attempt.pop('identity_marker', None)
        self.attempt.pop('portal_workflow', None)
        result = self.commit()
        self.assertTrue(result['ok'])
        fields = self.sessions.update_one.call_args.args[1]['$set']
        self.assertEqual(fields['identity_source'], 'configured_account')

    def test_cross_account_task_cannot_commit_a_portal_session(self):
        self.task['auth_account'] = 'other'
        with self.assertRaisesRegex(login.LoginRefused, 'LOGIN_TASK_MISMATCH'):
            self.commit()
        self.sessions.update_one.assert_not_called()

    def test_two_portal_accounts_have_independent_session_keys(self):
        self.assertNotEqual(auth.session_key(ORIGIN, 'pouyabehnia'),
                            auth.session_key(ORIGIN, 'tester2'))

    def test_portal_commit_requires_explicit_portal_approval(self):
        self.attempt.pop('portal_approval')
        with self.assertRaisesRegex(login.LoginRefused, 'AUTH_PORTAL_APPROVAL_REQUIRED'):
            self.commit()
        self.sessions.update_one.assert_not_called()

    def test_admin_portal_approval_without_a_chat_turn_can_commit(self):
        self.attempt['portal_approval'] = {
            'host': ORIGIN, 'approved_at': NOW, 'source': 'owner',
            'native_turn_id': ''}
        self.assertTrue(self.commit()['ok'])

    def test_owner_chat_portal_approval_without_a_live_turn_is_refused(self):
        self.attempt['portal_approval'] = {
            'host': ORIGIN, 'approved_at': NOW, 'source': 'owner-chat:fixture',
            'native_turn_id': ''}
        self.stack.enter_context(mock.patch.object(openbot,'active_turn_id',return_value=None))
        with self.assertRaisesRegex(login.LoginRefused, 'AUTH_PORTAL_NATIVE_AUTH_AGENT_REQUIRED'):
            self.commit()
        self.sessions.update_one.assert_not_called()

    def test_portal_observation_records_metadata_only(self):
        result = login.observe_portal('LA-portal', [material.DIGICERT_ACCESS])
        saved = self.attempts.update_one.call_args.args[1]['$set']['portal_observation']
        self.assertEqual(set(saved), {'host', 'scope_url', 'cookie_names', 'observed_at',
                                      'identity_confirmed', 'identity_source',
                                      'transport', 'scope', 'tab'})
        self.assertEqual(saved['scope'], 'portal')
        # The tab binding records only non-secret registry identifiers.
        self.assertTrue(saved['tab'] is None or
                        set(saved['tab']) <= {'registry_id', 'owner_agent_id',
                                              'owner_thread_id'})
        self.assertNotIn(SECRET, json.dumps(result, default=str))
        self.assertNotIn(SECRET, json.dumps(saved, default=str))
        self.assertFalse(result['network_request_performed'])
        self.assertNotIn('object_id', json.dumps(result, default=str))
        self.assertNotIn('owner_id', json.dumps(result, default=str))


class PortalBrokerIsolationTests(unittest.TestCase):
    def test_portal_material_cannot_be_assessed_for_one_host(self):
        result = material.assess(
            state(cookie(material.DIGICERT_ACCESS)),
            'https://' + APP + '/certificate-authority', origin=ORIGIN,
            account=ACCOUNT, portal=True,
            required_names=[material.DIGICERT_ACCESS], now=NOW)
        self.assertEqual(result['reason'], 'AUTH_MATERIAL_SCOPE_MISMATCH')

    def test_portal_metadata_rejects_a_non_portal_host(self):
        bad = {'version': material.VERSION, 'origin': ORIGIN, 'account': ACCOUNT,
               'host': APP, 'application': False, 'portal': True,
               'cookie_names': [material.DIGICERT_ACCESS], 'usable': True,
               'usable_until': None}
        self.assertEqual(material.metadata_reason(
            {'auth_material': bad}, ORIGIN, ACCOUNT, NOW),
            'AUTH_MATERIAL_BINDING_MISMATCH')

    def test_portal_session_check_is_active_without_application_proof(self):
        session = {
            'status': 'active', 'expires_at': NOW + timedelta(hours=1),
            'auth_material': {
                'version': material.VERSION, 'origin': ORIGIN, 'account': ACCOUNT,
                'host': ORIGIN, 'application': False, 'portal': True,
                'scope_url': 'https://' + ORIGIN + '/app/account/my-services',
                'cookie_names': [material.DIGICERT_ACCESS], 'usable': True,
                'usable_until': NOW + timedelta(minutes=4)}}
        with mock.patch.object(broker, '_session', return_value=session), \
             mock.patch.object(vault, 'get_state',
                               return_value=state(cookie(material.DIGICERT_ACCESS))), \
             mock.patch.object(broker.auth, 'session_active', return_value=True), \
             mock.patch.object(db, 'utcnow', return_value=NOW):
            result = broker._check_session(ORIGIN, ACCOUNT)
        self.assertTrue(result['active'])
        self.assertEqual(result['reason'], 'offline_auth_material_fresh')
        self.assertFalse(result['application_access_verified'])

    def test_broker_denies_a_portal_session_on_the_one_host(self):
        session = {
            'status': 'active', 'expires_at': NOW + timedelta(hours=1),
            'auth_material': {
                'version': material.VERSION, 'origin': ORIGIN, 'account': ACCOUNT,
                'host': ORIGIN, 'application': False, 'portal': True,
                'scope_url': 'https://' + ORIGIN + '/app/account/my-services',
                'cookie_names': [material.DIGICERT_ACCESS], 'usable': True}}
        payload = SimpleNamespace(
            task_id='T-portal', agent_id=AGENT, delivery_id='delivery',
            target=ORIGIN, account=ACCOUNT, url='https://' + APP + '/certificate-authority',
            method='GET', headers={}, body=None, max_bytes=4096,
            follow_redirects=False, approval_sha256='fixture', resource_ref=None)
        with mock.patch.object(broker, '_session', return_value=session), \
             mock.patch.object(broker, '_account', return_value={}), \
             mock.patch.object(vault, 'get_state',
                               return_value=state(cookie(material.DIGICERT_ACCESS))), \
             mock.patch.object(auth, 'host_in_program_scope', return_value=True), \
             mock.patch.object(db, 'utcnow', return_value=NOW), \
             mock.patch.object(broker, '_guarded_exchange') as exchange:
            with self.assertRaises(broker.HTTPException) as error:
                broker._execute_authenticated_request(
                    payload, {'origin': ORIGIN, 'account': ACCOUNT, 'program': 'digicert',
                              'doc': {}}, {'role': 'agent'})
        self.assertEqual(error.exception.detail, 'AUTH_APPLICATION_HOST_NOT_APPROVED')
        exchange.assert_not_called()


class PortalApprovalRecordingTests(unittest.TestCase):
    def test_approved_portal_login_records_portal_approval(self):
        inserted = {}

        class Coll:
            def insert_one(self, doc):
                inserted.update(doc)

            def update_one(self, *args, **kwargs):
                pass

        identity = {'requested_target': ORIGIN, 'origin': ORIGIN,
                    'account': ACCOUNT, 'program': 'digicert',
                    'doc': {'login_url': 'https://' + ORIGIN + '/',
                            'otp_source': 'none'}}
        with mock.patch.object(login, '_identity', return_value=identity), \
             mock.patch.object(login, 'admission', return_value={'allowed': True}), \
             mock.patch.object(login.testmode, 'is_test_target', return_value=False), \
             mock.patch.object(openbot, 'resolve',
                               return_value={'agent_id': AGENT, 'name': 'Auth'}), \
             mock.patch.object(openbot, 'active_turn_id', return_value=TURN), \
             mock.patch.object(login.tasks, 'create',
                               return_value=({'task_id': 'T-portal'}, True)), \
             mock.patch.object(login, 'dispatch_attempt', return_value={}), \
             mock.patch.object(login, '_reserve_account'), \
             mock.patch.object(login, '_public', side_effect=lambda doc: doc), \
             mock.patch.object(login, 'get', side_effect=lambda _: inserted), \
             mock.patch.object(login.db, 'db',
                               return_value={'login_attempts': Coll()}):
            login.start(target=ORIGIN, account=ACCOUNT,
                        requested_by='owner-chat:fixture', approved=True)
        self.assertEqual(inserted['portal_approval']['host'], ORIGIN)
        self.assertEqual(inserted['portal_approval']['native_turn_id'], TURN)
        self.assertNotIn('application_approval', inserted)


class FakeTabSession:
    """Stand-in for `cdp._TargetSession` over one synthetic page target.

    Speaks the small surface the raw-CDP layer uses: `evaluate_json` (page
    state), `cookies`, `delete_cookie` and `clear_origin` — all in memory.
    """

    def __init__(self, url, text, cookies):
        self.page = {'url': url, 'title': 'fixture', 'text': text}
        self.cookie_rows = list(cookies)
        self.cleared = []
        self.deleted = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def evaluate_json(self, expression):
        return json.dumps(self.page)

    def cookies(self):
        return list(self.cookie_rows)

    def delete_cookie(self, c):
        self.deleted.append(c.get('name'))
        self.cookie_rows = [x for x in self.cookie_rows if x.get('name') != c.get('name')]

    def clear_origin(self, host):
        self.cleared.append(host)
        # Mirror real CDP: an origin-scoped clear removes host-only cookies;
        # parent-domain cookies survive and need the explicit delete pass.
        self.cookie_rows = [x for x in self.cookie_rows
                            if x.get('domain', '').lstrip('.') != host]


def tab_target(url, *, duplicate=False):
    target = {'type': 'page', 'url': url, 'title': 'fixture',
              'webSocketDebuggerUrl': 'ws://fixture/devtools/page/1'}
    return [target, dict(target, webSocketDebuggerUrl='ws://fixture/devtools/page/2')] \
        if duplicate else [target]


def registry_row(url, owner=None):
    return {'id': 'fixture-tab', 'url': url, 'ownerAgentId': owner,
            'ownerThreadId': None}


class PortalSnapshotTests(unittest.TestCase):
    def snapshot(self, url, text='fixture@example.test My services', *, host=None,
                 owner_agent_id=None, registry_owner=None, registry_url=None,
                 duplicate_target=False, no_target=False):
        session = FakeTabSession(url, text, [cookie(material.DIGICERT_ACCESS)])
        rows = [] if no_target else [
            registry_row(registry_url or url, registry_owner)]
        with mock.patch.object(cdp, '_page_targets',
                               return_value=tab_target(url, duplicate=duplicate_target)
                               if not no_target else []), \
             mock.patch.object(cdp, '_TargetSession', return_value=session), \
             mock.patch.object(cdp, '_registry_rows_on_host', return_value=rows), \
             mock.patch.object(cdp, '_connected',
                               side_effect=AssertionError(
                                   'the raw-CDP observation must not read Playwright contexts')):
            return cdp.portal_snapshot(host or ORIGIN, 'fixture@example.test',
                                       owner_agent_id=owner_agent_id)

    def test_portal_snapshot_accepts_only_an_authenticated_account_page(self):
        result = self.snapshot('https://' + ORIGIN + '/app/account/my-services')
        self.assertEqual(result['scope_url'], 'https://' + ORIGIN + '/app/account/my-services')
        self.assertEqual([c['domain'] for c in result['state']['cookies']], ['.digicert.com'])

    def test_portal_snapshot_rejects_login_api_and_application_routes(self):
        for path in ('/app/account/login', '/app/account/ui-api/v1/role',
                     '/app/account/api/v1/role', '/app/imauth/api/v1/login',
                     '/certificate-authority', '/mpki/dashboard', '/iot/dashboard',
                     '/signingmanager'):
            with self.assertRaisesRegex(RuntimeError, 'AUTH_PORTAL_ROUTE_NOT_ACCOUNT_PORTAL'):
                self.snapshot('https://' + ORIGIN + path)

    def test_portal_snapshot_accepts_a_page_without_ui_identity(self):
        result = self.snapshot('https://' + ORIGIN + '/app/account/my-services',
                               text='generic account page')
        self.assertEqual(result['scope_url'],
                         'https://' + ORIGIN + '/app/account/my-services')

    def test_portal_snapshot_reads_the_agent_tab_outside_playwright_contexts(self):
        # Reproduced production failure: the agent-owned tab is a CDP page
        # target but never appears in Playwright browser.contexts. The
        # observation must succeed through the raw target list alone; the
        # `_connected` guard above fails the test if Playwright is consulted.
        self.snapshot('https://' + ORIGIN + '/app/account/my-services')

    def test_portal_snapshot_fails_closed_on_ambiguous_or_absent_targets(self):
        url = 'https://' + ORIGIN + '/app/account/my-services'
        for kwargs in ({'duplicate_target': True}, {'no_target': True}):
            with self.assertRaisesRegex(RuntimeError,
                                        'AUTH_PORTAL_PAGE_AMBIGUOUS_OR_ABSENT'):
                self.snapshot(url, **kwargs)

    def test_portal_snapshot_binds_the_tab_to_the_authorised_agent(self):
        url = 'https://' + ORIGIN + '/app/account/my-services'
        result = self.snapshot(url, owner_agent_id=AGENT, registry_owner=AGENT)
        self.assertEqual(result['tab']['registry_id'], 'fixture-tab')
        with self.assertRaisesRegex(RuntimeError, 'AUTH_PORTAL_TAB_OWNER_MISMATCH'):
            self.snapshot(url, owner_agent_id=AGENT, registry_owner='other-agent')
        # A tab with no owner (e.g. opened from the dock) is not the agent's.
        with self.assertRaisesRegex(RuntimeError, 'AUTH_PORTAL_TAB_OWNER_MISMATCH'):
            self.snapshot(url, owner_agent_id=AGENT, registry_owner=None)

    def test_portal_snapshot_cross_checks_the_openbot_tab_registry(self):
        url = 'https://' + ORIGIN + '/app/account/my-services'
        # The registry's live URL must be the same page (host+path)…
        with self.assertRaisesRegex(RuntimeError, 'AUTH_PORTAL_PAGE_CHANGED_REOBSERVE'):
            self.snapshot(url, registry_url='https://' + ORIGIN + '/app/account/other')
        # …and exactly one registry row may exist for the host.
        for kwargs in ({'no_target': True},):
            with self.assertRaisesRegex(RuntimeError,
                                        'AUTH_PORTAL_PAGE_AMBIGUOUS_OR_ABSENT'):
                self.snapshot(url, **kwargs)

    def test_portal_snapshot_refuses_the_application_host(self):
        with self.assertRaisesRegex(RuntimeError, 'AUTH_PORTAL_ORIGIN_NOT_APPROVED'):
            self.snapshot('https://' + APP + '/app/account/my-services', host=APP)

    def test_portal_snapshot_requires_an_https_origin(self):
        with self.assertRaisesRegex(RuntimeError, 'AUTH_PORTAL_ORIGIN_NOT_APPROVED'):
            self.snapshot('http://' + ORIGIN + '/app/account/my-services')


class NativeCaptureAndApprovalTests(unittest.TestCase):
    def test_manual_digicert_import_cannot_overwrite_native_session(self):
        with mock.patch.object(broker, '_is_admin', return_value=True), \
             mock.patch.object(vault, 'put_state') as put:
            with self.assertRaises(broker.HTTPException) as error:
                broker.import_session(broker.ImportIn(target=ORIGIN, account=ACCOUNT,
                    storage_state=state(cookie('app_session', APP))), authorization='fixture-admin')
        self.assertEqual(error.exception.detail, 'AUTH_APPLICATION_NATIVE_CAPTURE_REQUIRED')
        put.assert_not_called()

    def test_capture_filters_unapproved_application_host(self):
        raw = [cookie('account', ORIGIN), cookie('app_session', APP), cookie('other', 'other.digicert.com')]
        with mock.patch.object(cdp, '_all_cookies', return_value=raw):
            portal = cdp.storage_state_for(ORIGIN)
            approved = cdp.storage_state_for(ORIGIN, [APP])
        self.assertEqual([c['name'] for c in portal['cookies']], ['account'])
        self.assertEqual([c['name'] for c in approved['cookies']], ['account', 'app_session'])

    def test_storage_state_reads_only_a_live_partition_of_the_host(self):
        # No live tab on the host -> no reachable partition -> no cookies.
        # A foreign partition (another account's profile) is never consulted.
        with mock.patch.object(cdp, '_page_targets', return_value=[]):
            empty = cdp.storage_state_for(ORIGIN)
        self.assertEqual(empty, {'cookies': [], 'origins': []})

    def test_retirement_processes_each_approved_origin_once(self):
        events = []
        with mock.patch.object(cdp, 'retire_authenticated_origin',
                               side_effect=lambda h: events.append(h)):
            cdp.retire_authenticated_origins([ORIGIN, APP, ORIGIN])
        self.assertEqual(events, [ORIGIN, APP])

    def test_prepare_login_origin_keeps_profile_cookies_and_closes_stale_tabs(self):
        # An account with its own persistent profile keeps its cookies (the
        # trusted-device state); only stale tabs are closed.
        closed = []
        with mock.patch.object(cdp, 'close_tabs_for_host',
                               side_effect=lambda h: closed.append(h) or 2):
            result = cdp.prepare_login_origin('https://' + ORIGIN + '/login',
                                              clear_cookies=False)
        self.assertEqual(result, {'tabs': 2, 'cookies': 0})
        self.assertEqual(closed, [ORIGIN])

    def test_prepare_login_origin_clears_an_unreachable_partition_via_a_temp_tab(self):
        # Shared-partition account, no live tab on the host: the clear must go
        # through a temporary dock tab on the same partition and the tab must
        # be closed again. A foreign partition is never touched.
        events = []
        target = tab_target('https://' + ORIGIN + '/login')[0]
        session = FakeTabSession(target['url'], 'login page', [])
        with mock.patch.object(cdp, 'close_tabs_for_host', return_value=0), \
             mock.patch.object(cdp, 'clear_cookies_for_host',
                               side_effect=lambda h: events.append(('clear', h)) or 3), \
             mock.patch.object(cdp, '_page_targets', return_value=[]), \
             mock.patch.object(cdp, '_open_temp_tab',
                               side_effect=lambda u: events.append(('temp', u)) or
                               {'id': 'temp-tab', 'url': u}), \
             mock.patch.object(cdp, '_wait_for_page_target', return_value=target), \
             mock.patch.object(cdp, 'close_tab',
                               side_effect=lambda t: events.append(('close', t))):
            result = cdp.prepare_login_origin('https://' + ORIGIN + '/login',
                                              clear_cookies=True)
        self.assertEqual(result, {'tabs': 0, 'cookies': 6})
        self.assertEqual(events, [('clear', ORIGIN), ('temp', 'https://' + ORIGIN + '/login'),
                                  ('clear', ORIGIN), ('close', 'temp-tab')])

    def test_prepare_login_origin_clears_in_place_when_a_tab_is_live(self):
        target = tab_target('https://' + ORIGIN + '/login')[0]
        with mock.patch.object(cdp, 'close_tabs_for_host', return_value=0), \
             mock.patch.object(cdp, 'clear_cookies_for_host', return_value=5) as clear, \
             mock.patch.object(cdp, '_page_targets', return_value=[target]), \
             mock.patch.object(cdp, '_open_temp_tab',
                               side_effect=AssertionError('no temp tab may be opened')):
            result = cdp.prepare_login_origin('https://' + ORIGIN + '/login',
                                              clear_cookies=True)
        self.assertEqual(result, {'tabs': 0, 'cookies': 5})
        clear.assert_called_once_with(ORIGIN)

    def test_retirement_clears_through_the_live_tab_before_closing_it(self):
        url = 'https://' + ORIGIN + '/app/account/my-services'
        target = tab_target(url)[0]
        session = FakeTabSession(url, 'fixture@example.test',
                                 [cookie(material.DIGICERT_ACCESS)])
        calls = []

        def targets(host):
            calls.append('targets')
            return [] if calls.count('targets') > 1 else [target]

        with mock.patch.object(cdp, '_page_targets', side_effect=targets), \
             mock.patch.object(cdp, '_TargetSession', return_value=session), \
             mock.patch.object(cdp, 'close_tabs_for_host',
                               side_effect=lambda h: calls.append('close')), \
             mock.patch.object(cdp, '_registry_rows_on_host', return_value=[]):
            cdp.retire_authenticated_origin(ORIGIN)
        # Clear ran through the tab's own session while it was still open
        # (one clear_origin call covers both schemes), the cookie read-back
        # was empty, and only then the tab was closed and the target
        # disappeared.
        self.assertEqual(session.cleared, [ORIGIN])
        self.assertEqual(session.deleted, [material.DIGICERT_ACCESS])
        self.assertEqual(calls, ['targets', 'close', 'targets'])

    def test_owner_command_accepts_only_exact_application_host(self):
        prefix = '/login ' + ORIGIN + ' ' + ACCOUNT
        self.assertTrue(interactive.explicit_login(prefix + ' --application-host ' + APP, ORIGIN, ACCOUNT))
        for host in ('*.digicert.com', 'other.digicert.com', 'one.digicert.com.evil.test'):
            self.assertFalse(interactive.explicit_login(prefix + ' --application-host ' + host, ORIGIN, ACCOUNT))

    def test_application_approval_is_derived_from_verified_owner_receipt(self):
        receipts = mock.Mock()
        with mock.patch.object(openbot, 'resolve', return_value={'agent_id': AGENT}), \
             mock.patch.object(openbot, 'agent_has_active_turn', return_value=True), \
             mock.patch.object(interactive, 'receipt', return_value={'text':
                 f'/login {ORIGIN} {ACCOUNT} --application-host {APP}'}), \
             mock.patch.object(auth, 'resolve_identity', return_value={'origin': ORIGIN, 'account': ACCOUNT}), \
             mock.patch.object(auth, 'session_active', return_value=False), \
             mock.patch.object(db, 'db', return_value={'interactive_login_receipts': receipts}), \
             mock.patch.object(login, 'start', return_value={'attempt_id':'LA-fixture'}) as start:
            interactive.approved_login(AGENT, 'owner-native-message', ORIGIN, ACCOUNT)
        start.assert_called_once_with(target=ORIGIN, account=ACCOUNT, approved=True,
            requested_by='owner-chat:owner-native-message', application_host=APP)

    def test_application_failure_is_operational_not_credential_failure(self):
        self.assertEqual(login._failure_policy('AUTH_APPLICATION_SERVICE_ABSENT', {'failure_count': 4})['code'],
                         'operation_incomplete')

    def test_native_page_check_accepts_no_identity_and_stops_linking(self):
        def app_snapshot(url, text):
            session = FakeTabSession(url, text, [cookie('app_session', APP)])
            rows = [registry_row(url)]
            with mock.patch.object(cdp, '_page_targets', return_value=tab_target(url)), \
                 mock.patch.object(cdp, '_TargetSession', return_value=session), \
                 mock.patch.object(cdp, '_registry_rows_on_host', return_value=rows):
                return cdp.application_snapshot(APP, ORIGIN, 'fixture@example.test')

        # No expected email/username is required.
        result = app_snapshot('https://' + APP + '/certificate-authority',
                              'Private CA dashboard')
        self.assertEqual(result['state']['cookies'][0]['domain'], APP)
        for text in ('fixture@example.test Link your account',
                     'access denied'):
            with self.assertRaises(RuntimeError):
                app_snapshot('https://' + APP + '/certificate-authority', text)

    def test_application_snapshot_refuses_the_portal_host(self):
        with self.assertRaisesRegex(RuntimeError, 'AUTH_APPLICATION_ORIGIN_NOT_APPROVED'):
            with mock.patch.object(cdp, '_page_targets', return_value=[]):
                cdp.application_snapshot(ORIGIN, APP, 'fixture@example.test')


if __name__ == '__main__':
    unittest.main()

class PortalDiagnosticTests(unittest.TestCase):
    def test_attachment_error_is_precise_and_does_not_include_exception_payload(self):
        url='https://'+ORIGIN+'/app/account/my-services'
        with mock.patch.object(cdp,'_page_targets',return_value=tab_target(url)), \
             mock.patch.object(cdp,'_TargetSession',side_effect=cdp._CDPError(SECRET)):
            with self.assertRaises(cdp.PortalObservationError) as caught:
                cdp.portal_snapshot(ORIGIN,'fixture@example.test',AGENT)
        self.assertEqual(str(caught.exception),'AUTH_PORTAL_CDP_ATTACHMENT_FAILED')
        self.assertNotIn(SECRET,json.dumps(caught.exception.diagnostic))

    def test_cookie_retrieval_error_is_not_reported_as_absent_page(self):
        url='https://'+ORIGIN+'/app/account/my-services'
        tab=FakeTabSession(url,'fixture@example.test',[])
        with mock.patch.object(cdp,'_page_targets',return_value=tab_target(url)), \
             mock.patch.object(cdp,'_TargetSession',return_value=tab), \
             mock.patch.object(cdp,'_bound_tab_binding',return_value={'owner_agent_id':AGENT}), \
             mock.patch.object(tab,'cookies',side_effect=cdp._CDPError(SECRET)):
            with self.assertRaises(cdp.PortalObservationError) as caught:
                cdp.portal_snapshot(ORIGIN,'fixture@example.test',AGENT)
        self.assertEqual(caught.exception.diagnostic['stage'],'cookie_retrieval')
        self.assertEqual(str(caught.exception),'AUTH_PORTAL_COOKIE_RETRIEVAL_FAILED')

    def test_profile_readback_mismatch_refuses_dispatch(self):
        with mock.patch.object(cdp,'browser_profile_exists',return_value=True), \
             mock.patch.object(cdp,'_app_eval',side_effect=[{}, {'kind':'shared'}]):
            with self.assertRaisesRegex(RuntimeError,'BROWSER_PROFILE_BINDING_MISMATCH'):
                cdp.set_agent_browser_profile(AGENT,'expected-profile')

class CookieNormalizationTests(unittest.TestCase):
    def test_unix_epoch_expiry_is_not_converted_to_session_cookie(self):
        normal=cdp._normalise_cookie(cookie(material.DIGICERT_ACCESS,expires=0))
        self.assertEqual(normal['expires'],0)
        result=material.assess(state(normal),'https://'+ORIGIN+'/',origin=ORIGIN,account=ACCOUNT)
        self.assertEqual(result['reason'],'AUTH_MATERIAL_EXPIRED')
