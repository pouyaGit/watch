"""Lifecycle regression: in-memory mocks only, no Production writes/login."""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock
from types import SimpleNamespace
from bughunt import login, db, tasks, dell_playwright, auth, openbot


class IdentityReadinessTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.attempt = {"attempt_id":"LA-fixture-ready", "task_id":"T-fixture-ready",
                        "target":"www.dell.com", "account":"fixture", "backend":"playwright_dell",
                        "state":"OTP_REQUIRED", "created_at":self.now-timedelta(minutes=20),
                        "started_at":self.now-timedelta(minutes=20), "expires_at":self.now+timedelta(seconds=5)}

    def test_step_expiry_never_exceeds_two_hour_absolute_bound(self):
        expiry = login._attempt_expiry(self.attempt, self.now, 120)
        self.assertEqual(expiry, self.attempt["created_at"]+timedelta(minutes=120))
        later = self.now+timedelta(minutes=30)
        self.assertEqual(login._attempt_expiry(self.attempt, later, 120), expiry)

    def test_running_verification_gets_atomic_bounded_lease(self):
        collection = mock.Mock()
        collection.find_one_and_update.return_value = self.attempt
        with mock.patch.object(login, "get", return_value=self.attempt), mock.patch.object(db, "utcnow", return_value=self.now), mock.patch.object(db, "db", return_value={"login_attempts":collection}):
            login.begin_identity_verification(self.attempt["attempt_id"], "corr")
        query, change = collection.find_one_and_update.call_args.args
        self.assertEqual(change["$set"]["expires_at"], self.now+timedelta(seconds=120))
        self.assertEqual(change["$set"]["identity_operation"]["lease_until"], self.now+timedelta(seconds=120))
        self.assertEqual(query["expires_at"], self.attempt["expires_at"])

    def test_expired_attempt_cannot_gain_new_lease(self):
        self.attempt['expires_at'] = self.now-timedelta(seconds=1)
        with mock.patch.object(login, "get", return_value=self.attempt), mock.patch.object(db, "db") as database:
            with self.assertRaisesRegex(login.LoginRefused, 'not_active'):
                login.begin_identity_verification(self.attempt['attempt_id'], 'corr')
            database.assert_not_called()

    def test_absolute_bound_cannot_be_extended_to_fit_verification(self):
        self.attempt['hard_expires_at'] = self.now+timedelta(seconds=30)
        with mock.patch.object(login, "get", return_value=self.attempt), mock.patch.object(db, "db") as database:
            with self.assertRaisesRegex(login.LoginRefused, 'insufficient_time'):
                login.begin_identity_verification(self.attempt['attempt_id'], 'corr')
            database.assert_not_called()

    def test_sweeper_preserves_live_verification_lease(self):
        self.attempt.update(expires_at=self.now-timedelta(seconds=1), identity_operation={"status":"running","lease_until":self.now+timedelta(seconds=60)})
        collection = mock.Mock(find=lambda q:[self.attempt])
        with mock.patch.object(db, "db", return_value={"login_attempts":collection}), mock.patch.object(login, '_finish') as finish:
            self.assertEqual(login.expire_stale(), 0)
        finish.assert_not_called()

    def test_crashed_operation_lease_does_not_preserve_forever(self):
        self.attempt['identity_operation'] = {"status":"running","lease_until":self.now-timedelta(seconds=1)}
        self.assertFalse(login.identity_lease_active(self.attempt, self.now))

    def test_atomic_sweeper_loses_race_without_releasing_or_closing(self):
        collection = mock.Mock()
        collection.update_one.return_value.modified_count = 0
        with mock.patch.object(login, 'get', return_value=self.attempt), mock.patch.object(db, 'db', return_value={"login_attempts":collection}), mock.patch.object(login, '_release_account') as release, mock.patch.object(login.cdp, 'close_tabs_for_host') as close:
            self.assertFalse(login._finish(self.attempt['attempt_id'], 'LOGIN_FAILED', 'timeout at state OTP_REQUIRED', expired_before=self.now))
        release.assert_not_called(); close.assert_not_called()
        self.assertIn('$or', collection.update_one.call_args.args[0])

    def test_reconciler_does_not_requeue_valid_auth_on_old_task_deadline(self):
        task={"task_id":self.attempt['task_id'], "category":"AUTH_LOGIN", "status":"running", "attempts":0}
        collection = mock.Mock()
        def find(query, *args):
            return [task] if query.get('deadline', {}).get('$lt') is not None else []
        collection.find.side_effect = find
        with mock.patch.object(db, 'tasks', return_value=collection), mock.patch.object(tasks, '_auth_attempt', return_value=self.attempt), mock.patch.object(auth, 'reconcile_blocked', return_value={}), mock.patch.object(db, 'event'):
            tasks.reconcile()
        update=collection.update_one.call_args.args[1]['$set']
        self.assertEqual(update['status'], 'running')
        self.assertEqual(update['deadline'], self.attempt['expires_at'])

    def test_login_completion_calls_inline_verifier_in_same_context(self):
        backend = dell_playwright.DellPlaywrightBackend()
        page = mock.Mock(url='https://www.dell.com/myaccount/en-us/overview')
        context = object()
        with mock.patch.object(backend, '_trusted_device', return_value='unknown'), mock.patch.object(backend, '_run_identity_operation', return_value={'stage':'identity_unconfirmed'}) as verify:
            result=backend._finish_login({'target':'www.dell.com','account':'fixture'}, context, page, self.attempt['attempt_id'])
        self.assertEqual(result['stage'], 'identity_unconfirmed')
        self.assertEqual(verify.call_args.args[:3], ('www.dell.com','fixture',self.attempt['attempt_id']))
        page.close.assert_not_called()

    def test_unconfirmed_continue_cannot_create_browser_or_resubmit(self):
        backend=dell_playwright.DellPlaywrightBackend()
        self.attempt['state']='IDENTITY_UNCONFIRMED'
        with mock.patch.object(backend,'_account',return_value={}), mock.patch.object(login,'get',return_value=self.attempt), mock.patch.object(backend,'_live') as live:
            result=backend._continue_login('www.dell.com','fixture',self.attempt['attempt_id'],'')
        live.assert_not_called()
        self.assertFalse(result['retry_login'])
        self.assertFalse(result['retry_otp'])

    def test_reconciler_cannot_close_a_running_identity_lease(self):
        self.attempt.update(expires_at=self.now-timedelta(seconds=1), identity_operation={"status":"running","lease_until":self.now+timedelta(seconds=60)})
        with mock.patch.object(tasks,'_auth_attempt',return_value=self.attempt), mock.patch.object(db,'db') as database:
            self.assertFalse(tasks._close_auth_attempt(self.attempt['task_id'], 'login attempt expired before delivery'))
        database.assert_not_called()

    def test_reconciler_expiry_and_profile_timeout_are_operational(self):
        for reason in ['login attempt OTP_REQUIRED before the task completed',
                       'login attempt expired before delivery', 'profile_navigation:playwright_timeout']:
            policy=login._failure_policy(reason, {'failure_count':99})
            self.assertEqual(policy['code'], 'operation_incomplete')
            self.assertFalse(policy['permanent'])
        self.assertTrue(login._failure_policy('incorrect password', {'failure_count':99})['permanent'])

    def test_duplicate_open_reuses_bound_context(self):
        backend=dell_playwright.DellPlaywrightBackend()
        key=backend._key('www.dell.com','fixture')
        backend._pages[key]=mock.Mock(is_closed=lambda:False)
        backend._meta[key]={'attempt_id':self.attempt['attempt_id']}
        with mock.patch.object(backend,'_account',return_value=self.attempt), mock.patch.object(backend,'_inspect_current',return_value={'stage':'otp_required'}), mock.patch.object(backend,'_launch') as launch, mock.patch.object(backend,'_close_ctx') as close:
            self.assertEqual(backend._open_login('www.dell.com','fixture',self.attempt['attempt_id'])['stage'],'otp_required')
        launch.assert_not_called();close.assert_not_called()

    def test_state_update_cannot_resurrect_expired_dell_attempt(self):
        self.attempt['expires_at']=self.now-timedelta(seconds=1)
        with mock.patch.object(login,'get',return_value=self.attempt), mock.patch.object(db,'db') as database:
            with self.assertRaisesRegex(login.LoginRefused,'attempt_expired'):
                login.update_state(self.attempt['attempt_id'],'IDENTITY_UNCONFIRMED')
        database.assert_not_called()
