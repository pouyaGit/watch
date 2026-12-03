"""Offline regressions for observed production login/renewal failure modes."""
import unittest
from datetime import timedelta
from unittest import mock
from bughunt import db, login, openbot, auth, cdp, session_refresh, auth_material


class FinalAuthenticationLifecycleTests(unittest.TestCase):
    def test_wien_csrf_expiry_is_not_used_as_authentication_expiry(self):
        now=db.utcnow()
        state={'cookies':[{'name':'meinwien_session','value':'fixture-session',
            'domain':'mein.wien.gv.at','path':'/','expires':-1,'secure':True},
            {'name':'meinwien_csrf','value':'fixture-csrf','domain':'mein.wien.gv.at',
             'path':'/','expires':now.timestamp()+3600,'secure':True},
            {'name':'.AspNetCore.Antiforgery.fixture','value':'fixture-csrf-2',
             'domain':'mein.wien.gv.at','path':'/','expires':-1,'secure':True}]}
        material=auth_material.assess(state,'https://mein.wien.gv.at/',
            origin='mein.wien.gv.at',account='fixture',now=now)
        self.assertTrue(material['usable'])
        self.assertEqual(material['cookie_names'],['meinwien_session'])
        self.assertIsNone(material['usable_until'])

    def test_queued_login_cannot_switch_profile_of_active_login(self):
        attempt = {'attempt_id':'LA-fixture','task_id':'T-fixture',
                   'target':'accounts.example.test','account':'B','backend':'openbot'}
        with mock.patch.object(login, 'get', return_value=attempt), \
             mock.patch.object(login.tasks, 'get', return_value={'status':'queued'}), \
             mock.patch.object(login, '_account', return_value={'browser_profile_id':'profile-B'}), \
             mock.patch.object(openbot, 'resolve', return_value={'agent_id':'auth-agent','allow_automation':True}), \
             mock.patch.object(auth, 'session_active', return_value=False), \
             mock.patch.object(login, 'admission', return_value={'allowed':True}), \
             mock.patch.object(login, '_can_start', return_value=(False,'another_login_active')), \
             mock.patch.object(cdp, 'set_agent_browser_profile') as profile, \
             mock.patch.object(cdp, 'prepare_login_origin') as tabs:
            result = login.dispatch_attempt('LA-fixture')
        self.assertEqual(result['reason'], 'another_login_active')
        profile.assert_not_called()
        tabs.assert_not_called()

    def test_backoff_leaves_time_before_real_renewal_expiry(self):
        now=db.utcnow()
        delay=session_refresh._retry_delay({'refresh_expires_at':now+timedelta(seconds=20)},now,8)
        self.assertGreater(delay,0)
        self.assertLess(delay,20)

    def test_expired_renewal_is_never_given_a_long_retry_deadline(self):
        now=db.utcnow()
        self.assertEqual(session_refresh._retry_delay(
            {'refresh_expires_at':now-timedelta(seconds=1)},now,8),1)


if __name__=='__main__':
    unittest.main()
