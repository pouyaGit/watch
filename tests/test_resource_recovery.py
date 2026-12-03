"""Policy tests only: never restart or touch a live browser/database."""
from datetime import datetime,timedelta,timezone
import unittest
from unittest import mock
from bughunt import resource_recovery as recovery

class RecoveryPolicyTests(unittest.TestCase):
    def setUp(self):self.now=datetime(2026,11,4,5,tzinfo=timezone.utc)
    def rows(self):return [{'at':self.now-timedelta(minutes=i*3),'dispatch_ceiling':0,
                          'openbot_memory_current':7*1024**3} for i in range(7)]
    def test_pressure_must_be_sustained(self):
        self.assertTrue(recovery.pressure_persistent(self.rows(),self.now))
        self.assertFalse(recovery.pressure_persistent(self.rows()[:3],self.now))
    def test_non_openbot_pressure_cannot_restart_openbot(self):
        rows=self.rows()
        for r in rows:r['openbot_memory_current']=1024**3
        self.assertFalse(recovery.pressure_persistent(rows,self.now))
    def test_recovery_or_stale_samples_reset_pressure_window(self):
        rows=self.rows();rows[2]['dispatch_ceiling']=1
        self.assertFalse(recovery.pressure_persistent(rows,self.now))
        self.assertFalse(recovery.pressure_persistent(self.rows(),self.now+timedelta(minutes=10)))
    def test_one_manual_recovery_also_enforces_six_hour_cooldown(self):
        self.assertFalse(recovery.recovery_budget([{'at':(self.now-timedelta(hours=1)).isoformat(),'automatic':False}],self.now))
    def test_two_recoveries_per_rolling_day_is_hard_limit(self):
        self.assertFalse(recovery.recovery_budget([{'at':(self.now-timedelta(hours=h)).isoformat()} for h in [7,20]],self.now))
        self.assertTrue(recovery.recovery_budget([{'at':(self.now-timedelta(hours=25)).isoformat()}],self.now))
    def test_active_login_defers_without_touching_runtime(self):
        coll=mock.Mock();coll.count_documents.return_value=1
        with mock.patch.object(recovery.db,'db',return_value={'login_attempts':coll}),mock.patch.object(recovery.sqlite3,'connect') as connect:
            self.assertEqual(recovery.idle_snapshot(),(False,'active_login'))
        connect.assert_not_called()
    def test_active_worker_defers_without_touching_runtime(self):
        coll=mock.Mock();coll.count_documents.return_value=0;workers=mock.Mock();workers.count_documents.return_value=1
        with mock.patch.object(recovery.db,'db',return_value={'login_attempts':coll}),mock.patch.object(recovery.db,'tasks',return_value=workers),mock.patch.object(recovery.sqlite3,'connect') as connect:
            self.assertEqual(recovery.idle_snapshot(),(False,'active_task'))
        connect.assert_not_called()
