from __future__ import annotations
import unittest
from datetime import timedelta
from unittest import mock
from bughunt import auth, db, ownership, openbot, tasks
from tests.portal_enforcement_fixture import Store

class BoundedOperationalRecoveryTests(unittest.TestCase):
    def setUp(self):
        now=db.utcnow()
        self.existing={'task_id':'T-failed','status':'failed','program_name':'p',
            'asset':'app.example.test','endpoint':'https://app.example.test/api/items',
            'category':'WATCH_SSRF','result':{'details':{'agent_unavailable':True},'evidence':[]},
            'request_count':0,'finished_at':now-timedelta(minutes=10),
            'created_at':now-timedelta(minutes=20),'metadata':{}}
        self.candidate={'task_id':'T-new','status':'queued','program_name':'p',
            'asset':'app.example.test','endpoint':'https://app.example.test/api/items',
            'category':'WATCH_SSRF','agent_role':'WATCH_SSRF','quality_gate_passed':True,
            'auth_required':False,'target_intel':{'observation_level':'http_verified',
                'last_observed':now-timedelta(minutes=2),'observed_status':200,
                'observed_parameters':['url'],'material_evidence_revision':'rev-2'},
            'metadata':{},'dedupe_key':'base-key'}
        self.store=Store(self.existing)
        self.patches=[
            mock.patch.object(db,'tasks',return_value=self.store),
            mock.patch.object(auth,'host_in_program_scope',return_value=True),
            mock.patch.object(openbot,'resolve',return_value={'agent_id':'agent-1','allow_automation':True}),
            mock.patch.object(ownership,'evaluate',return_value={'allowed':True}),
        ]
        for p in self.patches:p.start()
        self.addCleanup(lambda:[p.stop() for p in reversed(self.patches)])

    def test_only_fresh_verified_never_delivered_operational_failure_is_recovered(self):
        doc=dict(self.candidate);doc['metadata']={}
        prior=tasks._recoverable_duplicate(self.existing,doc,'base-key')
        self.assertIs(prior,self.existing)
        self.assertEqual(doc['parent_task_id'],'T-failed')
        self.assertNotEqual(doc['dedupe_key'],'base-key')
        self.assertEqual(doc['metadata']['recovery_attempt'],1)
        self.assertEqual(doc['metadata']['recovery_of'],'T-failed')
        self.assertEqual(len(doc['metadata']['recovery_evidence_revision']),24)

    def test_stale_or_delivered_failures_are_not_recovered(self):
        stale=dict(self.candidate);stale['target_intel']={**stale['target_intel'],
            'last_observed':db.utcnow()-timedelta(days=2)}
        self.assertIsNone(tasks._recoverable_duplicate(self.existing,stale,'base-key'))
        delivered={**self.existing,'delivery_id':'real-delivery'}
        fresh=dict(self.candidate)
        self.assertIsNone(tasks._recoverable_duplicate(delivered,fresh,'base-key'))

if __name__=='__main__':unittest.main()
