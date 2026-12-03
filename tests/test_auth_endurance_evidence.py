"""Validate actual self evidence, never UI prose or an active metadata flag."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'operations-artifacts'))
import six_account_auth_endurance as endurance


class SelfEvidenceTests(unittest.TestCase):
    def parse(self,body,*,receipts=True):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'evidence'/'run';root.mkdir(parents=True)
            taskdir=root.parent/'T-fixture';taskdir.mkdir()
            (taskdir/'response.txt').write_text('TASK: T-fixture\nstatus: 200\n'
                'guard_requests: ["G-fixture"]\n\n'+body)
            rows=[{'at':'2026-11-11T12:16:49.257082+00:00',
                   'request_id':'G-fixture','decision':'ADMITTED','status':200}] if receipts else []
            with mock.patch.object(endurance,'ROOT',root), \
                 mock.patch.object(endurance.tasks,'get',return_value={'status':'completed'}), \
                 mock.patch.object(endurance.db,'auth_accounts',return_value=SimpleNamespace(find_one=lambda _: {'username':'owner@example.test'})), \
                 mock.patch.object(endurance.db,'db',return_value=SimpleNamespace(guard_requests=SimpleNamespace(find=lambda *_:rows))), \
                 mock.patch.object(endurance.vault,'principal_ref',return_value='pr_fixture'):
                return endurance.parse_read('T-fixture','example.test','owner')

    def test_principal_json_and_real_guard_iso_time_are_required(self):
        r=self.parse(json.dumps({'user_name':'owner@example.test','active':True}))
        self.assertEqual(r['state'],'authenticated')
        self.assertEqual(r['at'],'2026-11-11T12:16:49.257082+00:00')

    def test_other_principals_self_response_fails(self):
        self.assertEqual(self.parse('{"email":"other@example.test"}')['reason'],
                         'AUTHENTICATED_PRINCIPAL_NOT_ESTABLISHED')

    def test_login_html_200_is_not_authentication(self):
        self.assertEqual(self.parse('<html>Sign in owner@example.test</html>')['state'],'failed')

    def test_identity_json_without_guard_network_receipt_fails(self):
        self.assertEqual(self.parse('{"email":"owner@example.test"}',receipts=False)['reason'],
                         'GUARD_HTTP_RECEIPT_MISSING')

if __name__=='__main__':unittest.main()
