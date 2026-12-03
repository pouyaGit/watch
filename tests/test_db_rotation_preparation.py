import importlib.util,unittest,tempfile,json,os
from pathlib import Path
from urllib.parse import urlsplit,unquote
spec=importlib.util.spec_from_file_location('db_rotation',Path(__file__).parents[1]/'operations-artifacts/db-rotation-20261110/rotate.py')
rotation=importlib.util.module_from_spec(spec);spec.loader.exec_module(rotation)
class RotationPreparationTests(unittest.TestCase):
    def test_only_uri_line_changes_and_other_configuration_is_exact(self):
        text='# private fixture\nBUGHUNT_MONGO_URI=mongodb://old:fixture@127.0.0.1:27017/bughunt?authSource=bughunt\nBUGHUNT_LOGIN_AUTOMATION_BLOCKED_ACCOUNTS=digicert:tester2,wien:a\nOTHER=unchanged\n'
        new='mongodb://new:fixture@127.0.0.1:27017/bughunt?authSource=bughunt'
        changed=rotation.replace_uri(text,new)
        self.assertEqual(changed.replace(new,rotation.uri_in(text)),text)
    def test_ambiguous_or_missing_uri_refused(self):
        for text in ('OTHER=ok\n','BUGHUNT_MONGO_URI=a\nBUGHUNT_MONGO_URI=b\n'):
            with self.assertRaises(rotation.Stopped):rotation.replace_uri(text,'fixture')
    def test_uri_encoding_keeps_secret_out_of_arguments(self):
        uri=rotation.replacement_uri('mongodb://old:fixture@127.0.0.1:27017/bughunt?authSource=bughunt','replacement','fixture+/=:test')
        parsed=urlsplit(uri)
        self.assertEqual(unquote(parsed.password),'fixture+/=:test')
        self.assertEqual(parsed.path,'/bughunt');self.assertEqual(parsed.query,'authSource=bughunt')
    def test_nonlocal_mongo_refused(self):
        with self.assertRaises(rotation.Stopped):rotation.replacement_uri('mongodb://old:fixture@example.test:27017/db','new','fixture')
    def test_secret_state_is_root_private_and_atomic(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'state.json';rotation.save(p,{'fixture_only':'test'})
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertFalse(p.with_suffix('.json.tmp').exists())
            self.assertEqual(json.loads(p.read_text()),{'fixture_only':'test'})
    def test_config_replacement_keeps_original_file_mode(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'agent.env';p.write_text('before');p.chmod(0o600)
            rotation.atomic_text(p,'after')
            self.assertEqual(p.read_text(),'after');self.assertEqual(p.stat().st_mode&0o777,0o600)

class ApprovalGateTests(unittest.TestCase):
    def test_missing_owner_approval_does_not_contact_admin_or_services(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as td,mock.patch.object(rotation,'ROOT',Path(td)):
            rotation.save(Path(td)/'rotation-plan.json',{'plan_sha256':'fixture-plan'})
            with mock.patch.object(rotation,'root_client') as admin,mock.patch.object(rotation,'command') as commands:
                with self.assertRaisesRegex(rotation.Stopped,'OWNER_APPROVAL_RECORD_REQUIRED'):
                    rotation.apply(str(Path(td)/'absent-approval.json'))
                admin.assert_not_called();commands.assert_not_called()
    def test_approval_for_another_plan_is_rejected_before_changes(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as td,mock.patch.object(rotation,'ROOT',Path(td)):
            rotation.save(Path(td)/'rotation-plan.json',{'plan_sha256':'fixture-plan'})
            p=Path(td)/'approval.json';rotation.save(p,{'approved_plan_sha256':'wrong','owner_instruction':'fixture','recorded_at':'fixture'})
            with mock.patch.object(rotation,'root_client') as admin:
                with self.assertRaisesRegex(rotation.Stopped,'OWNER_APPROVAL_REQUIRED'):rotation.apply(str(p))
                admin.assert_not_called()

if __name__=='__main__':unittest.main()

class MigrationRollbackTests(unittest.TestCase):
    def exercise_failure(self,fail_check=False):
        from unittest import mock
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as td,ExitStack() as stack:
            root=Path(td);envs=[root/'agent.env',root/'service.env'];dropins=[root/'openbot.conf',root/'tick.conf']
            original='BUGHUNT_MONGO_URI=mongodb://bb_agent:fixture-only@127.0.0.1:27017/bughunt?authSource=bughunt\nUNCHANGED=yes\n'
            for p in envs:p.write_text(original);p.chmod(0o600)
            stack.enter_context(mock.patch.object(rotation,'ROOT',root))
            stack.enter_context(mock.patch.object(rotation,'ENV',envs))
            stack.enter_context(mock.patch.object(rotation,'DROPINS',dropins))
            stack.enter_context(mock.patch.object(rotation,'plan',return_value={'plan_sha256':'fixture-plan'}))
            stack.enter_context(mock.patch.object(rotation,'idle'))
            stack.enter_context(mock.patch.object(rotation,'active',return_value=True))
            commands=stack.enter_context(mock.patch.object(rotation,'command',return_value=''))
            server=mock.Mock();stack.enter_context(mock.patch.object(rotation,'root_client',return_value=server))
            stack.enter_context(mock.patch.object(rotation.openbot,'roster',return_value=[{'id':str(i)} for i in range(12)]))
            stack.enter_context(mock.patch.object(rotation.cdp,'list_browser_profiles',return_value=[{'id':'fixture'}]))
            stack.enter_context(mock.patch.object(rotation,'hashfile',return_value='fixture-hash'))
            stack.enter_context(mock.patch.object(rotation,'invariant_snapshot',return_value={'unchanged':True}))
            stack.enter_context(mock.patch.object(rotation,'check_new',side_effect=rotation.Stopped('FIXTURE_REPLACEMENT_FAILED') if fail_check else None))
            stack.enter_context(mock.patch.object(rotation,'verify_services',side_effect=rotation.Stopped('FIXTURE_SERVICE_FAILED')))
            rotation.save(root/'rotation-plan.json',{'plan_sha256':'fixture-plan'})
            approval=root/'approval.json';rotation.save(approval,{'approved_plan_sha256':'fixture-plan','owner_instruction':'synthetic fixture only','recorded_at':'fixture'})
            with self.assertRaises(rotation.Stopped):rotation.apply(str(approval))
            self.assertTrue(all(p.read_text()==original for p in envs))
            self.assertTrue(all(not p.exists() for p in dropins))
            calls=[c.args[:2] for c in server.bughunt.command.call_args_list]
            self.assertNotIn(('dropUser',rotation.OLD),calls)
            if fail_check:self.assertIn(('dropUser',rotation.NEW),calls)
            else:self.assertNotIn(('dropUser',rotation.NEW),calls)
            self.assertFalse(json.loads((root/'rotation-state.json').read_text())['revoked'])
            self.assertTrue(all('mongodb://' not in str(c.args) for c in commands.call_args_list))
    def test_failed_replacement_verification_cannot_switch_or_revoke_old_user(self):self.exercise_failure(True)
    def test_failed_post_switch_health_restores_config_and_keeps_replacement_for_recovery(self):self.exercise_failure(False)
