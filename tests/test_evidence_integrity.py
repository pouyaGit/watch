"""Stage 12: measured evidence, independent scope and baseline provenance."""
from __future__ import annotations
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch
from bughunt import coverage, db, evidence, intel, scoring, validity


class EvidenceIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'http.log'
        self.task = {'task_id':'T-integrity', 'program_name':'zz-integrity',
                     'asset':'app.test', 'endpoint':'https://app.test/api/profile',
                     'method':'POST', 'category':'WATCH_XSS',
                     'result':{'evidence':[str(self.path)], 'details':{
                         'expected_behavior':'encoded reflected DOM script executed',
                         'test_coverage':'country language segment customerset DOM script executed',
                         'observed_behavior':'encoded and script executed',
                         'conclusion':'TESTED_NEGATIVE'}}}
    def tearDown(self):
        self.temp.cleanup()
    def transcript(self, changed=('country','language'), status=400, response='{"message":"Invalid profile"}', label='BODY_EXCERPT'):
        baseline = dict(country='us',language='en',segment='dfb',customerset='28')
        text = 'REQUEST: POST https://app.test/api/profile\nREQUEST_BODY: '+json.dumps(baseline)+'\nSTATUS: 200\nBODY: {"html":"safe"}\n'
        for parameter in changed:
            body = {**baseline,parameter:'WATCHXSS12'}
            text += 'REQUEST: POST https://app.test/api/profile\nREQUEST_BODY: '+json.dumps(body)+f'\nSTATUS: {status}\n{label}: {response}\n'
        self.path.write_text(text)
    def classify(self):
        return validity.classify(self.task,audit=coverage.audit_evidence(
            self.task['result'].get('evidence') or [str(self.path)]))
    def test_expectation_and_narrative_cannot_be_observed_reflection(self):
        self.transcript()
        result=self.classify()
        self.assertEqual(result['status'],validity.VALID_NEGATIVE)
        self.assertFalse(result['reflected']); self.assertFalse(result['executed'])
        self.assertEqual({r['behavior'] for r in result['parameter_results']},{'xss_input_validation'})
    def test_narrative_execution_without_measured_response_is_insufficient(self):
        self.path.write_text('REQUEST: POST https://app.test/api/profile\nSTATUS: 200\n')
        self.task['result']['details']['conclusion']='CANDIDATE'
        result=self.classify()
        self.assertEqual(result['status'],validity.INSUFFICIENT)
        self.assertFalse(result['candidate'])
    def test_marker_absent_in_excerpt_is_not_full_response_absence(self):
        self.transcript(changed=('country',),status=200,response='first 500 bytes only')
        result=self.classify()
        self.assertEqual(result['status'],validity.INCONCLUSIVE)
        self.assertFalse(result['reflected'])
    def test_typed_validation_envelope_is_read_from_raw_response(self):
        body={"sortOrder":"0'"}
        response={'type':'about:blank','title':'One or more validation errors occurred.',
                  'status':400,'errors':{'$.sortOrder':['The JSON value could not be converted to System.Int32.']}}
        text=('OBSERVATION_ROLE: baseline\nREQUEST: POST https://app.test/api/profile\n'
              'REQUEST_BODY: '+json.dumps({'sortOrder':'0'})+'\nSTATUS: 200\nBODY_EXCERPT: {"total":2}\n'
              'OBSERVATION_ROLE: control\nREQUEST: POST https://app.test/api/profile\n'
              'REQUEST_BODY: '+json.dumps({'sortOrder':'1'})+'\nSTATUS: 200\nBODY_EXCERPT: {"total":2}\n'
              'REQUEST: POST https://app.test/api/profile\nREQUEST_BODY: '+json.dumps(body)+'\n'
              'STATUS: 200\nBODY_EXCERPT: '+json.dumps(response)+'\n')
        self.path.write_text(text)
        self.task.update({'category':'WATCH_INJECTION','parameter':'sortOrder',
                          'test_behavior':'injection_quote'})
        result=self.classify()
        self.assertEqual([(r['parameter'],r['location']) for r in result['parameter_results']], [('sortorder','body')])
        self.assertEqual(result['status'],validity.VALID_NEGATIVE)
        self.assertFalse(result['candidate'])
    def test_all_independent_mutations_are_found_not_baseline_siblings(self):
        self.transcript()
        self.assertEqual(coverage.tested_parameters(self.task),['country','language'])
        self.assertEqual(coverage.behavior_key(self.task),'xss_input_validation')
    def test_legacy_notes_preserve_roles_of_referenced_http_artifacts(self):
        root=Path(self.temp.name)/'reports'; evidence_dir=root/'evidence'/'legacy'; evidence_dir.mkdir(parents=True)
        baseline=dict(country='us',language='en',segment='dfb',customerset='28')
        requests=[baseline,{**baseline,'country':'WATCHXSS12'},
                  {**baseline,'language':'WATCHXSS12'}]
        statuses=[200,400,400]
        bodies=['{"html":"safe"}','{"message":"Invalid profile"}',
                '{"message":"Invalid profile"}']
        names=['baseline.txt','country.txt','language.txt']
        urls=[]
        for name,body,status,request in zip(names,bodies,statuses,requests):
            source=evidence_dir/name; urls.append(str(source))
            source.write_text('REQUEST: POST https://app.test/api/profile\nREQUEST_BODY: '+json.dumps(request)+
                              f'\nSTATUS: {status}\nBODY_EXCERPT: {body}\n')
        notes=evidence_dir/'notes.md'
        sections=[]
        labels=['BASELINE','TEST country','TEST language']
        for label,request,status,body,source in zip(labels,requests,statuses,bodies,urls):
            sections.append(f'{label}:\nREQUEST: POST https://app.test/api/profile\nREQUEST_BODY: '+
                            json.dumps(request)+f'\nSTATUS: {status}\nBODY: {body}\nSOURCE: {source}\n')
        notes.write_text('\n'.join(sections))
        self.task['result']['evidence']=[str(notes)]
        with patch('bughunt.config.REPORTS',root):
            exchanges=evidence.exchanges([str(notes)])
            result=self.classify()
        self.assertEqual([row['role'] for row in exchanges],
                         ['baseline','security_probe','security_probe'])
        self.assertEqual({row['parameter'] for row in result['parameter_results']},
                         {'country','language'})
        self.assertEqual(result['status'],validity.VALID_NEGATIVE)
    def test_same_task_id_does_not_cache_stale_parameter_scope(self):
        self.transcript(changed=('country',))
        self.assertEqual(coverage.tested_parameters(self.task),['country'])
        self.transcript(changed=('language',))
        self.assertEqual(coverage.tested_parameters(self.task),['language'])
    def test_independent_rows_with_location_behavior_and_evidence(self):
        self.transcript(); result=self.classify(); coll=MagicMock()
        with patch('bughunt.db.coverage',return_value=coll):
            coverage.record(self.task,tested=True,outcome='tested',validity=result)
        rows=[call.args[1]['$set'] for call in coll.update_one.call_args_list]
        self.assertEqual({r['parameter'] for r in rows},{'country','language'})
        self.assertEqual({r['location'] for r in rows},{'body'})
        self.assertTrue(all(r['scope_evidence'] for r in rows))
        self.assertEqual(len({call.args[0]['key'] for call in coll.update_one.call_args_list}),2)
    def test_payload_values_do_not_change_scoped_coverage_identity(self):
        self.assertEqual(coverage.coverage_key('p','h','/x','WATCH_XSS','country','xss_input_validation',method='POST',location='body'),
                         coverage.coverage_key('p','h','/x','WATCH_XSS','country','xss_input_validation',method='POST',location='body'))
        self.assertNotEqual(coverage.coverage_key('p','h','/x','WATCH_XSS','country','xss_input_validation',method='POST',location='body'),
                            coverage.coverage_key('p','h','/x','WATCH_XSS','country','xss_input_validation',method='GET',location='query'))
    def test_legacy_path_without_scope_is_readable_but_not_all_parameters(self):
        row={'host':'h','path':'/x','category':'WATCH_XSS','tested':True,'outcome':'tested'}
        coll=MagicMock(); coll.find.return_value=[row]
        with patch('bughunt.db.coverage',return_value=coll):
            snapshot=coverage.snapshot('p')
        self.assertEqual(snapshot['paths'],set()); self.assertEqual(snapshot['parameters'],{})
        self.assertEqual(len(snapshot['path_rows']),1)
    def test_xss_parameter_selection_and_validation_repeat_dedup(self):
        item={'intel':{'observed_request_parameters':[], 'observed_body_parameters':['country','language','segment']}}
        self.assertEqual(scoring._test_parameters(item,'WATCH_XSS'),['country','language','segment'])
        self.assertTrue(scoring._prior_matches_behavior({'behavior':'xss_input_validation'},'xss_reflection'))
        self.assertFalse(scoring._prior_matches_parameter({'parameters':['country','language']},'segment'))
    def test_audit_keeps_original_outcome_and_never_creates_tasks(self):
        self.transcript(); coll=MagicMock(); tasks=MagicMock()
        row={'key':'old','tested':True,'outcome':'tested','coverage_eligible':True,'behavior_key':'xss_dom','at':db.utcnow()}
        with patch('bughunt.db.coverage',return_value=coll),patch('bughunt.db.tasks',return_value=tasks),patch('bughunt.db.event'):
            result=validity.audit_correction(self.task,row,apply=True)
        self.assertTrue(result['needs_correction'])
        self.assertFalse(result['correction']['automatic_requeue'])
        self.assertEqual(result['correction']['original_outcome'],'tested')
        tasks.insert_one.assert_not_called()
        self.assertIn('$push',tasks.update_one.call_args.args[1])


class BaselineRoleTests(unittest.TestCase):
    def observation(self,role,status,ago=0,**extra):
        return dict(role=role,at=db.utcnow()-timedelta(seconds=ago),
                    evidence_path='/evidence/transport.txt',provenance='http.observe',
                    observed_status=status,final_status=status,endpoint_valid=status<400,
                    waf_blocked=False,**extra)
    def test_baseline_200_survives_security_probe_400(self):
        previous={'intel_id':'i','observation_level':'http_verified',
                  'baseline_observation':self.observation('baseline',200,10)}
        incoming={'intel_id':'i','observation_level':'http_verified','observed_status':400,'endpoint_valid':False,
                  'observation':self.observation('security_probe',400)}
        coll=MagicMock();coll.find_one.return_value=previous
        with patch('bughunt.db.target_intel',return_value=coll):intel.upsert(incoming)
        stored=coll.update_one.call_args.args[1]['$set']
        self.assertEqual(stored['observed_status'],200)
        self.assertEqual(stored['latest_probe']['observed_status'],400)
        self.assertTrue(stored['endpoint_valid'])
    def test_fresh_genuine_denial_overrides_historical_200(self):
        baseline=self.observation('baseline',200,100)
        denial=self.observation('discovery',403)
        denial['waf_blocked']=True
        record={'baseline_observation':baseline,'access_observation':denial}
        selected=intel.effective_observation(record)
        self.assertEqual(selected['observed_status'],403)
        gate=intel.quality_gate(record,{'category':'WATCH_XSS'})
        self.assertIn('waf_blocked_observation',gate['missing'])
    def test_successful_new_baseline_can_supersede_old_denial(self):
        selected=intel.effective_observation({'baseline_observation':self.observation('baseline',200),
                                             'access_observation':self.observation('discovery',403,100)})
        self.assertEqual(selected['observed_status'],200)
    def test_stale_baseline_cannot_certify_endpoint(self):
        result=intel.effective_observation({'baseline_observation':self.observation('baseline',200,8*86400)})
        self.assertEqual(result['observation_level'],'stale_observation')
    def test_legacy_intel_remains_readable(self):
        record={'observed_status':200,'observation_level':'http_verified'}
        self.assertEqual(intel.effective_observation(record),record)

if __name__=='__main__':unittest.main()
