from __future__ import annotations
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest import mock
from bughunt import http_policy, coverage, intel, tasks, db, scoring, tick, auth


class Handler(BaseHTTPRequestHandler):
    seen=[]
    def log_message(self,*args): pass
    def do_GET(self):
        self.seen.append((self.path,self.headers.get('User-Agent')))
        status,headers,body=200,{},'<title>Baseline</title>'
        if self.path=='/waf': status,headers,body=403,{'cf-mitigated':'challenge'},'challenge'
        if self.path=='/aws': status,headers,body=202,{'x-amzn-waf-action':'challenge'},'challenge'
        if self.path=='/limit': status,headers=429,{'Retry-After':'120'}
        if self.path=='/redirect': status,headers=302,{'Location':'http://outside.test/no'}
        if self.path=='/loop': status,headers=302,{'Location':'/loop'}
        if self.path=='/ua' and 'Mozilla/' in self.headers.get('User-Agent',''): status=204
        self.send_response(status)
        for k,v in headers.items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(body.encode())


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        cls.thread=Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.base=f'http://127.0.0.1:{cls.server.server_port}'
    @classmethod
    def tearDownClass(cls): cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def setUp(self): Handler.seen=[]
    def observe(self,path,**kwargs):
        return http_policy.observe(self.base+path,profile='curl',allowed=lambda h:h=='127.0.0.1',**kwargs)
    def test_comparison_records_two_real_effective_uas(self):
        r=self.observe('/ua',compare=True)
        self.assertEqual([x['status'] for x in r['exchanges']],[200,204])
        self.assertEqual(Handler.seen[0][1],'curl/8.5.0')
        self.assertIn('Mozilla/',Handler.seen[1][1])
        self.assertTrue(r['comparison_performed'])
    def test_waf_prevents_second_profile(self):
        r=self.observe('/waf',compare=True)
        self.assertEqual(len(Handler.seen),1);self.assertEqual(r['stop_reason'],'BLOCKED_WAF')
    def test_aws_202_stops(self): self.assertEqual(self.observe('/aws',compare=True)['request_count'],1)
    def test_rate_limit_stops_and_preserves_retry_after(self):
        r=self.observe('/limit',compare=True)
        self.assertEqual(r['stop_reason'],'RATE_LIMITED');self.assertEqual(r['request_count'],1)
        self.assertIn('120',http_policy.evidence_text(r))
    def test_scope_checked_for_each_redirect(self):
        r=self.observe('/redirect')
        self.assertEqual(r['request_count'],1);self.assertEqual(r['stop_reason'],'redirect_out_of_scope')
    def test_redirect_loop_is_bounded(self): self.assertEqual(self.observe('/loop')['request_count'],1)
    def test_redirect_consumes_budget(self): self.assertEqual(self.observe('/loop',max_requests=1)['stop_reason'],'request_budget_exhausted')
    def test_total_budget_includes_profiles(self): self.assertEqual(self.observe('/ua',compare=True,max_requests=1)['request_count'],1)
    def test_observe_writes_waf_evidence_and_cooldown(self):
        with TemporaryDirectory() as directory, mock.patch.object(intel.config,'REPORTS',Path(directory)), mock.patch.object(intel.auth,'host_in_program_scope',return_value=True), mock.patch.object(intel,'upsert'), mock.patch.object(db,'db'), mock.patch.object(coverage,'host_blocked',return_value=None), mock.patch.object(coverage,'record') as record:
            r=intel.observe_http('fixture','127.0.0.1',self.base+'/waf',compare_ua=True)
            self.assertEqual(r['result'],'BLOCKED_WAF')
            audit=coverage.audit_evidence([r['evidence_path']])
            self.assertTrue(audit['blocked_waf']);self.assertEqual(audit['request_count'],1)
            self.assertEqual(record.call_args.kwargs['outcome'],'waf_block')


class DiagnosisTests(unittest.TestCase):
    def test_captcha_widget_on_normal_login_is_not_waf_denial(self):
        self.assertEqual(http_policy.classify(200,{},'<title>Sign In | Dell US</title><script src="recaptcha.js"></script><form>email</form>')['kind'],'RESPONSE')
    def test_imperva_script_on_normal_404_does_not_prove_denial(self):
        self.assertEqual(http_policy.classify(404,{'X-CDN':'Imperva'},'<title>Page not found</title><script src="/_Incapsula_Resource?a=x"></script>')['kind'],'RESPONSE')
    def test_cdn_header_does_not_establish_waf(self): self.assertEqual(http_policy.classify(403,{'server':'cloudflare','cf-ray':'x'},'Forbidden')['kind'],'ACCESS_DENIED_UNCLASSIFIED')
    def test_json_permission_is_application_denial(self): self.assertEqual(http_policy.classify(403,{'content-type':'application/json'},'{"error":"forbidden"}')['kind'],'AUTH_DENIED')
    def test_akamai_denial_has_reference(self): self.assertEqual(http_policy.classify(403,{},'Access Denied Reference #1 errors.edgesuite.net')['kind'],'BLOCKED_WAF')
    def test_200_challenge_is_not_secure_application(self): self.assertEqual(http_policy.classify(200,{'cf-mitigated':'challenge'},'hi')['kind'],'BLOCKED_WAF')
    def test_waf_mention_in_negative_does_not_block(self): self.assertEqual(coverage.conclusion_for({},status='completed',summary='WAF absent; baseline 200',audit={},details={'conclusion':'TESTED_NEGATIVE'}),'TESTED_NEGATIVE')
    def test_legacy_waf_block_records_block_conclusion(self): self.assertEqual(coverage.conclusion_for({},status='completed',summary='403 WAF blocked',audit={},details={'conclusion':'TESTED_NEGATIVE'}),'BLOCKED_WAF')


class ContractTests(unittest.TestCase):
    def test_waf_stop_does_not_need_fabricated_requests(self):
        r=coverage.completion_contract({'category':'WATCH_XSS'},{'observed_behavior':'challenge','test_coverage':'baseline only','stop_reason':'cf-mitigated','confidence':.99},{'files':1},'BLOCKED_WAF')
        self.assertTrue(r['complete']);self.assertNotIn('test_request',r['required'])
    def test_unsent_does_not_need_fake_evidence(self):
        r=coverage.completion_contract({}, {'observed_behavior':'not sent','test_coverage':'none','stop_reason':'scope unavailable','confidence':1},{'files':0},'NOT_SENT')
        self.assertTrue(r['complete'])
    def test_http_completion_requires_real_evidence(self):
        details={k:'x' for k in coverage.RESULT_FIELDS};details['conclusion']='TESTED_NEGATIVE'
        self.assertIn('http_evidence_reference',coverage.completion_contract({'category':'WATCH_XSS'},details,{},'TESTED_NEGATIVE')['missing'])
    def test_non_http_requires_output(self):
        details={'observed_behavior':'ranked','test_coverage':'watch reads','confidence':.8}
        r=coverage.completion_contract({'category':'WATCH_PRIORITIZER'},details,{},'INCONCLUSIVE')
        self.assertIn('output_reference',r['missing'])
    def test_enrichment_not_exempt_from_evidence(self):
        r=coverage.completion_contract({'category':'WATCH_ENRICHMENT'}, {},{},'DISCOVERY_COMPLETE')
        self.assertIn('http_evidence_reference',r['missing'])
    def test_invalid_completion_is_held_for_review(self):
        fake=mock.Mock();fake.find_one.return_value={'category':'WATCH_ENRICHMENT'}
        fake.find_one_and_update.side_effect=lambda query,update,**kw: {'task_id':'t','category':'WATCH_ENRICHMENT',**update['$set']}
        with mock.patch.object(db,'tasks',return_value=fake),mock.patch.object(db,'event'):
            r=tasks.complete('t',status='completed',summary='observed',details={'observed_behavior':'HTTP 200'})
        self.assertEqual(r['status'],'needs_review')
        self.assertFalse(r['result']['result_contract']['complete'])


class SchedulingTests(unittest.TestCase):
    def test_unenrichable_noise_does_not_stay_in_ready_queue(self):
        fake=mock.Mock()
        task={'task_id':'noise','category':'WATCH_XSS','program_name':'p','asset':'h','endpoint':'/noise',
              'quality_gate_passed':False,'quality_gate':{'action':'enrichment','missing':['endpoint_not_verified']}}
        fake.find.return_value.sort.return_value.limit.return_value=[task]
        with mock.patch.object(db,'tasks',return_value=fake),mock.patch.object(db,'event'), \
                mock.patch.object(coverage,'host_blocked',return_value=None), \
                mock.patch.object(tasks,'_running_counts',return_value=(0,{},{},0)), \
                mock.patch.object(intel,'ensure_task_intel',return_value=task), \
                mock.patch.object(intel,'ensure_enrichment_task',return_value=None), \
                mock.patch.object(intel,'_noise_path',return_value=True), \
                mock.patch.object(auth,'host_in_program_scope',return_value=True):
            self.assertEqual(tasks._dispatch_plan_locked(limit=2),[])
        self.assertTrue(any(call.args[1].get('$set',{}).get('status')=='needs_review' for call in fake.update_one.call_args_list))
    def test_research_report_does_not_become_hunt_target(self):
        fake=mock.Mock()
        fake.find.return_value.sort.return_value.limit.return_value=[{'program':'dell','host':'account.dell.com','endpoint':'/opt/watch/reports/waf.md','category':'WATCH_XSS'}]
        with mock.patch.object(db,'research',return_value=fake):
            self.assertEqual(scoring._research_candidates('dell',None,{'paths':set(),'hosts':{}}),[])
    def test_waf_coverage_has_host_cooldown(self):
        fake=mock.Mock()
        with mock.patch.object(db,'coverage',return_value=fake):
            coverage.record({'program_name':'dell','asset':'blocked.dell.com','endpoint':'/a','category':'WATCH_XSS'},tested=False,outcome='waf_block')
        self.assertEqual(fake.update_one.call_count,2)
        self.assertEqual(fake.update_one.call_args.args[1]['$set']['path'],'*')
    def test_retry_after_longer_than_hour_is_respected(self):
        fake=mock.Mock()
        with mock.patch.object(db,'coverage',return_value=fake):
            coverage.record({'asset':'x'},tested=False,outcome='rate_limited',retry_after_seconds=7200)
        data=fake.update_one.call_args.args[1]['$set']
        self.assertEqual((data['until']-data['at']).total_seconds(),7200)

if __name__=='__main__': unittest.main()
