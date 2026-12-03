"""Isolated scheduler regressions; no database, target traffic or live agents."""
import unittest
from collections import Counter
from datetime import datetime, timezone
from unittest import mock
import tempfile
from pathlib import Path
from bson import ObjectId
from bughunt import scoring, intel, tick, db, hypotheses, testmode, tasks


class ObservedInputTests(unittest.TestCase):
    def test_observer_cooldown_override_requires_exact_recent_intel(self):
        collection = mock.Mock()
        collection.find_one.return_value = {
            'observation_level': 'http_verified', 'endpoint_valid': True,
            'waf_blocked': False, 'observed_status': 200,
            'last_observed': datetime.now(timezone.utc),
        }
        with mock.patch.object(intel.db, 'target_intel', return_value=collection):
            self.assertTrue(intel.verified_path_survives_host_cooldown(
                'fixture', 'www.example.test',
                'https://www.example.test/search'))
        collection.find_one.return_value['observed_status'] = 403
        with mock.patch.object(intel.db, 'target_intel', return_value=collection):
            self.assertFalse(intel.verified_path_survives_host_cooldown(
                'fixture', 'www.example.test',
                'https://www.example.test/search'))

    def test_dispatch_preserves_fresh_verified_path_under_host_block(self):
        self.assertTrue(tasks._verified_target_survives_host_cooldown({
            'target_intel': {
                'observation_level': 'http_verified', 'endpoint_valid': True,
                'waf_blocked': False, 'observed_status': 200,
                'last_observed': db.utcnow(),
            }}))
        self.assertFalse(tasks._verified_target_survives_host_cooldown({
            'target_intel': {
                'observation_level': 'http_verified', 'endpoint_valid': True,
                'waf_blocked': True, 'observed_status': 200,
                'last_observed': db.utcnow(),
            }}))

    def test_verified_path_survives_unrelated_host_cooldown(self):
        ep = {
            'subdomain': 'www.example.test', 'path': '/search',
            'example_url': 'https://www.example.test/search?q=watch',
            'params_from_crawl': ['q'], 'hit_count': 4,
        }
        behavior = {
            'observation_level': 'http_verified', 'endpoint_valid': True,
            'waf_blocked': False, 'observed_status': 200, 'final_status': 200,
            'last_observed': db.utcnow(), 'known_functionality': 'Search',
            'observed_parameters': [],
        }
        funnel = Counter()
        rows = scoring._endpoint_items(
            ep, program='fixture', info={'title': 'Search'}, changes={},
            covered={'hosts': {'www.example.test': {'outcome': 'waf_block'}},
                     'paths': set()}, seen_keys=set(), roles={'WATCH_XSS'},
            session_ready=False, auth_account='', auth_origin='',
            learning_snapshot={}, min_priority=10, existing_keys=set(),
            existing_paths=set(), prior_tasks={}, behavior={
                ('www.example.test', '/search'): behavior}, funnel=funnel)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]['quality_gate']['ok'])
        self.assertEqual(funnel['host_cooldown_path_verified'], 1)

    def test_unverified_path_remains_under_host_cooldown(self):
        ep = {
            'subdomain': 'www.example.test', 'path': '/search',
            'example_url': 'https://www.example.test/search?q=watch',
            'params_from_crawl': ['q'], 'hit_count': 4,
        }
        rows = scoring._endpoint_items(
            ep, program='fixture', info={}, changes={},
            covered={'hosts': {'www.example.test': {'outcome': 'waf_block'}},
                     'paths': set()}, seen_keys=set(), roles={'WATCH_XSS'},
            session_ready=False, auth_account='', auth_origin='',
            learning_snapshot={}, min_priority=10, existing_keys=set(),
            existing_paths=set(), prior_tasks={}, behavior={}, funnel=Counter())
        self.assertEqual(rows, [])

    def test_real_crawled_search_q_reaches_xss_scoring(self):
        ep={'path':'/search', 'params_from_crawl':['q'], 'params':['q']}
        params,body=scoring._usable_params(ep)
        self.assertEqual(params,['q'])
        self.assertEqual(scoring.score_endpoint(ep,[],{},params=params,body_params=body)['category'],'WATCH_XSS')
        self.assertTrue(intel._param_ok('q'))
        self.assertTrue(intel._param_ok('id'))

    def test_short_noise_and_guessed_q_stay_filtered(self):
        for name in ['1','x','ab','_ga']:
            self.assertFalse(scoring._param_ok(name))
            self.assertFalse(intel._param_ok(name))
        self.assertEqual(scoring._usable_params({'params_from_crawl':[], 'params':['q'],'params_from_x8':['q']}),([],[]))

    def test_q_does_not_bypass_existence_or_auth_gate(self):
        record=intel.build_record(program='fixture',host='app.fixture.test',
            discovery_source='watch.endpoints',
            endpoint='https://app.fixture.test/search?q=a',observed_parameters=['q'],
            url_kind='observed',http_verified=False,confidence_score=0.4)
        item={'category':'WATCH_XSS','vulnerability_hypothesis':'reflection',
              'baseline_plan':'read','validation_criteria':'literal marker'}
        gate=intel.quality_gate(record,item)
        self.assertFalse(gate['ok']);self.assertIn('endpoint_not_verified',gate['missing'])

    def test_funnel_keeps_auth_dependency_visible_without_a_hunt(self):
        funnel=Counter()
        item={'subdomain':'app.fixture.test','path':'/api/item/1234','params_from_crawl':['id']}
        rows=scoring._endpoint_items(item,program='fixture',info={},changes={},
            covered={'hosts':{},'paths':set()},seen_keys=set(),roles={'WATCH_IDOR_BAC'},
            session_ready=False,auth_account='',auth_origin='',learning_snapshot={},min_priority=10,funnel=funnel)
        # An auth-dependent surface may still enter read-only enrichment, but
        # it must never become a hunt without the required session.
        self.assertTrue(all(not (row.get('quality_gate') or {}).get('ok')
                            for row in rows))
        self.assertGreater(funnel['quality:auth_context_missing'],0)

    def test_auth_ready_candidate_is_deferred_without_creating_a_hunt(self):
        deferred=[];trace=[];funnel=Counter()
        ep={'subdomain':'shop.fixture.test','path':'/checkout/1234',
            'example_url':'https://shop.fixture.test/checkout/1234?amount=10',
            'params_from_crawl':['amount'],'methods':['POST'],'hit_count':3}
        behavior={'observation_level':'http_verified','endpoint_valid':True,
            'waf_blocked':False,'observed_status':200,'final_status':200,
            'last_observed':db.utcnow(),'known_functionality':'checkout workflow',
            'observed_parameters':['amount']}
        rows=scoring._endpoint_items(ep,program='fixture',info={},changes={},
            covered={'hosts':{},'paths':set(),'path_rows':{}},seen_keys=set(),
            roles={'WATCH_BUSINESS_LOGIC'},session_ready=False,auth_account='',
            auth_origin='',learning_snapshot={},min_priority=10,existing_keys=set(),
            existing_paths=set(),prior_tasks={},behavior={('shop.fixture.test','/checkout/{id}'):
                behavior},funnel=funnel,deferred_candidates=deferred,
            decision_trace=trace)
        self.assertEqual(rows,[])
        self.assertEqual(len(deferred),1)
        self.assertEqual(deferred[0]['quality_gate']['action'],'defer_auth')
        self.assertEqual(trace[0]['decision'],'deferred_auth')
        self.assertEqual(funnel['auth_deferred_persisted'],1)

    def test_observed_search_value_survives_canonical_path_redirect(self):
        self.assertTrue(intel.observed_search_redirect('https://app.test/koa/search?q=training%20Credits',
            'https://app.test/en-us/search/training%20Credits',200,'text/html','Dell Search'))

    def test_unrelated_redirect_or_template_is_not_a_verified_search(self):
        for source,destination,status,title in [
            ('https://app.test/search?q=training','https://app.test/system/probes/health',200,'Health'),
            ('https://app.test/search?q=training','https://other.test/search/training',200,'Search'),
            ('https://app.test/search?q={search_term_string}','https://app.test/search/%7Bsearch_term_string%7D',200,'Search'),
            ('https://app.test/search?q=training','https://app.test/search/training',403,'Search'),
            ('https://app.test/search?q=training','https://app.test/search/different',200,'Search')]:
            self.assertFalse(intel.observed_search_redirect(source,destination,status,'text/html',title))


class ResearchFeedTests(unittest.TestCase):
    def test_real_research_is_not_a_local_fixture_or_waf_repeat(self):
        collection=mock.Mock();collection.find_one.return_value=None
        with mock.patch.object(db,'get_state',return_value=False), mock.patch.object(db,'tasks',return_value=collection), \
             mock.patch.object(db,'program_names',return_value=['digicert']), \
             mock.patch.object(tick.tasks,'create',return_value=({'task_id':'T-unit','status':'queued'},True)) as create:
            self.assertEqual(tick.ensure_research_task()['task_id'],'T-unit')
        kwargs=create.call_args.kwargs
        self.assertFalse(testmode.is_test_target(kwargs['asset'],program=kwargs['program']))
        self.assertEqual(kwargs['max_requests'],0)
        self.assertIn('Do not repeat WAF',kwargs['brief'])
        self.assertIn('what is new',kwargs['brief'])
        for call in collection.find_one.call_args_list:
            self.assertEqual(call.args[0]['test_mode'],{'$ne':True})


class CandidateIdentityAndDedupTests(unittest.TestCase):
    def test_candidate_id_ignores_query_values_but_tracks_observed_input(self):
        base={'program_name':'fixture','subdomain':'app.fixture.test',
              'normalized_path':'/fetch','category':'WATCH_SSRF','params':['url']}
        first={**base,'endpoint':'https://app.fixture.test/fetch?url=a'}
        second={**base,'endpoint':'https://app.fixture.test/fetch?url=b'}
        other={**base,'endpoint':'https://app.fixture.test/fetch?redirect=b',
               'params':['redirect']}
        self.assertEqual(hypotheses.candidate_id(first),hypotheses.candidate_id(second))
        self.assertNotEqual(hypotheses.candidate_id(first),hypotheses.candidate_id(other))

    def test_execution_dedup_does_not_claim_incomplete_review_is_coverage(self):
        item={'program_name':'fixture','subdomain':'app.fixture.test',
              'normalized_path':'/search','endpoint':'https://app.fixture.test/search?q=a',
              'category':'WATCH_XSS','params':['q']}
        decision=scoring.execution_dedup_decision([
            {'task_id':'T-review','status':'needs_review','tested':False,
             'evidence_fingerprint':'old'}],item)
        self.assertTrue(decision['blocked_automatic'])
        self.assertEqual(decision['reason'],'needs_review_manual')
        self.assertEqual(decision['tested_task_ids'],[])
        self.assertEqual(decision['re_evaluation'],'manual_review_required')


class UrlCursorTests(unittest.TestCase):
    def test_bounded_keyset_walk_advances_and_preserves_scope(self):
        previous=ObjectId();last=ObjectId()
        rows=[{'_id':last,'subdomain':'out.unit.test','path':'/search','url':'https://out.unit.test/search?q=a','params':['q']}]
        cursor=mock.MagicMock();cursor.sort.return_value=cursor;cursor.hint.return_value=cursor;cursor.limit.return_value=rows
        coll=mock.Mock();coll.find.return_value=cursor
        with mock.patch.object(db,'watch',return_value={'urls':coll}),mock.patch.object(db,'get_state',return_value=str(previous)),mock.patch.object(db,'set_state') as save,mock.patch.object(scoring.auth,'host_in_program_scope',return_value=False):
            self.assertEqual(scoring._url_candidates('fixture',advance_cursor=True),[])
        self.assertEqual(coll.find.call_args.args[0]['_id'],{'$lt':previous})
        cursor.hint.assert_called_once_with('_id_')
        save.assert_any_call('url_scan_cursor:fixture',str(last))
        self.assertEqual(save.call_args.args[1]['rows_examined'],1)

    def test_read_only_prioritizer_does_not_move_cursor(self):
        cursor=mock.MagicMock();cursor.sort.return_value=cursor;cursor.hint.return_value=cursor;cursor.limit.return_value=[]
        coll=mock.Mock();coll.find.return_value=cursor
        with mock.patch.object(db,'watch',return_value={'urls':coll}),mock.patch.object(db,'get_state') as read,mock.patch.object(db,'set_state') as save:
            self.assertEqual(scoring._url_candidates('fixture'),[])
        read.assert_not_called();save.assert_not_called()


class PersistedOutcomeTests(unittest.TestCase):
    def outcome(self, evidence):
        collection=mock.Mock()
        collection.find_one.return_value={'task_id':'T-unit','category':'WATCH_XSS',
            'asset':'app.unit.test','created_by':'scheduler','test_mode':False}
        collection.find_one_and_update.return_value=None
        details={k:'observed fixture data' for k in ['baseline_request','test_request','actual_response',
            'expected_behavior','observed_behavior','test_coverage']}
        details.update(conclusion='TESTED_NEGATIVE',confidence=0.8)
        with mock.patch.object(db,'tasks',return_value=collection):
            tasks.complete('T-unit',status='completed',summary='No reflection',evidence=evidence,details=details)
        return collection.find_one_and_update.call_args.args[1]['$set']

    def test_valid_result_persists_its_conclusion_as_outcome(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'http.txt';p.write_text('GET https://app.unit.test/search?q=MARKER\nHTTP 200\nmarker absent\n')
            stored=self.outcome([str(p)])
        self.assertEqual(stored['status'],'completed')
        self.assertEqual(stored['validation_outcome'],'TESTED_NEGATIVE')
        self.assertEqual(stored['result']['validation_outcome'],'TESTED_NEGATIVE')

    def test_no_evidence_keeps_completion_held_and_untested(self):
        stored=self.outcome([])
        self.assertEqual(stored['status'],'needs_review')
        self.assertEqual(stored['validation_outcome'],'UNTESTED')
