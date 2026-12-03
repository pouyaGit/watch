import unittest
from unittest import mock
from bughunt import resource_guard,scoring,capacity,db

class ResourceGuardTests(unittest.TestCase):
    def test_normal_allows_two(self):self.assertEqual(resource_guard.dispatch_ceiling({'mem_available_kib':6000000}),2)
    def test_low_available_throttles(self):self.assertEqual(resource_guard.dispatch_ceiling({'mem_available_kib':1200000}),1)
    def test_pressure_stops_new_dispatch(self):self.assertEqual(resource_guard.dispatch_ceiling({'memory_psi_full_avg10':6}),0)
    def test_renderer_growth_throttles_before_oom(self):self.assertEqual(resource_guard.dispatch_ceiling({'renderers':[{'rss_kib':3500000}]}),1)
    def test_renderer_danger_stops_dispatch(self):self.assertEqual(resource_guard.dispatch_ceiling({'renderers':[{'rss_kib':4500000}]}),0)
    def test_cgroup_growth_throttles(self):self.assertEqual(resource_guard.dispatch_ceiling({'openbot_memory_current':5*1024**3}),1)
    def test_cgroup_danger_stops_dispatch(self):self.assertEqual(resource_guard.dispatch_ceiling({'openbot_memory_current':6*1024**3}),0)
    def test_pool_predicate_counts_observed_inputs_and_object_paths(self):
        q=scoring.endpoint_pool_query('dell')
        self.assertEqual(q['program_name'],'dell')
        self.assertIn('params_from_crawl',q['$or'][0])
        self.assertIn('path',q['$or'][1])
    def test_offset_wraps_using_filtered_count(self):
        collection=mock.Mock();collection.count_documents.return_value=575
        with mock.patch.object(db,'get_state',side_effect=lambda key,*args:26676 if key.startswith('scan_offset:') else False), \
             mock.patch.object(db,'set_state'),mock.patch.object(db,'acquire_lock',return_value='lock'), \
             mock.patch.object(db,'release_lock'),mock.patch.object(db,'program_names',return_value=['digicert']), \
             mock.patch.object(db,'watch',return_value={'endpoints':collection}), \
             mock.patch.object(capacity,'_ready_count',return_value=0), \
             mock.patch.object(capacity,'usage',return_value={'tasks':0}), \
             mock.patch.object(capacity.openbot,'memory_level',return_value='ok'), \
             mock.patch.object(capacity.openbot,'live_agents',return_value=[]), \
             mock.patch.object(capacity.openbot,'resolve',return_value=None), \
             mock.patch.object(scoring,'prioritise',return_value={'ranked':[]}) as rank:
            result=capacity.replenish(programs_list=['digicert'],dry_run=True)
        collection.count_documents.assert_called_once_with(scoring.endpoint_pool_query('digicert'))
        self.assertEqual(result['scan_offsets']['digicert'],0)
        self.assertEqual(rank.call_args.kwargs['scan_offset'],0)
