import unittest

from analyze_observation_tiers import collision_summary, rank_linkage


class ObservationTierTests(unittest.TestCase):
    def test_duplicate_flow_signatures_form_ambiguity_classes(self):
        rows = [{'signature': ('a',)}, {'signature': ('a',)}, {'signature': ('b',)}]
        result = collision_summary(rows, lambda row: row['signature'])
        self.assertEqual(result['unique_signatures'], 2)
        self.assertEqual(result['events_in_non_singleton_classes'], 2)
        self.assertEqual(result['equivalence_class_size_counts'], {'1': 1, '2': 1})

    def test_rank_baseline_counts_displacement_not_identity_proof(self):
        tasks = []
        for key, dispatch, result in (('a', 1, 1), ('b', 2, 3), ('c', 3, 2)):
            tasks.append({
                'node_id': 'task:' + key, 'paw': 'agent',
                'dispatches': [{'time_ns': dispatch, 'supporting_packet_ordinals': [dispatch]}],
                'results': [{'time_ns': result, 'supporting_packet_ordinals': [result + 10]}],
            })
        summary = rank_linkage(tasks)
        self.assertEqual(summary['same_rank_links'], 1)
        self.assertEqual(summary['tasks'], 3)
        self.assertEqual(summary['per_agent'][0]['order_inversions'], 1)
        self.assertEqual(summary['per_agent'][0]['result_candidates_satisfying_dispatch_before_result']['minimum'], 1)


if __name__ == '__main__':
    unittest.main()
