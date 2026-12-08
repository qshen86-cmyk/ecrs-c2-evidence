import unittest
from causal_observation_counterexample import observe, export_idle, witness


class CausalObservationTests(unittest.TestCase):
    def test_equal_observation_opposite_intervention_answers(self):
        result = witness()
        self.assertTrue(result['observations_equal'])
        self.assertEqual(result['causal_query_answers'],dict(copy_read_value=True,read_then_constant=False))

    def test_other_file_values_change_only_copy_output(self):
        for content in (b'WXYZ',b'1234',b'0000'):
            self.assertEqual(observe('copy_read_value',content)['host_events'][1]['value_hex'],content.hex())
            self.assertEqual(observe('read_then_constant',content)['host_events'][1]['value_hex'],b'ABCD'.hex())

    def test_export_partition_changes_without_world_discrimination(self):
        packets = observe('copy_read_value')['packet_observations']
        self.assertEqual([r['ordinals'] for r in export_idle(packets,5)],[[0,1],[2,3]])
        self.assertEqual([r['ordinals'] for r in export_idle(packets,60)],[[0,1,2,3]])
        self.assertTrue(witness()['each_exporter_has_equal_outputs_across_worlds'])


if __name__ == '__main__':
    unittest.main()
