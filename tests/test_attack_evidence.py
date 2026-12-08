import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from build_attack_step_evidence import copy_member_candidate
from build_attack_evidence_browser import browser_values
from verify_attack_step_evidence import check_graph


class AttackEvidenceTests(unittest.TestCase):
    def test_seven_milliseconds_later_is_not_same_second(self):
        m = {'name': '/tmp/.s/README.ssh', 'mtime': 1701542215}
        r, = copy_member_candidate('cp /src/README.ssh /tmp/.s', [m], [1701542214993000000])
        self.assertEqual(r['member_mtime_minus_source_exec_ns'], [7000000])
        self.assertFalse(r['source_exec_in_member_mtime_second'])
        self.assertFalse(r['writer_identity_verified'])

    def test_member_second_interval_is_half_open(self):
        m = {'name': '/dst/a', 'mtime': 1700000000}
        base = 1700000000000000000
        for t, agrees in [(base - 1, False), (base, True), (base + 999999999, True), (base + 10**9, False)]:
            r, = copy_member_candidate('cp /src/a /dst', [m], [t])
            self.assertEqual(r['source_exec_in_member_mtime_second'], agrees)

    def test_compound_command_is_not_inferred_as_simple_copy(self):
        self.assertEqual(copy_member_candidate('cp /src/a /dst && curl something', [], []), [])
        self.assertEqual(copy_member_candidate('cp -r /src/a /dst', [], []), [])

    def test_basename_alone_does_not_match_member(self):
        self.assertEqual(copy_member_candidate('cp /src/a /other', [{'name': '/dst/a', 'mtime': 1}], []), [])

    def test_browser_preserves_nanoseconds_and_booleans(self):
        value = {'time_ns': [1701542214993000000], 'flag': False, 'delta': 7000000}
        self.assertEqual(browser_values(value), {'time_ns': ['1701542214993000000'], 'flag': False, 'delta': 7000000})

    def test_graph_rejects_dangling_duplicate_wrong_layer_and_causal_upgrade(self):
        g = {'nodes': [{'id': 's', 'layer': 'annotated_attack_step'}, {'id': 't', 'layer': 'control_task_assertion'}],
             'edges': [{'source': 's', 'target': 't', 'relation': 'CANDIDATE_STEP_TASK_CORRESPONDENCE', 'attack_causal': False}]}
        check_graph(g)
        for mode in ('dangling', 'duplicate', 'wrong_layer', 'causal'):
            bad = copy.deepcopy(g)
            if mode == 'dangling': bad['edges'][0]['target'] = 'missing'
            if mode == 'duplicate': bad['edges'].append(copy.deepcopy(bad['edges'][0]))
            if mode == 'wrong_layer': bad['nodes'][1]['layer'] = 'protocol_event'
            if mode == 'causal': bad['edges'][0]['attack_causal'] = True
            with self.assertRaises(AssertionError): check_graph(bad)


if __name__ == '__main__':
    unittest.main()
