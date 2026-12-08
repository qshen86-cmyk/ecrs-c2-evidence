import itertools
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from matching_certificates import classify_matching, validate_witness
from run_recordization_relation_model import allowed, ranking_baseline
from verify_relation_certificates import cycle_states


class MatchingCertificateTests(unittest.TestCase):
    def test_exact_states_against_exhaustive_worlds(self):
        rng = random.Random(31)
        for n in range(1, 6):
            for _ in range(15):
                candidates = [{j for j in range(n) if rng.random() < 0.6} for i in range(n)]
                worlds = [p for p in itertools.permutations(range(n))
                          if all(p[i] in candidates[i] for i in range(n))]
                result = classify_matching(candidates, n)
                if not worlds:
                    self.assertEqual(result['status'], 'INCONSISTENT_CONSTRAINTS')
                    continue
                self.assertEqual(cycle_states(candidates, result['reference_matching']),
                                 {(r['left'], r['right']): r['state'] for r in result['relations']})
                for row in result['relations']:
                    i, j = row['left'], row['right']
                    yes = any(w[i] == j for w in worlds)
                    no = any(w[i] != j for w in worlds)
                    self.assertEqual(row['state'], 'AMBIGUOUS' if yes and no else
                                     'ENTAILED' if yes else 'REFUTED')
                    if yes:
                        self.assertTrue(validate_witness(row['witness_present'], candidates, n, True, (i, j), True))
                    if no:
                        self.assertTrue(validate_witness(row['witness_absent'], candidates, n, True, (i, j), False))

    def test_missing_counterpart_changes_unique_edge_to_ambiguous(self):
        result = classify_matching([{0}], 1, closed_world=False)
        row = result['relations'][0]
        self.assertEqual(row['state'], 'AMBIGUOUS')
        self.assertTrue(validate_witness(row['witness_absent'], [{0}], 1, False, (0, 0), False))

    def test_hall_constraint_can_refute_locally_allowed_edge(self):
        result = classify_matching([{0}, {0, 1}], 2)
        row = next(r for r in result['relations'] if (r['left'], r['right']) == (1, 0))
        self.assertEqual(row['state'], 'REFUTED')

    def test_order_ties_ignore_input_identity_order(self):
        left = [{'reference_task': key, 'agent': 'p', 'time_ns': 10, 'ordinal': 1, 'array_index': i}
                for i, key in enumerate(('x', 'y', 'z'))]
        right = [{**row, 'time_ns': 20 + i} for i, row in enumerate(left)]
        first = ranking_baseline(left, right, False)
        second = ranking_baseline(list(reversed(left)), list(reversed(right)), False)
        self.assertEqual(first, second)
        self.assertAlmostEqual(first['expected_correct_links_uniform_independent_ties'], 1)
        self.assertEqual(ranking_baseline(left, right, True)['expected_correct_links_uniform_independent_ties'], 3)

    def test_flow_coarsening_can_remove_identification_without_making_wrong_edge_certain(self):
        short = classify_matching([{0}, {1}], 2)
        coarse = classify_matching([{0, 1}, {0, 1}], 2)
        self.assertEqual(sum(r['state'] == 'ENTAILED' for r in short['relations']), 2)
        self.assertTrue(all(r['state'] == 'AMBIGUOUS' for r in coarse['relations']))

    def test_candidate_time_view_does_not_read_uuid(self):
        a = {'agent': 'p', 'time_ns': 100, 'task_id': 'a'}
        b = {'agent': 'p', 'time_ns': 200, 'task_id': 'b'}
        self.assertTrue(allowed(a, b, 'event_time'))
        self.assertFalse(allowed(a, b, 'task_uuid'))


if __name__ == '__main__':
    unittest.main()
