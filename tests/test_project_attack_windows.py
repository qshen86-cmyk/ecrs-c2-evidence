import csv
import gzip
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from project_attack_windows import run


class AttackWindowProjectionTests(unittest.TestCase):
    def test_emits_temporal_candidates_without_attack_labels_on_flow_nodes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            views, output = root / 'views', root / 'out'
            views.mkdir()
            with (root / 'annotations.csv').open('w', newline='') as handle:
                writer = csv.writer(handle)
                writer.writerow(['Time of Attack', 'Tactic Name', 'Technique Name', 'PID', 'readable_time'])
                writer.writerow([100, 'collection', 'read files', 5, 't'])
            with gzip.open(views / 'packet_membership.csv.gz', 'wt', newline='') as handle:
                writer = csv.writer(handle)
                writer.writerow(['packet_ordinal', 'timestamp_ns', 'short_flow_id', 'medium_flow_id', 'long_flow_id'])
                writer.writerow([1, 99_000_000_000, 1, 1, 1])
                writer.writerow([2, 101_000_000_000, 2, 1, 1])
                writer.writerow([3, 102_000_000_000, 3, 2, 2])
            for profile, ids in [('short', [1, 2, 3]), ('medium', [1, 2]), ('long', [1, 2])]:
                with (views / f'flows_{profile}.csv').open('w', newline='') as handle:
                    writer = csv.writer(handle)
                    writer.writerow(['flow_id', 'start_ns', 'end_ns', 'endpoint_a', 'port_a', 'endpoint_b', 'port_b', 'protocol'])
                    for ident in ids:
                        writer.writerow([ident, 99_000_000_000, 102_000_000_000, 'a', 1, 'b', 2, 6])
            run(root / 'annotations.csv', views, output)
            with (output / 'attack_time_coverage.csv').open(newline='') as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(rows[0]['packet_observations_in_window'], '2')
            self.assertEqual(rows[0]['short_candidate_flow_records'], '2')
            with gzip.open(output / 'attack_time_flow_candidates.csv.gz', 'rt', newline='') as handle:
                candidates = list(csv.DictReader(handle))
            self.assertTrue(candidates)
            self.assertEqual({r['identifiability_state'] for r in candidates}, {'AMBIGUOUS_ATTACK_RELEVANCE'})
            self.assertTrue(all(r['relation_type'] == 'TEMPORAL_COINCIDENCE_CANDIDATE' for r in candidates))


if __name__ == '__main__':
    unittest.main()
