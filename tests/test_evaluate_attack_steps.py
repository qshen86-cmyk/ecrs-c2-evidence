import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from evaluate_attack_steps import run


class AttackStepEvaluationTests(unittest.TestCase):
    def test_pid_candidates_and_monotone_dependency_witness_are_kept_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            annotations, provenance, output = root / 'attack.csv', root / 'prov.csv', root / 'out'
            with annotations.open('w', newline='') as handle:
                writer = csv.writer(handle)
                writer.writerow(['Time of Attack', 'Tactic Name', 'Technique Name', 'PID', 'readable_time'])
                writer.writerow([100, 'a', 'x', 1, 't1'])
                writer.writerow([102, 'b', 'y', 2, 't2'])
            fields = ['id', 'type', 'from', 'to', 'pid', 'time', 'seen time', 'start time', 'label', 'subLabel']
            with provenance.open('w', newline='') as handle:
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                writer.writerow({'id': 'p1', 'type': 'Process', 'pid': '1.0', 'start time': 100})
                writer.writerow({'id': 'p2', 'type': 'Process', 'pid': '2.0', 'start time': 102})
                writer.writerow({'type': 'WasGeneratedBy', 'from': 'p1', 'to': 'p2', 'time': 101})
            run(annotations, provenance, output)
            result = json.loads((output / 'attack_step_evaluation.json').read_text())
            paths = json.loads((output / 'adjacent_step_dependency_paths.json').read_text())
            self.assertEqual(result['step_count'], 2)
            self.assertEqual(result['attack_transition_edges_created'], 0)
            self.assertEqual(result['source_dependency_path_witnesses'], 1)
            self.assertEqual(paths[0]['state'], 'SOURCE_DEPENDENCY_PATH_WITNESS')
            self.assertEqual(paths[0]['attack_causality'], 'NOT_ESTABLISHED_FROM_LOGGED_DEPENDENCY_ALONE')


if __name__ == '__main__':
    unittest.main()
