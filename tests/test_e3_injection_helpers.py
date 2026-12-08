import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _e3_injection_trust import artifact_ok, shared_edges


def event(t, typ, subject, exec_name, path):
    return [t, typ, subject, exec_name, 0, None, path, 'host', 0]


class InjectionHelperTests(unittest.TestCase):
    def test_generic_names_are_rejected(self):
        self.assertFalse(artifact_ok('null'))
        self.assertFalse(artifact_ok('<unknown>'))
        self.assertFalse(artifact_ok('.31.2979c'))
        self.assertFalse(artifact_ok('tmp.RShE15'))

    def test_report_artifacts_are_accepted(self):
        self.assertTrue(artifact_ok('memhelp.so'))
        self.assertTrue(artifact_ok('XIM'))
        self.assertTrue(artifact_ok('eWq10bVcx'))

    def test_shared_edge_requires_attack_like_both_sides(self):
        rows = [event(1, 'EVENT_WRITE', 'A', 'pEja72mA', 'memhelp.so'),
                event(2, 'EVENT_OPEN', 'B', 'sshd', '/tmp/memhelp.so')]
        base = {'A': {'exec': 'pEja72mA', 'score': 14.5,
                      'reasons': ['new_exec', 'external_destination']},
                'B': {'exec': 'sshd', 'score': 6.0,
                      'reasons': ['external_destination']}}
        edges = shared_edges(rows, base, set())
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]['artifact'], 'memhelp.so')
        self.assertEqual(edges[0]['writer'], 'A')
        self.assertEqual(edges[0]['opener'], 'B')

    def test_benign_service_sharing_is_rejected(self):
        rows = [event(1, 'EVENT_WRITE', 'A', 'local', 'irene'),
                event(2, 'EVENT_OPEN', 'B', 'local', 'irene')]
        base = {'A': {'exec': 'local', 'score': 10.0, 'reasons': []},
                'B': {'exec': 'local', 'score': 10.0, 'reasons': []}}
        self.assertEqual(shared_edges(rows, base, set()), [])


if __name__ == '__main__':
    unittest.main()
