import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'ann', ROOT / 'annotation' / 'round527_llm_step_annotator.py')
ann = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ann)


def sample(anchor=False):
    return {'step': {'id': 'S1', 'pid': 42, 'start': 100, 'end': 110},
            'candidate': {'flow_id': 'F1', 'src': '10.0.0.1', 'sport': 1,
                          'dst': '8.8.8.8', 'dport': 53, 'proto': 'udp',
                          'ts': 105, 'auditd_pid': 42 if anchor else None,
                          'zeek_uid': 'C1' if anchor else None,
                          'time_delta': 0.2 if anchor else None},
            'context': {'phase': 'recon'}}


def vote(label='supports_step', field='auditd_pid'):
    return json.dumps({'flow_id': 'F1', 'decision': label,
                       'evidence_fields': [field], 'confidence': 0.9})


class StepAnnotatorTests(unittest.TestCase):
    def test_anchor_skips_llm(self):
        calls = []
        out = ann.annotate(sample(True), lambda p: calls.append(p) or vote())
        self.assertEqual(out['label'], 'identified')
        self.assertEqual(out['method'], 'anchor')
        self.assertEqual(calls, [])

    def test_majority_supports(self):
        out = ann.annotate(sample(), lambda p: vote())
        self.assertEqual(out['label'], 'supports_step')
        self.assertEqual(out['method'], 'majority')
        self.assertEqual(len(out['votes']), 3)

    def test_invalid_field_rejected(self):
        out = ann.annotate(sample(), lambda p: vote(field='invented_field'))
        self.assertEqual(out['label'], 'unknown')
        self.assertTrue(all('invented' in e for e in out['errors']))

    def test_dict_evidence_fields_accepted(self):
        raw = json.dumps({'flow_id': 'F1', 'decision': 'supports_step',
                          'evidence_fields': {'auditd_pid': 42,
                                              'dport': 53},
                          'confidence': 0.8})
        out = ann.annotate(sample(), lambda p: raw)
        self.assertEqual(out['label'], 'supports_step')
        self.assertTrue(out['votes'])

    def test_dict_invented_field_rejected(self):
        raw = json.dumps({'flow_id': 'F1', 'decision': 'supports_step',
                          'evidence_fields': {'invented_field': 1},
                          'confidence': 0.8})
        out = ann.annotate(sample(), lambda p: raw)
        self.assertEqual(out['label'], 'unknown')

    def test_disagreement_unknown(self):
        votes = [vote('supports_step'), vote('not_support'), vote('unknown')]
        it = iter(votes)
        out = ann.annotate(sample(), lambda p: next(it))
        self.assertEqual(out['label'], 'unknown')


if __name__ == '__main__':
    unittest.main()
