import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'annotation'))

from calibration_policy import CalibrationPolicy
from warmup_admissibility import admissibility


class WarmupAdmissibilityTests(unittest.TestCase):
    def test_nominal_rate_is_admissible(self):
        scores = [0.99] * 5 + [0.1] * 95
        got = admissibility(scores)
        self.assertEqual(got['verdict'], 'admissible')
        self.assertEqual(got['observed'], 0.05)

    def test_contaminated_warmup_is_rejected(self):
        scores = [0.99] * 15 + [0.1] * 85
        got = admissibility(scores)
        self.assertEqual(got['verdict'], 'not_admissible')
        self.assertEqual(got['ratio'], 3.0)

    def test_empty_or_no_prior_is_undetermined(self):
        self.assertEqual(admissibility([])['verdict'], 'undetermined')
        self.assertEqual(
            admissibility([0.99], prior_threshold=None)['verdict'],
            'undetermined')

    def test_policy_rejects_contaminated_warmup(self):
        base = {'scanner': [0.99] * 15 + [0.1] * 85}
        policy = CalibrationPolicy(
            base, prior_thresholds={'scanner': 0.95})
        self.assertFalse(policy.calibratable['scanner'])
        self.assertEqual(policy.thresholds()['scanner'], 0.95)

    def test_policy_accepts_nominal_warmup(self):
        base = {'scanner': [0.99] * 5 + [0.1] * 95}
        policy = CalibrationPolicy(
            base, prior_thresholds={'scanner': 0.95})
        self.assertTrue(policy.calibratable['scanner'])


if __name__ == '__main__':
    unittest.main()
