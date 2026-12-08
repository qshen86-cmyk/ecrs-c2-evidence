import unittest
import numpy as np
from network_detection_round11 import split_membership, sequence, control_sequence, ranking, calibrate, weights, metrics


class NetworkDetectionTests(unittest.TestCase):
    def test_history_is_past_only_and_padding_explicit(self):
        x = np.arange(20, dtype=float).reshape(10, 2)
        s = sequence(x, 4)
        np.testing.assert_array_equal(s[0, :3], 0)
        np.testing.assert_array_equal(s[5, :, :-1], x[2:6])
        np.testing.assert_array_equal(s[5, :, -1], 1)

    def test_embargo_removes_shared_input_rows(self):
        roles = split_membership(100)
        train = np.flatnonzero(roles == 'train')
        calibration = np.flatnonzero(roles == 'calibration')
        self.assertLess(max(train), min(calibration)-11)
        self.assertEqual(sum(roles == 'purged'), 11)
        self.assertTrue(np.all(split_membership(6) == 'train'))

    def test_repeat_matches_availability_and_current(self):
        s = sequence(np.arange(26.).reshape(13, 2))
        repeat = control_sequence(s, 'gru_current_repeat', 'c')
        np.testing.assert_array_equal(s[:, :, -1], repeat[:, :, -1])
        np.testing.assert_array_equal(s[:, -1], repeat[:, -1])
        np.testing.assert_array_equal(repeat[12, :, :-1], np.repeat(s[12, -1:, :-1], 12, 0))

    def test_shuffle_preserves_multiset_and_current(self):
        s = sequence(np.arange(40.).reshape(20, 2))
        shuffled = control_sequence(s, 'gru_history_shuffled', 'campaign')
        np.testing.assert_array_equal(s[:, -1], shuffled[:, -1])
        np.testing.assert_array_equal(np.sort(s, axis=1), np.sort(shuffled, axis=1))
        self.assertFalse(np.array_equal(s[19], shuffled[19]))
        np.testing.assert_array_equal(shuffled, control_sequence(s, 'gru_history_shuffled', 'campaign'))

    def test_tied_scores_do_not_use_input_order(self):
        a = ranking([1, 0, 1, 0], [.5]*4)
        self.assertEqual(a, dict(auroc=.5, average_precision=.5))
        self.assertEqual(ranking([1, 0], [1, 0]), dict(auroc=1., average_precision=1.))
        self.assertEqual(ranking([0, 1], [1, 0]), dict(auroc=0., average_precision=.5))

    def test_source_threshold_handles_ties_and_single_class_calibration(self):
        y = [0]*20 + [1]; score = [.7]*20 + [.99]; domains = ['a']*21
        t, _ = calibrate(y, score, domains)
        self.assertGreater(t, .7)
        self.assertEqual(sum(np.array(score[:20]) >= t), 0)
        t2, _ = calibrate([0]*20, [.7]*20, ['a']*20)
        self.assertEqual(t, t2)

    def test_training_domain_and_class_weights(self):
        y = [0, 0, 1, 1, 1, 0]; d = ['a']*5+['b']
        w = weights(y, d)
        self.assertAlmostEqual(float(w[:5].sum()), .5)
        self.assertAlmostEqual(float(w[:2].sum()), .25)
        self.assertAlmostEqual(float(w[5]), .5)

    def test_false_episodes_reset_at_campaign_and_attack(self):
        m = metrics([0,0,1,0,0], [.9]*5, .5, ['a','a','a','a','b'])
        self.assertEqual(m['false_alarm_episodes'], 3)
        self.assertEqual(m['fp'], 4)


if __name__ == '__main__':
    unittest.main()
