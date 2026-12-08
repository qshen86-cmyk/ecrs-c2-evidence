import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location(
    'c2_attr', ROOT / 'annotation' / 'iot23_c2_pair_attribution.py')
c2_attr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c2_attr)


def row(score=0.8, pair=('198.51.100.7', 2407, 5, 12.0)):
    return {'w': 42, 'src': '192.0.2.9', 'score': score, 'pair': pair}


class PairAttributionTests(unittest.TestCase):
    def test_alarmed_pair_with_c2_flow_is_hit(self):
        pair_c2 = {(42, '192.0.2.9', '198.51.100.7', 2407): 1}
        self.assertEqual(c2_attr.pair_attribution(
            [row()], pair_c2, 0.7), [True])

    def test_alarmed_scan_pair_is_not_c2(self):
        pair_c2 = {(42, '192.0.2.9', '198.51.100.7', 2407): 0}
        self.assertEqual(c2_attr.pair_attribution(
            [row()], pair_c2, 0.7), [False])

    def test_below_threshold_is_ignored(self):
        pair_c2 = {(42, '192.0.2.9', '198.51.100.7', 2407): 1}
        self.assertEqual(c2_attr.pair_attribution(
            [row(score=0.69)], pair_c2, 0.7), [])

    def test_no_selected_pair_is_ignored(self):
        self.assertEqual(c2_attr.pair_attribution(
            [row(pair=None)], {}, 0.7), [])


if __name__ == '__main__':
    unittest.main()
