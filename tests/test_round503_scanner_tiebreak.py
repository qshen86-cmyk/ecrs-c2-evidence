import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st


def raw(ports, peers, flows, idx=0):
    return {'ports_out': ports, 'peers_out': peers, 'flows_out': flows,
            'peers_in': 0, 'in_ports': 0, 'bytes_out': 1,
            'bytes_in': 0, 'ext_bytes_out': 0, 'repeat_max': 1,
            'repeat_cv': 1, 'flows_in': 0, 'source': f'w{idx}'}


class ScannerTieBreakTests(unittest.TestCase):
    def setUp(self):
        self.benign = [raw(1, 1, 1, i) for i in range(10)]
        self.ref = st.BenignRef(self.benign)

    def test_pct_saturates_at_benign_max(self):
        self.assertEqual(self.ref.pct('ports_out', 1), 0.0)
        self.assertEqual(self.ref.pct('ports_out', 2), 1.0)
        self.assertEqual(self.ref.pct('ports_out', 100), 1.0)

    def test_tie_break_orders_equal_fanout_by_flows(self):
        low = raw(2, 2, 1)
        high = raw(2, 2, 100)
        self.assertEqual(st.scanner_score(low, self.ref, 0.0),
                         st.scanner_score(high, self.ref, 0.0))
        self.assertGreater(st.scanner_score(high, self.ref, 0.045),
                           st.scanner_score(low, self.ref, 0.045))

    def test_budget_threshold_never_exceeds_budget(self):
        scores = list(range(100))
        thr = st.budget_threshold(scores, 0.01)
        self.assertLessEqual(sum(1 for s in scores if s > thr) / 100, 0.01)

    def test_evaluate_reports_recall_and_benign_alert(self):
        got = st.evaluate([0, 1, 2, 3], [2, 3, 4, 5], [0.25])
        self.assertEqual(got['0.25']['recall'], 0.75)
        self.assertEqual(got['0.25']['benign_alert'], 0.25)


if __name__ == '__main__':
    unittest.main()
