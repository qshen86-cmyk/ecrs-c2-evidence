import csv
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from train_stability import CURRENT_DIM, features


class TemporalFeaturesTests(unittest.TestCase):
    def test_equal_time_records_never_read_each_other_and_history_expires(self):
        fields = ['flow_id', 'available_ns', 'endpoint_a', 'endpoint_b', 'start_ns', 'end_ns',
                  'forward_packets', 'reverse_packets', 'forward_ip_bytes', 'reverse_ip_bytes',
                  'tcp_flags_or', 'protocol']
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'flows.csv'
            with path.open('w', newline='') as handle:
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                for ident, time_s in [(1, 100), (2, 100), (3, 101), (4, 402)]:
                    writer.writerow(dict(flow_id=ident, available_ns=time_s*10**9,
                                         endpoint_a='a', endpoint_b='b', start_ns=(time_s-1)*10**9,
                                         end_ns=time_s*10**9, forward_packets=ident, reverse_packets=0,
                                         forward_ip_bytes=40*ident, reverse_ip_bytes=0, tcp_flags_or=2, protocol=6))
            rows, x = features(path)
            self.assertTrue(np.array_equal(x[:2, CURRENT_DIM:], np.zeros((2, CURRENT_DIM*2))))
            self.assertTrue(np.allclose(x[2, CURRENT_DIM:CURRENT_DIM*2], x[:2, :CURRENT_DIM].mean(0)))
            self.assertTrue(np.array_equal(x[3, CURRENT_DIM:], np.zeros(CURRENT_DIM*2)))


if __name__ == '__main__':
    unittest.main()
