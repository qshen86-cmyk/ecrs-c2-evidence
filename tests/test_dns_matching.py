import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from match_dns import run


class DnsMatchingTests(unittest.TestCase):
    def test_keeps_retransmissions_and_requires_reverse_tuple_question_and_order(self):
        fields = ['packet_ordinal', 'timestamp_ns', 'src_ip', 'src_port', 'dst_ip', 'dst_port',
                  'transaction_id', 'is_response', 'question', 'answer_count', 'rcode']
        rows = [
            [1, 10, 'a', 5000, 'b', 53, 9, 0, '[["x",1,1]]', 0, 0],
            [2, 11, 'a', 5000, 'b', 53, 9, 0, '[["x",1,1]]', 0, 0],
            [3, 12, 'b', 53, 'a', 5000, 9, 1, '[["x",1,1]]', 1, 0],
            [4, 13, 'b', 53, 'a', 5000, 9, 1, '[["y",1,1]]', 1, 0],
            [5, 9, 'b', 53, 'a', 5000, 9, 1, '[["x",1,1]]', 1, 0],
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, output = root / 'messages.csv', root / 'out'
            with source.open('w', newline='') as handle:
                writer = csv.writer(handle)
                writer.writerow(fields)
                writer.writerows(rows)
            run(source, output)
            with (output / 'dns_transaction_candidates.csv').open(newline='') as handle:
                result = list(csv.DictReader(handle))
            self.assertEqual([(r['query_packet_ordinal'], r['response_packet_ordinal']) for r in result],
                             [('1', '3'), ('2', '3')])
            self.assertEqual({r['candidate_count'] for r in result}, {'2'})


if __name__ == '__main__':
    unittest.main()
