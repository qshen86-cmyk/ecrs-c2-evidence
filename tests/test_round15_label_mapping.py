import random
import struct
import unittest

from audit_cicapt_network_label_mapping import candidates
from audit_cicapt_packet_label_witnesses_round15 import decimal_ns, summarize
from audit_cicapt_alias_size_round15 import ethernet_ip_size, normalized_key


class Round15MappingTests(unittest.TestCase):
    def test_decimal_precision(self):
        self.assertEqual(decimal_ns('1701727699.416573'),1701727699416573000)
        self.assertEqual(decimal_ns('1701727699.416573001'),1701727699416573001)
        with self.assertRaises(ValueError):
            decimal_ns('1701727699.4165730001')

    def test_interval_search_matches_exhaustive(self):
        rng=random.Random(1515)
        key=('a','b',6)
        intervals=sorted((s,s+rng.randint(0,1200),str(i)) for i,s in enumerate(rng.sample(range(20000),150)))
        index={key:intervals}; starts={key:[r[0] for r in intervals]}
        for _ in range(500):
            ts=rng.uniform(-10,21000); tol=rng.choice([0,.000001,.1,1,10])
            expected=[fid for s,e,fid in intervals if s<=ts+tol and e>=ts-tol]
            self.assertEqual(candidates(index,starts,key,ts,tol),expected)
        self.assertEqual(candidates(index,starts,('absent','b',6),42,0),[])

    def test_ambiguity_not_removed_by_equal_bytes(self):
        targets=[{'selected_as_positive':True,'selected_by_stride':False},
                 {'selected_as_positive':False,'selected_by_stride':True}]
        matches={0:[dict(delta_ns=0,declared_size_matches_capture=True,
                         controlled_flow_ids=dict(short='1',medium='1',long='1')),
                    dict(delta_ns=0,declared_size_matches_capture=True,
                         controlled_flow_ids=dict(short='1',medium='1',long='1'))]}
        r=summarize(targets,matches)
        counts=r['source_positive']['tolerances_ns']['0']
        self.assertEqual(counts['plus_capture_size_multiple'],1)
        self.assertEqual(counts['short_unique_flow_candidate'],1)
        self.assertEqual(r['stride_sample']['tolerances_ns']['0']['plus_capture_size_zero'],1)

    def test_protocol_length_excludes_padding_and_trailer(self):
        eth=bytes(12)+struct.pack('!H',0x0800)
        ip=bytes([0x45,0])+struct.pack('!H',40)+bytes(16)
        self.assertEqual(ethernet_ip_size(eth+ip+bytes(20)+bytes(10)),54)
        self.assertEqual(ethernet_ip_size(eth+ip+bytes(20)+bytes(4)),54)
        self.assertIsNone(ethernet_ip_size(eth+ip))

    def test_declared_alias_preserves_direction_and_ports(self):
        a=['172.16.63.128',41596,'172.16.65.128',8888,6]
        b=['172.16.65.2',41596,'172.16.65.128',8888,6]
        self.assertEqual(normalized_key(a),normalized_key(b))
        self.assertNotEqual(normalized_key(a),normalized_key([b[2],b[3],b[0],b[1],b[4]]))
        self.assertNotEqual(normalized_key(a),normalized_key([b[0],41597,b[2],b[3],b[4]]))
        self.assertNotEqual(normalized_key(a),normalized_key(['172.16.65.1',41596,b[2],b[3],b[4]]))


if __name__=='__main__':
    unittest.main()
