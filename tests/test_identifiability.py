import csv
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from identifiability import classify,candidate_certificate
from packetio import CapturedPacket,TransportPacket
from protocol_evidence import EpochTracker


class IdentifiabilityTests(unittest.TestCase):
    def test_intersection_union_and_witnesses(self):
        result=classify(['a','b','c'],required=['a'],forbidden=['b'])
        self.assertEqual(result['compatible_worlds'],2)
        self.assertEqual([result['relations'][x]['state'] for x in ('a','b','c')],['ENTAILED','REFUTED','AMBIGUOUS'])
        self.assertIn('c',result['relations']['c']['witness_present'])
        self.assertNotIn('c',result['relations']['c']['witness_absent'])

    def test_no_vacuous_entailment_or_budget_claim(self):
        self.assertEqual(classify(['a'],required=['a'],forbidden=['a'])['status'],'INCONSISTENT_CONSTRAINTS')
        self.assertEqual(classify(['a','b'],max_worlds=2)['status'],'UNRESOLVED_SEARCH')

    def test_constraints_propagate(self):
        result=classify(['a','b','c'],required=['a'],implications=[('a','b')],at_most_one=[['b','c']])
        self.assertEqual(result['relations']['b']['state'],'ENTAILED')
        self.assertEqual(result['relations']['c']['state'],'REFUTED')

    def test_unique_candidate_is_still_ambiguous(self):
        result=candidate_certificate('socket_1',['epoch_1'])
        self.assertEqual(result['compatible_world_count'],2)
        self.assertEqual(result['states']['epoch_1']['state'],'AMBIGUOUS')
        self.assertIsNone(result['states']['epoch_1']['witness_absent']['match'])

    def test_handshake_requires_matching_sequence_and_acknowledgement(self):
        tracker=EpochTracker(csv.writer(io.StringIO()))
        def send(index,src,dst,sport,dport,flags,seq,ack):
            c=CapturedPacket(index,index*1_000_000,0,0,1,40,b'x'*40)
            t=TransportPacket(src,dst,sport,dport,6,flags,40,seq,ack)
            return tracker.consume(c,t,False)
        first=send(1,'a','b',1000,80,2,100,0)
        send(2,'b','a',80,1000,18,200,999)
        self.assertFalse(next(iter(tracker.active.values())).synack_matched)
        send(3,'b','a',80,1000,18,200,101)
        send(4,'a','b',1000,80,16,101,201)
        self.assertTrue(next(iter(tracker.active.values())).handshake)
        second=send(5,'a','b',1000,80,2,300,0)
        self.assertNotEqual(first,second)


if __name__=='__main__':unittest.main()
