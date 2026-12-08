import csv
import io
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from materialize_recordizations import Exporter


def simulate(active):
    f=io.StringIO(); e=Exporter('test',active,100,csv.writer(f)); ids=[]
    for i,t in enumerate([0,6,12,18,24],1):
        o=SimpleNamespace(section_id=0,interface_id=0,ordinal=i,timestamp_ns=t*10**9,data=b'x')
        p=SimpleNamespace(key=('a',1,'b',2,6),src_ip='a',src_port=1,ip_bytes=1,tcp_flags=0)
        e.expire(o.timestamp_ns);ids.append(e.consume(o,p))
    e.expire(1000*10**9)
    rows={int(r[0]):r for r in csv.reader(io.StringIO(f.getvalue()))}
    return ids,rows


class LogicBoundaryTests(unittest.TestCase):
    def test_larger_active_timeout_is_not_always_partition_coarsening(self):
        a,_=simulate(10);b,_=simulate(15)
        self.assertEqual(a,[1,1,2,2,3]);self.assertEqual(b,[1,1,1,2,2])
        self.assertTrue(a[2]==a[3] and b[2]!=b[3])
        self.assertTrue(b[3]==b[4] and a[3]!=a[4])

    def test_larger_active_timeout_can_export_some_evidence_earlier(self):
        a,ar=simulate(10);b,br=simulate(15)
        self.assertEqual(int(ar[a[2]][12]),22*10**9)
        self.assertEqual(int(br[b[2]][12]),15*10**9)

    def test_entailed_marginals_survive_nonempty_compatible_joint_restriction(self):
        h1=[{'a'},{'a','x'}];h2=[{'b'},{'b','y'}]
        joint=[(h1[0],h2[1])]
        self.assertTrue(all('a' in a and 'b' in b for a,b in joint))

    def test_possible_edges_need_not_share_a_world(self):
        worlds=[{'a'},{'b'}]
        self.assertTrue(any('a' in w for w in worlds) and any('b' in w for w in worlds))
        self.assertFalse(any({'a','b'}<=w for w in worlds))


if __name__=='__main__':unittest.main()
