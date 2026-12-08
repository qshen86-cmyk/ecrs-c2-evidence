import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'chain', ROOT / 'annotation' / 'round526_chain_truth_builder.py')
chain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chain)

STEPS = 'step_id,start,end,pid,technique\nS1,100,110,42,recon\nS2,200,210,43,c2\nS3,300,310,44,exfil\n'
AUDITD = ('time,pid,syscall,src,dst,sport,dport,proto\n'
          '105,42,connect,10.0.0.1,8.8.8.8,50000,53,udp\n'
          '205,43,connect,10.0.0.1,1.1.1.1,50001,443,tcp\n')
ZEEK = ('#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n'
        '105.0\t10.0.0.1\t50000\t8.8.8.8\t53\tudp\n')


class ChainTruthTests(unittest.TestCase):
    def test_identified_candidate_unidentifiable(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / 'steps.csv').write_text(STEPS, encoding='utf-8')
            (d / 'auditd.csv').write_text(AUDITD, encoding='utf-8')
            (d / 'zeek.tsv').write_text(ZEEK, encoding='utf-8')
            report = chain.build(
                chain.load_steps(d / 'steps.csv'),
                chain.load_auditd(d / 'auditd.csv'),
                chain.load_zeek(d / 'zeek.tsv'))
        status = {e['step_id']: e['status'] for e in report['edges']}
        self.assertEqual(status['S1'], 'identified')
        self.assertEqual(status['S2'], 'candidate')
        self.assertEqual(status['S3'], 'unidentifiable')
        self.assertEqual(report['counts']['identified'], 1)


if __name__ == '__main__':
    unittest.main()
