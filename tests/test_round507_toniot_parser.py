import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'toniot507', ROOT / 'annotation' / 'toniot_c2_round507.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

FLOW = ('1556436597,Cdddkw1Y4af6iWhaCl,192.168.1.193,49179,'
        '192.168.1.195,5357,tcp,http,0.002501,954,2370,SF,-,-,0,'
        'ShADadfF,6,1206,5,2582,-')


class ToniotParserTests(unittest.TestCase):
    def test_directive_lines_are_not_missing_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'conn.csv'
            path.write_text(FLOW + '\n#close\t2019-05-15-14-40-38\n',
                            encoding='utf-8')
            flows, missing, directives = mod.parse_scene(path)
        self.assertEqual(len(flows), 1)
        self.assertEqual(missing, 0)
        self.assertEqual(directives, 1)
        self.assertEqual(flows[0]['src'], '192.168.1.193')
        self.assertEqual(flows[0]['dport'], 5357)
        self.assertEqual(flows[0]['ob'], 954.0)
        self.assertEqual(flows[0]['rb'], 2370.0)

    def test_dash_numeric_fields_become_zero(self):
        self.assertEqual(mod.num('-'), 0.0)
        self.assertEqual(mod.num('12.5'), 12.5)


if __name__ == '__main__':
    unittest.main()
