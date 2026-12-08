import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'ctu13_scan', ROOT / 'annotation' / 'ctu13_scanner_holdout.py')
ctu13 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctu13)


class Ctu13ParserTests(unittest.TestCase):
    def test_hex_and_decimal_ports(self):
        self.assertEqual(ctu13.parse_int('0xae0b'), 0xAE0B)
        self.assertEqual(ctu13.parse_int('80'), 80)
        self.assertEqual(ctu13.parse_int(''), 0)
        self.assertEqual(ctu13.parse_int(None), 0)

    def test_timestamp_to_window(self):
        cache = {}
        ts = ctu13.parse_ts('2011/08/10 09:46:59.607825', cache)
        hour = 9 * 3600 + 46 * 60 + 59.607825
        self.assertAlmostEqual(ts % 86400, hour, places=4)
        self.assertEqual(int(ts // 300), int((ts - hour) // 300)
                         + int(hour // 300))


if __name__ == '__main__':
    unittest.main()
