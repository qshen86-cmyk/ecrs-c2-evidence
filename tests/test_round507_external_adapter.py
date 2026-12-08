import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'annotation'))

import toniot_botiot_adapter as ad


class ExternalAdapterTests(unittest.TestCase):
    def test_detects_toniot(self):
        schema = ad.detect_schema(
            ['ts', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'proto',
             'src_bytes', 'dst_bytes', 'type'])
        self.assertEqual(schema['name'], 'toniot')
        self.assertEqual(schema['label'], 'type')

    def test_detects_botiot(self):
        schema = ad.detect_schema(
            ['ts', 'saddr', 'daddr', 'sport', 'dport', 'proto', 'bytes',
             'category', 'subcategory'])
        self.assertEqual(schema['name'], 'botiot')
        self.assertEqual(schema['ob'], 'bytes')

    def test_toniot_row_normalizes_bytes_by_direction(self):
        schema = ad.detect_schema(
            ['ts', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'proto',
             'src_bytes', 'dst_bytes', 'type'])
        flow = ad.to_flow({
            'ts': '2020-01-01 00:00:00', 'src_ip': '10.0.0.1',
            'src_port': '5000', 'dst_ip': '8.8.8.8', 'dst_port': '53',
            'proto': 'udp', 'src_bytes': '40', 'dst_bytes': '80',
            'type': 'normal'}, schema)
        self.assertEqual((flow['ob'], flow['rb']), (40.0, 80.0))
        self.assertNotIn('ts_synthetic', flow)

    def test_botiot_total_bytes_only(self):
        schema = ad.detect_schema(
            ['ts', 'saddr', 'daddr', 'sport', 'dport', 'proto', 'bytes',
             'category'])
        flow = ad.to_flow({
            'ts': '1590000000', 'saddr': '10.0.0.1', 'sport': '1',
            'daddr': '8.8.8.8', 'dport': '80', 'proto': 'tcp',
            'bytes': '120', 'category': 'Theft'}, schema)
        self.assertEqual(flow['ob'], 120.0)
        self.assertEqual(flow['rb'], 0.0)

    def test_missing_timestamp_is_ineligible(self):
        schema = ad.detect_schema(
            ['src_ip', 'dst_ip', 'dst_port', 'src_bytes', 'type'])
        with self.assertRaises(ad.EligibilityError):
            ad.to_flow({'src_ip': 'a', 'dst_ip': 'b', 'dst_port': '80'}, schema)

    def test_validate_requires_real_timestamps_and_two_labels(self):
        flows = [{'ts': 1, 'label': 'normal'},
                 {'ts': 2, 'label': 'attack'}]
        self.assertTrue(ad.validate(flows)['eligible'])
        flows[1]['ts_synthetic'] = True
        self.assertFalse(ad.validate(flows)['eligible'])


if __name__ == '__main__':
    unittest.main()
