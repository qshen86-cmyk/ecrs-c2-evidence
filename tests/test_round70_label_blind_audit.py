import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round70'))
from audit70 import collect, csv_header


def block(kind, body):
    size = 12 + len(body)
    return struct.pack('<II', kind, size) + body + struct.pack('<I', size)


def minimal_pcapng():
    section = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    interface = block(1, struct.pack('<HHI', 1, 0, 65535))
    frame = b'\x00' * 14
    packet_data = frame + b'\x00' * ((-len(frame)) % 4)
    packet = block(6, struct.pack('<IIIII', 0, 0, 1_000_000, len(frame), len(frame)) + packet_data)
    return section + interface + packet


class Round70LabelBlindAuditTests(unittest.TestCase):
    def test_inventory_does_not_read_csv_rows_and_flags_duplicate_content(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pcap_bytes = minimal_pcapng()
            (root / 'capture.pcapng').write_bytes(pcap_bytes)
            (root / 'capture-copy.pcapng').write_bytes(pcap_bytes)
            (root / 'missing-label.csv').write_text(
                'timestamp,src_ip\nsecret-label-value,192.0.2.1\n', encoding='utf-8'
            )
            (root / 'empty.csv').write_bytes(b'')

            report = collect(root)
            files = {entry['path']: entry for entry in report['files']}

            self.assertEqual(report['summary']['file_count'], 4)
            self.assertEqual(report['summary']['inventory_status'], 'INCOMPLETE_OR_INVALID_INPUT')
            self.assertEqual(report['summary']['csv_invalid_headers'], 1)
            self.assertEqual(report['summary']['duplicate_content_groups'], 1)
            self.assertFalse(report['summary']['label_rows_read'])
            self.assertTrue(files['capture.pcapng']['duplicate_content'])
            self.assertEqual(files['capture.pcapng']['packet_count'], 1)
            self.assertTrue(files['capture.pcapng']['scan_complete'])
            self.assertEqual(files['capture.pcapng']['interfaces'][0]['ticks_per_second'], 1_000_000)
            self.assertEqual(files['capture.pcapng']['decode_exclusions'], {'non_ip': 1})
            self.assertEqual(files['missing-label.csv']['columns'], ['timestamp', 'src_ip'])
            self.assertEqual(files['missing-label.csv']['row_values_read'], 0)
            self.assertEqual(files['empty.csv']['header_status'], 'empty_file')

    def test_truncated_pcapng_is_not_reported_as_a_complete_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            content = minimal_pcapng()
            # A valid packet precedes the truncated block.
            (root / 'truncated.pcapng').write_bytes(content + content[-48:-2])

            report = collect(root)
            row = report['files'][0]

            self.assertEqual(row['container_status'], 'error')
            self.assertIn('Truncated PCAPNG block', row['error'])
            self.assertFalse(row['scan_complete'])
            self.assertEqual(row['packet_count'], 1)
            self.assertEqual(row['link_types'], {'1': 1})
            self.assertEqual(row['decode_exclusions'], {'non_ip': 1})
            self.assertEqual(report['summary']['pcapng_scan_errors'], 1)

    def test_header_decode_isolated_from_body_and_rejects_unterminated_quote(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'table.csv'
            path.write_bytes(b'\xef\xbb\xbftime,label\r\n\xff,unread\r\n')
            self.assertEqual(csv_header(path)['columns'], ['time', 'label'])
            path.write_bytes(b'time,"label\r\nnever include this",value\r\n')
            row = csv_header(path)
            self.assertEqual(row['header_status'], 'error')
            self.assertEqual(row['columns'], [])
            self.assertEqual(row['row_values_read'], 0)

    def test_empty_input_and_clean_inventory_are_not_qualification(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertEqual(collect(root)['summary']['inventory_status'], 'NO_FILES')
            (root / 'capture.pcapng').write_bytes(minimal_pcapng())
            (root / 'table.csv').write_bytes(b'time,label\n')
            self.assertEqual(collect(root)['summary']['inventory_status'], 'INVENTORIED_NOT_QUALIFIED')

    def test_cli_does_not_overwrite_or_write_inside_input(self):
        script = Path(__file__).resolve().parents[1] / 'experiments/round70/audit70.py'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'raw'
            root.mkdir()
            receipt = root.parent / 'audit.json'
            receipt.write_bytes(b'prior receipt')
            for target, message in [(receipt, 'Refusing to overwrite'),
                                    (root / 'audit.json', 'must be outside')]:
                result = subprocess.run([sys.executable, str(script), '--input', str(root),
                                         '--output', str(target)], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message.encode(), result.stderr)
            self.assertEqual(receipt.read_bytes(), b'prior receipt')
            self.assertEqual(list(root.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
