import csv
import gzip
import io
import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import dpkt

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from materialize_recordizations import FLOW_FIELDS, Exporter, materialize
from packetio import CapturedPacket, PcapngStream, TransportPacket, decode


def raw_tcp(src='10.0.0.1', dst='10.0.0.2', sport=1000, dport=80):
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_ACK)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=tcp)
    ip.len = len(ip)
    return ip


class RecordizationTests(unittest.TestCase):
    def test_protocol_identity_and_reverse_direction(self):
        out = io.StringIO()
        exporter = Exporter('test', 60, 5, csv.writer(out))
        tcp = TransportPacket('a', 'b', 1000, 80, 6, 16, 40)
        udp = TransportPacket('a', 'b', 1000, 80, 17, 0, 28)
        reverse = TransportPacket('b', 'a', 80, 1000, 6, 16, 40)
        observed = CapturedPacket(1, 0, 0, 0, 1, 40, b'x' * 40)
        self.assertEqual(exporter.consume(observed, tcp), 1)
        self.assertEqual(exporter.consume(observed, udp), 2)
        self.assertEqual(exporter.consume(observed, reverse), 1)
        exporter.finish(0)
        first = next(csv.DictReader(io.StringIO(out.getvalue()), fieldnames=FLOW_FIELDS))
        self.assertEqual(first['protocol'], '6')
        self.assertEqual(first['forward_packets'], '1')
        self.assertEqual(first['reverse_packets'], '1')

    def test_active_and_idle_timeout_boundaries_and_availability(self):
        out = io.StringIO()
        exporter = Exporter('test', 10, 6, csv.writer(out))
        packet = TransportPacket('a', 'b', 1, 2, 6, 16, 40)
        ids = []
        for i, seconds in enumerate((0, 5, 10, 16)):
            now = seconds * 1_000_000_000
            exporter.expire(now)
            ids.append(exporter.consume(CapturedPacket(i + 1, now, 0, 0, 1, 40, b'x' * 40), packet))
        exporter.finish(16 * 1_000_000_000)
        self.assertEqual(ids, [1, 1, 2, 3])
        rows = list(csv.DictReader(io.StringIO(out.getvalue()), fieldnames=FLOW_FIELDS))
        self.assertEqual([r['close_reason'] for r in rows], ['active_timeout', 'idle_timeout', 'offline_flush'])
        self.assertEqual(int(rows[0]['available_ns']), 10 * 1_000_000_000)
        self.assertEqual(int(rows[1]['available_ns']), 16 * 1_000_000_000)

    def test_ppp_decode_and_unknown_link_exclusion(self):
        ppp = bytes(dpkt.ppp.PPP(p=0x21, data=raw_tcp()))
        captured = CapturedPacket(1, 0, 0, 0, 9, len(ppp), ppp)
        decoded, reason = decode(captured)
        self.assertIsNone(reason)
        self.assertEqual(decoded.protocol, 6)
        self.assertEqual(decoded.src_port, 1000)
        _, reason = decode(CapturedPacket(1, 0, 0, 0, 999, len(ppp), ppp))
        self.assertEqual(reason, 'unsupported_link_999')

    def test_pcapng_clock_options_and_multiple_interfaces(self):
        def block(kind, body):
            size = len(body) + 12
            return struct.pack('<II', kind, size) + body + struct.pack('<I', size)
        section = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
        options = struct.pack('<HH', 9, 1) + b'\x09\0\0\0' + struct.pack('<HHq', 14, 8, 2) + b'\0' * 4
        first_idb = block(1, struct.pack('<HHI', 1, 0, 65535))
        second_idb = block(1, struct.pack('<HHI', 101, 0, 65535) + options)
        raw = bytes(raw_tcp())
        ticks = 1_234_567_890
        epb = block(6, struct.pack('<IIIII', 1, ticks >> 32, ticks & 0xffffffff, len(raw), len(raw)) + raw + b'\0' * (-len(raw) % 4))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'sample.pcapng'
            path.write_bytes(section + first_idb + second_idb + epb)
            stream = PcapngStream(path)
            packet = list(stream)[0]
            self.assertEqual(packet.interface_id, 1)
            self.assertEqual(packet.link_type, 101)
            self.assertEqual(packet.timestamp_ns, 3_234_567_890)
            self.assertEqual(stream.interfaces[1]['ticks_per_second'], 1_000_000_000)

    def test_paired_materialization_conserves_membership(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'sample.pcapng'
            with path.open('wb') as handle:
                writer = dpkt.pcapng.Writer(handle)
                frame = dpkt.ethernet.Ethernet(src=b'\0' * 6, dst=b'\1' * 6, type=0x800, data=raw_tcp())
                for ts in (1, 2, 7, 8, 15):
                    writer.writepkt(bytes(frame), ts=ts)
            output = Path(folder) / 'output'
            audit = materialize(path, output, profiles=(('a', 4, 3), ('b', 60, 60)), progress=0)
            self.assertEqual(audit['accepted_packets'], 5)
            self.assertEqual([r['flows_written'] for r in audit['profiles']], [3, 1])
            with gzip.open(output / 'packet_membership.csv.gz', 'rt') as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual([int(r['packet_ordinal']) for r in rows], [1, 2, 3, 4, 5])
            self.assertEqual({int(r['b_flow_id']) for r in rows}, {1})
            self.assertTrue(all(r['a_flow_id'] and r['b_flow_id'] for r in rows))

    def test_out_of_order_packets_fail_with_audit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'late.pcapng'
            with path.open('wb') as handle:
                writer = dpkt.pcapng.Writer(handle)
                writer.writepkt(bytes(raw_tcp()), ts=2)
                writer.writepkt(bytes(raw_tcp()), ts=1)
            output = Path(folder) / 'output'
            with self.assertRaisesRegex(ValueError, 'Out-of-order'):
                materialize(path, output, progress=0)
            self.assertEqual(json.loads((output / 'recordization_audit.json').read_text())['status'], 'FAILED')


if __name__ == '__main__':
    unittest.main()
