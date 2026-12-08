from pathlib import Path
from struct import pack
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round302'))
from cyber4ot_admission import inspect
from cyber4ot_benign import ethernet_frames


def block(typ, payload):
    size = len(payload) + 12
    return pack('<II', typ, size) + payload + pack('<I', size)


def test_pcapng_structure_and_integer_timestamp():
    section = block(0x0A0D0D0A, pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    interface = block(1, pack('<HHI', 1, 0, 65535))
    ts_us = 1_700_000_001_999_999
    packet = pack('<IIIII', 0, ts_us >> 32, ts_us & 0xffffffff, 14, 14) + bytes(16)
    comment = pack('<HH4sHH', 1, 3, b'tag\x00', 0, 0)
    capture = section + interface + block(6, packet + comment)
    assert inspect(capture)['packet_records'] == inspect(capture)['packets_with_comment'] == 1
    assert list(ethernet_frames(capture)) == [(ts_us * 1000, bytes(14))]
    with pytest.raises(ValueError, match='Invalid PCAPNG block length'):
        inspect(capture[:-1])
