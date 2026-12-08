"""Regression checks for exact packet time and strict delivery-aware replay."""
from io import BytesIO
from pathlib import Path
import struct
import sys

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round299'))
from tuwien_replay import KEY, NS, PD, build_index, export, frames, get_query_data, inputs, replay, versions
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round302'))
from disk_replay import replay_on_disk
from short_records import short_release


def block(kind, body):
    size = len(body) + 12
    return struct.pack('<II', kind, size) + body + struct.pack('<I', size)


def test_short_record_deadlines_match_original_exporter():
    rows = [(i * NS, 1 + i % 2, 2 - i % 2, 100 + i % 2, 101 - i % 2,
             6, 16, 60, 74, i + 1) for i in range(67)]
    rows += [(2 * NS, 1, 2, 100, 101, 17, 0, 60, 74, 68),
             (7 * NS, 1, 2, 100, 101, 17, 0, 60, 74, 69)]
    packets = np.sort(np.array(rows, dtype=PD), order=('ts_ns', 'ordinal'), kind='stable')
    memberships, records = export(packets)
    expected = records[0]['record_available_ns'][memberships[:, 0] - 1]
    np.testing.assert_array_equal(short_release(packets), expected)
    assert len(short_release(packets[:0])) == 0


def test_exact_pcapng_microsecond_boundary_and_invalid_trailer():
    header = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    header += block(1, struct.pack('<HHI', 1, 0, 262144))
    def epb(timestamp):
        return block(6, struct.pack('<IIIII4s', 0, timestamp >> 32, timestamp & 0xFFFFFFFF,
                                    4, 4, b'abcd'))
    next_second = 1_698_220_601 * 1_000_000
    payload = header + epb(next_second - 1) + epb(next_second)
    actual = list(frames(BytesIO(payload)))
    assert actual == [((next_second - 1)*1000, b'abcd'), (next_second*1000, b'abcd')]
    with pytest.raises(ValueError, match='inconsistent'):
        list(frames(BytesIO(payload[:-1] + b'\xff')))


@pytest.mark.parametrize('disk', [False, True])
def test_batched_replay_uses_only_visible_versions_and_strict_prior_seconds(tmp_path, disk):
    # Event 0 receives a second packet in a record delivered after event 1's
    # cutoff. Events 1 and 2 share an endpoint and second, but cannot see each
    # other in history or pooled state. Event 3 belongs to a future second.
    packet = np.array([
        (100*NS, 1, 2, 100, 80, 6, 2, 40, 54, 1),
        (100*NS+1, 1, 2, 100, 80, 6, 16, 80, 94, 2),
        (101*NS, 1, 2, 100, 80, 6, 16, 60, 74, 3),
        (101*NS+1, 1, 3, 100, 80, 6, 16, 100, 114, 4),
        (102*NS, 1, 2, 100, 80, 6, 16, 60, 74, 5),
    ], dtype=PD)
    keys = np.array([(1, 2, 100, 80, 6, 100), (1, 2, 100, 80, 6, 101),
                     (1, 3, 100, 80, 6, 101), (1, 2, 100, 80, 6, 102)], dtype=KEY)
    mapping = np.array([0, 0, 1, 2, 3], dtype=np.int32)
    release = NS * np.array([101, 163, 102, 102, 103], dtype=np.int64)
    deadline = (keys['bin'] + 61) * NS
    stream = versions(packet, mapping, release)
    result = replay(keys['bin'], np.arange(len(keys)), deadline, *build_index(keys), *stream)
    if disk:
        # Unavailable event state must stay zero; histories keep their -1 sentinels.
        late_deadline = deadline.copy()
        late_deadline[0] = 100 * NS
        index = build_index(keys)
        expected = replay(keys['bin'], np.arange(len(keys)), late_deadline, *index, *stream)
        actual = replay_on_disk(tmp_path / 'late', keys['bin'], np.arange(len(keys)),
                                late_deadline, *index, stream[0], stream[1], stream[3])
        for field in (0, 2, 3, 4):
            np.testing.assert_array_equal(actual[field], expected[field])
        actual = replay_on_disk(tmp_path / 'regular', keys['bin'], np.arange(len(keys)),
                                deadline, *index, stream[0], stream[1], stream[3])
        for field in (0, 2, 3, 4):
            np.testing.assert_array_equal(actual[field], result[field])
        result = actual
    batch = get_query_data(keys, stream, result, np.array([1, 2]), deadline)
    assert batch['history_event_id'][0, -1] == batch['history_event_id'][1, -1] == 0
    assert np.all(batch['history_available_ns'][:, -1] == 101*NS)
    assert np.all(batch['mask'].sum(axis=1) == 1)
    assert batch['hist'][0, -1, 0] == np.float32(np.log1p(1))
    for field, full in inputs(keys, stream[-1], result).items():
        np.testing.assert_array_equal(batch[field], full[[1, 2]])

    modified = packet.copy()
    modified['cap_bytes'][[1, 3, 4]] = 5000
    alternate_stream = versions(modified, mapping, release)
    alternate_result = replay(keys['bin'], np.arange(len(keys)), deadline, *build_index(keys), *alternate_stream)
    alternate = get_query_data(keys, alternate_stream, alternate_result, np.array([1]), deadline)
    for field in ('x', 'hist', 'state'):
        np.testing.assert_array_equal(batch[field][:1], alternate[field])
