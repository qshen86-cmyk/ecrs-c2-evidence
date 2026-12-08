from io import BytesIO
from pathlib import Path
import socket
import sys

import dpkt
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/round302'))
from ics_flow_alignment import audit, micros
from ics_flow_aggregation import ceiling, summarize
from ics_flow_frozen import evaluate_flows


A = '192.0.2.1'
B = '192.0.2.2'


def tcp_frame(src, dst):
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                    p=dpkt.ip.IP_PROTO_TCP, data=dpkt.tcp.TCP())
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def flow(start, end, attack='0'):
    return dict(sAddress=A, rAddress=B, protocol='IPV4-TCP', start=str(start), end=str(end),
                sPackets='1', rPackets='1', IT_B_Label=attack, NST_B_Label=attack)


def test_packet_flow_alignment_requires_exact_directional_counts():
    buf = BytesIO()
    writer = dpkt.pcap.Writer(buf)
    for time, src, dst in [(9, A, B), (10, A, B), (11, B, A), (12, A, B)]:
        writer.writepkt(tcp_frame(src, dst), ts=time)
    buf.seek(0)
    report = audit(buf, [flow(10, 11, '1')], limit=None)
    assert report['packet_counts']['unique_candidate'] == 2
    assert report['packet_counts']['no_candidate'] == 2
    assert report['enclosed_flows'] == report['flows_with_unique_matches_and_exact_directional_counts'] == 1
    assert report['confirmed_flows_by_binary_label']['IT_B_Label'] == {'1': 1}
    assert micros('1663319679.510337') == 1663319679510337


def test_overlapping_flow_labels_do_not_confirm_either_row():
    buf = BytesIO()
    writer = dpkt.pcap.Writer(buf)
    for time in [9, 10, 11, 12]:
        writer.writepkt(tcp_frame(A, B), ts=time)
    buf.seek(0)
    report = audit(buf, [flow(10, 11), flow(10, 11, '1')], limit=None)
    assert report['packet_counts']['multiple_candidates'] == 2
    assert report['packet_counts']['conflicting_label_pairs'] == 2
    assert report['enclosed_flows'] == 2
    assert report['flows_with_unique_matches_and_exact_directional_counts'] == 0


def test_frozen_flow_metrics_keep_label_definitions_and_coverage_separate():
    rows = [flow(10, 11), flow(12, 13, '1'), flow(14, 15, '1')]
    rows[0]['NST_B_Label'] = '1'
    actual = evaluate_flows(rows, np.array([True, True, True]), np.array([0, 1, 2, 2]),
                            np.array([0, 1, 1, 2]), np.array([2., -1., np.nan]), 0.)
    assert (actual['IT_B_Label']['positives'], actual['IT_B_Label']['negatives']) == (1, 1)
    assert (actual['IT_B_Label']['tp'], actual['IT_B_Label']['fp']) == (0, 1)
    assert actual['NST_B_Label']['recall'] == .5
    assert actual['NST_B_Label']['fpr'] is None
    assert actual['NST_B_Label']['fully_scored_confirmed_flows'] == 2


def test_two_event_rule_does_not_promote_one_event_and_counts_score_ties():
    flow, event = np.array([0, 1, 1, 1]), np.array([0, 1, 2, 3])
    maximum, second, fraction = summarize(2, flow, event, np.array([1, 3]), np.array([3., 2., 2., 0.]))
    np.testing.assert_array_equal(maximum, [3., 2.])
    np.testing.assert_array_equal(second, [-np.inf, 2.])
    np.testing.assert_allclose(fraction, [1., 2 / 3])


def test_retrospective_budget_does_not_split_tied_negative_scores():
    scores = np.array([3., 2.] + [2., 2.] + [0.] * 8)
    pos = np.arange(len(scores)) < 2
    assert ceiling(scores, pos, ~pos) == dict(tp=1, positives=2, fp=0, negatives=10,
                                            fp_budget=1, threshold=2.)
