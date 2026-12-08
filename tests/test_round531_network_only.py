"""Round 531: network-only truth and candidate tests (no LLM calls)."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'net531', ROOT / 'annotation' / 'round531_network_only_annotation.py')
net = importlib.util.module_from_spec(spec)
spec.loader.exec_module(net)

STEP = {'step_id': 's02', 'technique': 'ssh_brute',
        'start': 100.0, 'end': 101.0, 'pid': 7}


def flow(**kw):
    base = {'src': net.ATTACKER, 'sport': 40000, 'dst': net.VICTIM,
            'dport': 22, 'proto': 'tcp', 'ts': 100.5,
            'orig_bytes': 120.0, 'resp_bytes': 40.0,
            'orig_pkts': 3.0, 'resp_pkts': 1.0,
            'duration': 0.1, 'uid': 'C1'}
    base.update(kw)
    return base


def test_flow_id_stable():
    assert net.flow_id('s02', flow()) == (
        's02:10.77.250.20:40000:10.77.250.10:22')


def test_truth_requires_direction_port_and_window():
    assert net.in_truth(STEP, flow())
    assert not net.in_truth(STEP, flow(dport=4444))
    assert not net.in_truth(STEP, flow(src=net.VICTIM))
    assert not net.in_truth(STEP, flow(ts=95.0))
    assert net.in_truth(STEP, flow(ts=101.2))


def test_candidate_is_network_only():
    s = net.candidate(STEP, flow(), 4, 0.5)
    c = s['candidate']
    assert 'auditd_pid' not in c
    assert c['dport'] == 22
    assert c['bytes_per_pkt'] == 40.0
    assert c['resp_byte_ratio'] == 0.3333
    assert s['context']['n_candidates'] == 4
    assert s['step']['technique'] == 'ssh_brute'


def test_dns_truth_is_victim_to_port_53():
    step = {'step_id': 's06', 'technique': 'dns_exfil',
            'start': 200.0, 'end': 201.0, 'pid': 9}
    f = flow(src=net.VICTIM, dst=net.ATTACKER, dport=53, proto='udp',
             ts=200.5)
    assert net.in_truth(step, f)
    assert not net.in_truth(step, flow(dport=53, src=net.ATTACKER))
