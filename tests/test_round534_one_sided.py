"""Round 534: one-sided-syscall status logic tests."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'one534', ROOT / 'annotation' / 'round534_one_sided.py')
one = importlib.util.module_from_spec(spec)
spec.loader.exec_module(one)


def row(step, tech, anchor=True, truth=True, label='supports_step'):
    return {'run': 'T', 'step_id': step, 'technique': tech,
            'anchor': anchor, 'truth': truth, 'label': label}


def statuses(cond):
    rows = [row('s01', 'recon'), row('s05', 'reverse_shell')]
    return {s['step_id']: s['status'] for s in one.analyse(rows, cond)}


def test_both_sides_identified():
    assert statuses('both') == {'s01': 'identified', 's05': 'identified'}


def test_attacker_only_keeps_attacker_anchor():
    assert statuses('attacker_only') == {'s01': 'identified', 's05': 'silver'}


def test_victim_only_keeps_victim_anchor():
    assert statuses('victim_only') == {'s01': 'silver', 's05': 'identified'}


def test_no_support_becomes_candidate():
    rows = [row('s01', 'recon', label='not_support')]
    out = one.analyse(rows, 'both')
    assert out[0]['status'] == 'candidate'
