"""Round 536: cross-step arbitration tests."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'arb536', ROOT / 'annotation' / 'round536_arbitrate.py')
arb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arb)


def flow(sport=1000, dport=22):
    return {'src': '10.0.0.1', 'sport': sport, 'dst': '10.0.0.2',
            'dport': dport}


def row(step, f, label='supports_step'):
    return {'step_id': step, 'technique': 'x', 'label': label,
            'sample': {'candidate': f}}


def test_anchor_resolves_cross_step_support():
    chain = {'edges': [{'status': 'identified', 'step_id': 's01',
                        'flow': flow(1000, 8080)}]}
    rows = [row('s01', flow(1000, 8080)), row('s02', flow(1000, 8080)),
            row('s01', flow(2000, 22)), row('s02', flow(2000, 22))]
    _anchor, _supports, out = arb.arbitrate(chain, rows)
    assert out[0]['label'] == 'supports_step'
    assert out[1]['label'] == 'ambiguous'
    assert out[2]['label'] == 'ambiguous'
    assert out[3]['label'] == 'ambiguous'


def test_unanchored_unique_support_kept():
    chain = {'edges': []}
    rows = [row('s01', flow(3000, 53))]
    _anchor, _supports, out = arb.arbitrate(chain, rows)
    assert out[0]['label'] == 'supports_step'
