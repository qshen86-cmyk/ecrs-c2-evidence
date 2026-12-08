"""Round 532: hybrid rule/tie-breaker tests (no LLM calls)."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'hyb532', ROOT / 'annotation' / 'round532_hybrid_replay.py')
hyb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hyb)


def rec(flow_id, dport, ts_rel, label, truth=True, src='10.77.250.20'):
    return {
        'run': 'T', 'step_id': 's02', 'technique': 'ssh_brute',
        'flow_id': flow_id, 'truth': truth, 'label': label,
        'sample': {
            'step': {'id': 's02', 'technique': 'ssh_brute',
                     'start': 100.0, 'end': 101.0},
            'candidate': {'flow_id': flow_id, 'src': src, 'dport': dport,
                          'ts_rel': ts_rel},
        },
    }


def test_rule_negative_no_llm():
    rows = hyb.hybrid([rec('a', 8080, 0.0, 'supports_step')])
    assert rows[0]['label'] == 'not_support'
    assert rows[0]['method'] == 'rule_port'


def test_unique_rule_positive_accepts():
    rows = hyb.hybrid([rec('a', 22, 0.0, 'not_support')])
    assert rows[0]['label'] == 'supports_step'
    assert rows[0]['method'] == 'rule_window'


def test_all_inside_group_accepts_without_llm():
    rows = hyb.hybrid([rec('a', 22, 0.0, 'not_support'),
                       rec('b', 22, 0.5, 'not_support')])
    assert all(r['label'] == 'supports_step' for r in rows)
    assert all(r['method'] == 'rule_window' for r in rows)


def test_mixed_group_keeps_recorded_llm_label():
    rows = hyb.hybrid([rec('a', 22, 0.0, 'supports_step'),
                       rec('b', 22, 1.2, 'not_support', truth=False)])
    assert rows[0]['label'] == 'supports_step'
    assert rows[1]['label'] == 'not_support'
    assert all(r['method'] == 'llm' for r in rows)


def test_span_accepts_tight_group():
    rows = hyb.hybrid([rec('a', 22, 0.0, 'not_support'),
                       rec('b', 22, 0.1, 'not_support')], span=0.25)
    assert all(r['label'] == 'supports_step' for r in rows)
    assert all(r['method'] == 'rule_window' for r in rows)


def test_span_sends_wide_group_to_llm():
    rows = hyb.hybrid([rec('a', 22, 0.0, 'supports_step'),
                       rec('b', 22, 0.5, 'not_support', truth=False)],
                      span=0.25)
    assert rows[0]['label'] == 'supports_step'
    assert rows[1]['label'] == 'not_support'
    assert all(r['method'] == 'llm' for r in rows)
