"""Round 532: deterministic prefilter + LLM only for genuine ambiguity.

Rule:
  1. direction or destination port does not match the technique
     -> not_support, no LLM;
  2. rule-positive flows grouped by destination port;
     if every flow in the group lies inside the step execution window
     (`start-0.05 .. end+0.1`), accept the whole group -> support, no LLM;
  3. otherwise (the group mixes in-window and out-of-window flows, i.e.
     a same-port ambiguity) ask the Round527 3-role annotator.

The LLM therefore only sees same-direction, same-port, mixed-timing
groups, which is the only place Round531 showed it adding value.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NET = load_module('net531', ROOT / 'annotation' /
                  'round531_network_only_annotation.py')
ANN = NET.ANN
B526 = NET.B526


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-dir', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--summary', default=None)
    ap.add_argument('--model', default='deepseek-flash')
    ap.add_argument('--window', type=float, default=0.5)
    ap.add_argument('--tolerance', type=float, default=0.0,
                    help='extra slack on both sides of the step window')
    ap.add_argument('--span', type=float, default=0.0,
                    help='if >0, accept a same-port group when its first-packet '
                         'span is <= this value (clock-skew invariant)')
    ap.add_argument('--steps', default=None,
                    help='jittered/observed step file (default run steps.csv)')
    ap.add_argument('--truth-steps', default=None,
                    help='original step file for truth (default same)')
    args = ap.parse_args()

    run = Path(args.run_dir)
    steps = B526.load_steps(Path(args.steps) if args.steps
                            else run / 'steps.csv')
    truth_steps = (B526.load_steps(Path(args.truth_steps))
                   if args.truth_steps else steps)
    truth_by_id = {s['step_id']: s for s in truth_steps}
    flows = B526.load_zeek(run / 'conn.tsv')
    chain = json.loads((run / 'chain.json').read_text(encoding='utf-8'))
    anchor_ids = defaultdict(set)
    for e in chain.get('edges', []):
        if e['status'] == 'identified' and e.get('flow'):
            f = e['flow']
            anchor_ids[e['step_id']].add(NET.flow_id(e['step_id'], f))

    def call(prompt):
        text, _err = NET.call_claude(prompt, args.model)
        return text or '{}'

    records = []
    n_llm = 0
    for step in steps:
        spec = NET.EXPECTED.get(step['technique'])
        pool = [f for f in flows
                if step['start'] - args.window <= f['ts']
                <= step['end'] + args.window]
        decisions = {}
        groups = defaultdict(list)
        for f in pool:
            fid = NET.flow_id(step['step_id'], f)
            if not spec or f['src'] != spec['src'] or \
                    f['dport'] not in spec['ports']:
                decisions[fid] = ('not_support', 'rule_port', [])
            else:
                groups[f['dport']].append(f)

        for _dport, fs in groups.items():
            inside_all = all(
                step['start'] - 0.05 - args.tolerance <= f['ts']
                <= step['end'] + 0.1 + args.tolerance for f in fs)
            if args.span > 0:
                span = max(f['ts'] for f in fs) - min(f['ts'] for f in fs)
                accept = span <= args.span
            else:
                accept = inside_all
            if accept:
                for f in fs:
                    decisions[NET.flow_id(step['step_id'], f)] = (
                        'supports_step', 'rule_window', [])
                continue
            # Mixed timing inside a same-port group: genuine ambiguity.
            for f in fs:
                sample = NET.candidate(step, f, len(pool), args.window)
                rec = ANN.annotate(sample, call, call)
                decisions[sample['candidate']['flow_id']] = (
                    rec['label'], 'llm', rec)
                n_llm += 1

        for f in pool:
            fid = NET.flow_id(step['step_id'], f)
            label, method, extra = decisions[fid]
            sample = NET.candidate(step, f, len(pool), args.window)
            rec = {
                'run': run.name, 'step_id': step['step_id'],
                'technique': step['technique'], 'flow_id': fid,
                'truth': NET.in_truth(
                    truth_by_id.get(step['step_id'], step), f),
                'anchor': fid in anchor_ids.get(step['step_id'], set()),
                'label': label, 'method': method,
                'votes': extra.get('votes', []) if isinstance(extra, dict)
                else [],
                'errors': extra.get('errors', []) if isinstance(extra, dict)
                else [],
                'sample': sample,
            }
            records.append(rec)

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'w', encoding='utf-8') as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + '\n')

    truth = sum(1 for r in records if r['truth'])
    tp = sum(1 for r in records
             if r['truth'] and r['label'] == 'supports_step')
    fp = sum(1 for r in records
             if not r['truth'] and r['label'] == 'supports_step')
    unknown = sum(1 for r in records if r['label'] == 'unknown')
    summary = {
        'run': run.name, 'samples': len(records), 'truth': truth,
        'tp': tp, 'fp': fp, 'fn': truth - tp, 'unknown': unknown,
        'precision': tp / (tp + fp) if tp + fp else None,
        'recall': tp / truth if truth else None,
        'llm_calls': n_llm,
        'rule_port': sum(1 for r in records if r['method'] == 'rule_port'),
        'rule_window': sum(1 for r in records
                           if r['method'] == 'rule_window'),
        'llm': n_llm,
    }
    if args.summary:
        Path(args.summary).write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
