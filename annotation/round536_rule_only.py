"""Round 536: deterministic-only baseline for overlapping steps.

Same candidate pool and span rule as Round532, but a mixed same-port group
is labelled `unknown` instead of being sent to the LLM.  This isolates what
the deterministic layer alone can do.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'net531', ROOT / 'annotation' / 'round531_network_only_annotation.py')
NET = importlib.util.module_from_spec(spec)
spec.loader.exec_module(NET)
B526 = NET.B526


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-dir', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--window', type=float, default=0.5)
    ap.add_argument('--span', type=float, default=0.25)
    args = ap.parse_args()

    run = Path(args.run_dir)
    steps = B526.load_steps(run / 'steps.csv')
    flows = B526.load_zeek(run / 'conn.tsv')
    chain = json.loads((run / 'chain.json').read_text(encoding='utf-8'))
    anchor = defaultdict(set)
    for e in chain.get('edges', []):
        if e['status'] == 'identified' and e.get('flow'):
            anchor[e['step_id']].add(NET.flow_id(e['step_id'], e['flow']))

    records = []
    for step in steps:
        spec_ = NET.EXPECTED.get(step['technique'])
        pool = [f for f in flows
                if step['start'] - args.window <= f['ts']
                <= step['end'] + args.window]
        groups = defaultdict(list)
        labels = {}
        for f in pool:
            fid = NET.flow_id(step['step_id'], f)
            if not spec_ or f['src'] != spec_['src'] or \
                    f['dport'] not in spec_['ports']:
                labels[fid] = 'not_support'
            else:
                groups[f['dport']].append(f)
        for _dp, fs in groups.items():
            span = max(x['ts'] for x in fs) - min(x['ts'] for x in fs)
            label = 'supports_step' if span <= args.span else 'unknown'
            for f in fs:
                labels[NET.flow_id(step['step_id'], f)] = label
        for f in pool:
            fid = NET.flow_id(step['step_id'], f)
            sample = NET.candidate(step, f, len(pool), args.window)
            records.append({
                'run': run.name, 'step_id': step['step_id'],
                'technique': step['technique'], 'flow_id': fid,
                'truth': NET.in_truth(step, f),
                'anchor': fid in anchor.get(step['step_id'], set()),
                'label': labels[fid], 'method': 'rule_span',
                'votes': [], 'errors': [], 'sample': sample,
            })
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'w', encoding='utf-8') as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False) + '\n')
    print(f'wrote {len(records)} rule-only records -> {out}')


if __name__ == '__main__':
    main()
