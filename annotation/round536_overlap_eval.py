"""Round 536: evaluate hybrid attribution on overlapping steps.

Ground truth is the deterministic chain's identified flow set per step.
For each hybrid record, match by the 5-tuple (ignoring the step prefix) to
the chain flow, then classify:

  correct  chain flow supported under its own step
  missed   chain flow present but not supported under its own step
  cross    chain flow of step A supported under step B
  extra    support for a tuple not in the chain set (unlabelled attempt)
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


def tuple_of(src, sport, dst, dport):
    return (src, int(sport or 0), dst, int(dport or 0))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--chain', required=True)
    ap.add_argument('--records', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    chain = json.loads(Path(args.chain).read_text(encoding='utf-8'))
    chain_map = {}
    for e in chain.get('edges', []):
        if e['status'] != 'identified' or not e.get('flow'):
            continue
        f = e['flow']
        chain_map[tuple_of(f['src'], f.get('sport'), f['dst'], f['dport'])] = e['step_id']

    rows = [json.loads(line) for line in
            Path(args.records).read_text(encoding='utf-8').splitlines()
            if line.strip()]

    by_step = defaultdict(lambda: {'chain': 0, 'correct': 0, 'missed': 0,
                                   'cross': 0, 'extra': 0, 'tech': ''})
    for _t, sid in chain_map.items():
        by_step[sid]['chain'] += 1
    cross_pairs = []
    for r in rows:
        tech = r['technique']
        sid = r['step_id']
        c = r['sample']['candidate']
        t = tuple_of(c['src'], c.get('sport'), c['dst'], c['dport'])
        by_step[sid]['tech'] = tech
        truth_step = chain_map.get(t)
        support = r['label'] == 'supports_step'
        if truth_step is None:
            if support:
                by_step[sid]['extra'] += 1
            continue
        if sid == truth_step:
            if support:
                by_step[sid]['correct'] += 1
        elif support:
            by_step[sid]['cross'] += 1
            cross_pairs.append({'step': sid, 'truth_step': truth_step,
                                'flow': t, 'label': r['label']})

    steps = []
    for sid in sorted(by_step):
        s = by_step[sid]
        s['missed'] = s['chain'] - s['correct']
        steps.append({'step_id': sid, **s,
                      'resolved': bool(s['chain'] and s['correct'])})
    totals = {k: sum(s[k] for s in steps) for k in
              ('chain', 'correct', 'missed', 'cross', 'extra')}
    totals['chain_steps'] = sum(1 for s in steps if s['chain'])
    totals['resolved_steps'] = sum(1 for s in steps if s['resolved'])
    report = {'overall': totals, 'steps': steps,
              'cross_pairs': cross_pairs}
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 536: overlapping-step attribution', '',
             f'Chain flows: {totals["chain"]}, correct: '
             f'{totals["correct"]}, missed: {totals["missed"]}, '
             f'cross: {totals["cross"]}, extra support: '
             f'{totals["extra"]}', '',
             '| step | technique | chain | correct | missed | cross | extra | '
             'resolved |',
             '|---|---|---:|---:|---:|---:|---:|---|']
    for s in steps:
        lines.append(
            f'| {s["step_id"]} | {s["tech"]} | {s["chain"]} | '
            f'{s["correct"]} | {s["missed"]} | {s["cross"]} | '
            f'{s["extra"]} | {"yes" if s["resolved"] else "no"} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(totals, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
