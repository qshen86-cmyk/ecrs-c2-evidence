"""Round 536: cross-step arbitration for overlapping steps.

When the same flow is supported by more than one step, the network-only
hybrid cannot tell which step owns it.  Arbitration:

  * if the 5-tuple is a deterministic chain anchor, keep support only for
    the anchored step and mark the others `ambiguous`;
  * otherwise mark every supporting step `ambiguous`.

This is a partial-identification post-process: it never converts an
ambiguous flow into a confident support.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


def tup(c):
    return (c['src'], int(c.get('sport') or 0), c['dst'],
            int(c['dport'] or 0))


def arbitrate(chain, rows):
    anchor = {}
    for e in chain.get('edges', []):
        if e['status'] == 'identified' and e.get('flow'):
            anchor[tup(e['flow'])] = e['step_id']
    supports = defaultdict(set)
    for r in rows:
        if r['label'] == 'supports_step':
            supports[tup(r['sample']['candidate'])].add(r['step_id'])
    adjusted = []
    for r in rows:
        q = dict(r)
        if q['label'] == 'supports_step':
            t = tup(q['sample']['candidate'])
            if len(supports[t]) > 1:
                if t in anchor and q['step_id'] == anchor[t]:
                    pass
                else:
                    q['label'] = 'ambiguous'
        adjusted.append(q)
    return anchor, supports, adjusted


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--chain', required=True)
    ap.add_argument('--records', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--adjusted', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    chain = json.loads(Path(args.chain).read_text(encoding='utf-8'))
    rows = [json.loads(line) for line in
            Path(args.records).read_text(encoding='utf-8').splitlines()
            if line.strip()]
    anchor, supports, adjusted = arbitrate(chain, rows)

    report = {'support_tuples': len(supports),
              'multi_step_tuples': sum(1 for v in supports.values()
                                       if len(v) > 1),
              'anchor_tuples': len(anchor),
              'ambiguous': sum(1 for r in adjusted
                               if r['label'] == 'ambiguous')}
    by_step = defaultdict(lambda: {'tech': '', 'chain': 0, 'correct': 0,
                                   'cross': 0, 'extra': 0, 'ambiguous': 0})
    for _t, sid in anchor.items():
        by_step[sid]['chain'] += 1
    for r in adjusted:
        sid = r['step_id']
        by_step[sid]['tech'] = r['technique']
        t = tup(r['sample']['candidate'])
        truth = anchor.get(t)
        if r['label'] == 'ambiguous':
            by_step[sid]['ambiguous'] += 1
        elif r['label'] == 'supports_step':
            if truth is None:
                by_step[sid]['extra'] += 1
            elif truth == sid:
                by_step[sid]['correct'] += 1
            else:
                by_step[sid]['cross'] += 1
    steps = []
    for sid in sorted(by_step):
        s = by_step[sid]
        s['missed'] = s['chain'] - s['correct']
        steps.append({'step_id': sid, **s})
    totals = {k: sum(s[k] for s in steps) for k in
              ('chain', 'correct', 'missed', 'cross', 'extra', 'ambiguous')}
    report['overall'] = totals
    report['steps'] = steps
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    if args.adjusted:
        with open(args.adjusted, 'w', encoding='utf-8') as fh:
            for r in adjusted:
                fh.write(json.dumps(r, ensure_ascii=False) + '\n')
    lines = ['# Round 536: overlap arbitration', '',
             f'Chain flows: {totals["chain"]}, correct: '
             f'{totals["correct"]}, missed: {totals["missed"]}, cross: '
             f'{totals["cross"]}, extra: {totals["extra"]}, ambiguous: '
             f'{totals["ambiguous"]}', '',
             '| step | technique | chain | correct | missed | cross | extra | '
             'ambiguous |',
             '|---|---|---:|---:|---:|---:|---:|---:|']
    for s in steps:
        lines.append(f'| {s["step_id"]} | {s["tech"]} | {s["chain"]} | '
                     f'{s["correct"]} | {s["missed"]} | {s["cross"]} | '
                     f'{s["extra"]} | {s["ambiguous"]} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
