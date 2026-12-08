"""Round 532 replay: apply the hybrid rule to existing Round531 records.

No new LLM calls.  The recorded LLM decision is used only for
rule-positive, same-port groups that mix in-window and out-of-window
flows; everything else is decided by the deterministic rule.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NET = load('net531', ROOT / 'annotation' /
           'round531_network_only_annotation.py')
EV = load('ev531', ROOT / 'annotation' / 'round531_eval.py')


def hybrid(rows, tol=0.0, span=0.0):
    for r in rows:
        spec = NET.EXPECTED.get(r['technique'])
        c = r['sample']['candidate']
        r['_rule_pos'] = bool(
            spec and c['src'] == spec['src']
            and c['dport'] in spec['ports'])
        start, end = r['sample']['step']['start'], r['sample']['step']['end']
        r['_inside'] = (-0.05 - tol <= c['ts_rel']
                        <= (end - start) + 0.1 + tol)

    groups = defaultdict(list)
    for r in rows:
        if r['_rule_pos']:
            groups[(r['run'], r['step_id'], r['sample']['candidate']['dport'])
                   ].append(r)
    accept = {}
    for k, v in groups.items():
        if span > 0:
            ts = [x['sample']['candidate']['ts_rel'] for x in v]
            accept[k] = (max(ts) - min(ts)) <= span
        else:
            accept[k] = all(x['_inside'] for x in v)

    out = []
    for r in rows:
        key = (r['run'], r['step_id'], r['sample']['candidate']['dport'])
        if not r['_rule_pos']:
            label, method = 'not_support', 'rule_port'
        elif accept.get(key, False):
            label, method = 'supports_step', 'rule_window'
        else:
            label, method = r['label'], 'llm'
        q = dict(r)
        q['label'] = label
        q['method'] = method
        out.append(q)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--records', nargs='+', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    ap.add_argument('--tolerance', type=float, default=0.0)
    ap.add_argument('--span', type=float, default=0.0)
    args = ap.parse_args()
    rows = []
    for p in args.records:
        rows.extend(json.loads(line) for line in
                    Path(p).read_text(encoding='utf-8').splitlines()
                    if line.strip())
    rows = hybrid(rows, args.tolerance, args.span)
    overall = EV.metrics(rows, EV.llm_pred)
    by_run = defaultdict(list)
    for r in rows:
        by_run[r['run']].append(r)
    report = {'overall': overall,
              'runs': {k: EV.metrics(v, EV.llm_pred)
                       for k, v in sorted(by_run.items())},
              'samples': len(rows),
              'truth': sum(1 for r in rows if r['truth']),
              'llm_reused': sum(1 for r in rows if r['method'] == 'llm')}
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    fmt = lambda x: '-' if x is None else f'{x:.3f}'
    lines = ['# Round 532 hybrid replay', '',
             f'Samples: {report["samples"]}, truth: {report["truth"]}, '
             f'LLM-reused flows: {report["llm_reused"]}', '',
             '| scope | TP | FP | FN | unknown | precision | recall | F1 |',
             '|---|---:|---:|---:|---:|---:|---:|---:|']
    for name, m in [('all', overall)] + list(report['runs'].items()):
        lines.append(f'| {name} | {m["tp"]} | {m["fp"]} | {m["fn"]} | '
                     f'{m["unknown"]} | {fmt(m["precision"])} | '
                     f'{fmt(m["recall"])} | {fmt(m["f1"])} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
