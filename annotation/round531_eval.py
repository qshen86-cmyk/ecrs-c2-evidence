"""Round 531 evaluation: LLM vs a port-only rule on network-only candidates.

Reads one or more JSONL files produced by
round531_network_only_annotation.py.  The port-only rule predicts
"supports" when the flow direction and destination port match the step
technique, ignoring timing; it is the naive baseline the LLM must beat by
using relative time and traffic features.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'net531', Path(__file__).with_name('round531_network_only_annotation.py'))
_net = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_net)
EXPECTED = _net.EXPECTED


def metrics(rows, pred):
    tp = fp = fn = tn = unk = 0
    for r in rows:
        y = bool(r['truth'])
        p = pred(r)
        if p is None:
            unk += 1
            if y:
                fn += 1
        elif p and y:
            tp += 1
        elif p and not y:
            fp += 1
        elif not p and y:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn, 'unknown': unk,
            'precision': precision, 'recall': recall,
            'f1': (2 * precision * recall / (precision + recall)
                   if precision and recall else None)}


def llm_pred(r):
    return (True if r['label'] == 'supports_step'
            else None if r['label'] == 'unknown' else False)


def rule_pred(r):
    spec = EXPECTED.get(r['technique'])
    if not spec:
        return False
    c = r['sample']['candidate']
    return c['src'] == spec['src'] and c['dport'] in spec['ports']


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--records', nargs='+', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    rows = []
    for path in args.records:
        rows.extend(json.loads(line) for line in
                    Path(path).read_text(encoding='utf-8').splitlines()
                    if line.strip())

    def block(rs):
        return {'samples': len(rs),
                'truth': sum(1 for r in rs if r['truth']),
                'llm': metrics(rs, llm_pred),
                'rule_port_only': metrics(rs, rule_pred)}

    overall = block(rows)
    by_run = defaultdict(list)
    for r in rows:
        by_run[r['run']].append(r)
    runs = [dict(run=name, **block(rs)) for name, rs in sorted(by_run.items())]

    by_step = defaultdict(list)
    for r in rows:
        by_step[(r['run'], r['step_id'])].append(r)
    steps = []
    for (run, sid), rs in sorted(by_step.items()):
        steps.append({
            'run': run, 'step_id': sid, 'technique': rs[0]['technique'],
            'candidates': len(rs),
            'truth': sum(1 for r in rs if r['truth']),
            'llm': metrics(rs, llm_pred),
            'rule_port_only': metrics(rs, rule_pred),
        })
    report = {'overall': overall, 'runs': runs, 'steps': steps}
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    fmt = lambda x: '-' if x is None else f'{x:.3f}'
    lines = ['# Round 531 network-only annotation', '',
             f'Samples: {overall["samples"]}, truth flows: '
             f'{overall["truth"]}', '',
             '| scope | samples | truth | method | TP | FP | FN | unknown | '
             'precision | recall | F1 |',
             '|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|']
    for name, m in [('all', overall)] + [(r['run'], r) for r in runs]:
        for method in ('rule_port_only', 'llm'):
            x = m[method]
            lines.append(
                f'| {name} | {m["samples"]} | {m["truth"]} | {method} | '
                f'{x["tp"]} | {x["fp"]} | {x["fn"]} | {x["unknown"]} | '
                f'{fmt(x["precision"])} | {fmt(x["recall"])} | '
                f'{fmt(x["f1"])} |')
    lines += ['', '## Per step', '',
              '| run | step | technique | cand. | truth | LLM TP/FP/FN | '
              'LLM P/R | rule TP/FP/FN | rule P/R |',
              '|---|---|---|---:|---:|---|---|---|---|']
    for s in steps:
        l, r = s['llm'], s['rule_port_only']
        lines.append(
            f'| {s["run"]} | {s["step_id"]} | {s["technique"]} | '
            f'{s["candidates"]} | {s["truth"]} | '
            f'{l["tp"]}/{l["fp"]}/{l["fn"]} | '
            f'{fmt(l["precision"])}/{fmt(l["recall"])} | '
            f'{r["tp"]}/{r["fp"]}/{r["fn"]} | '
            f'{fmt(r["precision"])}/{fmt(r["recall"])} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(overall, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
