"""Round 541: partial-identification bounds on real UWF windows.

Two sources for a role:
  S1 = ECRS role score at the 95th percentile of a benign reference;
  S2 = a single-feature rule at the 95th percentile of the same reference
       (scanner: peers_out; exfil: bytes_per_flow).

Truth T is the dataset label (benign vs role).  The observed 2x2 table is
used in the Round540 LP; the bounds are conditional on source TPR/FPR
assumptions, not on conditional independence.
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    'pid540', ROOT / 'annotation' / 'round540_partial_id.py')
PID = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(PID)

FEATS = ('ports_out', 'peers_out', 'bytes_out', 'bytes_per_flow',
         'resp_ratio')
ROLE_FEATURE = {'scanner': 'peers_out', 'exfil': 'bytes_per_flow'}


def fnum(r, key):
    try:
        return float(r.get(key, ''))
    except (TypeError, ValueError):
        return 0.0


def feats(r):
    return {k: fnum(r, k) for k in FEATS}


def ref_of(rows):
    return {k: np.sort(np.asarray([r[k] for r in rows], dtype=float))
            for k in FEATS}


def pct(x, ref):
    return float(np.searchsorted(ref, x, side='left')) / len(ref)


def score(r, ref):
    p = {k: pct(r[k], ref[k]) for k in FEATS}
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
    }


def q95(vals):
    return float(np.quantile(np.asarray(vals, dtype=float), 0.95))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--csv', default=str(ROOT / 'annotation' /
                                        'entity_gt_windows.csv'))
    ap.add_argument('--a1', type=float, default=0.15)
    ap.add_argument('--b1', type=float, default=0.10)
    ap.add_argument('--a2', type=float, default=0.30)
    ap.add_argument('--b2', type=float, default=0.30)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    rows = []
    with open(args.csv, encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            day = r['source'][:10]
            rows.append({'day': day, 'window': int(float(r['window'])),
                         'label': r['label'], **feats(r)})
    by_day = defaultdict(list)
    for r in rows:
        by_day[r['day']].append(r)
    ws = sorted({r['window'] for r in by_day['2024-10-27']})
    keep = set(ws[:len(ws) // 2])
    ref_rows = [r for r in by_day['2024-10-27'] if r['window'] in keep]
    ref = ref_of(ref_rows)
    ref_scores = {role: [score(r, ref)[role] for r in ref_rows]
                  for role in ('scanner', 'exfil')}
    q1 = {role: q95(ref_scores[role]) for role in ref_scores}
    q2 = {role: q95([r[ROLE_FEATURE[role]] for r in ref_rows])
          for role in ref_scores}

    report = {'reference_rows': len(ref_rows), 'roles': {}}
    for role in ('scanner', 'exfil'):
        pool = [r for r in rows
                if r not in ref_rows and r['label'] in ('benign', role)]
        cells = defaultdict(lambda: {'n': 0, 'pos': 0})
        for r in pool:
            s1 = int(score(r, ref)[role] >= q1[role])
            s2 = int(r[ROLE_FEATURE[role]] >= q2[role])
            cells[(s1, s2)]['n'] += 1
            cells[(s1, s2)]['pos'] += int(r['label'] == role)
        n = len(pool)
        p = {k: v['n'] / n for k, v in cells.items()}
        empirical = {f'{k[0]}{k[1]}': (v['pos'] / v['n'] if v['n'] else None)
                     for k, v in cells.items()}
        bounds = {}
        for s1, s2 in ((1, 1), (1, 0), (0, 1), (0, 0)):
            bounds[f'{s1}{s2}'] = PID.cell_bounds(
                p, args.a1, args.b1, args.a2, args.b2, s1, s2)
        report['roles'][role] = {
            'n': n, 'q1': q1[role], 'q2': q2[role],
            'joint': {f'{k[0]}{k[1]}': p.get(k, 0.0)
                      for k in ((1, 1), (1, 0), (0, 1), (0, 0))},
            'empirical_precision': empirical,
            'bounds': bounds,
        }

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 541: partial identification on UWF', '',
             f'Anchor/ECRS bounds a1={args.a1}, b1={args.b1}; '
             f'feature rule a2={args.a2}, b2={args.b2}', '',
             '| role | cell | n | empirical P(T=1) | lower | upper |',
             '|---|---|---:|---:|---:|---:|']
    labels = {'11': 'both (identified)', '10': 'ECRS only',
              '01': 'rule only (silver)', '00': 'neither'}
    for role, m in report['roles'].items():
        for cell in ('11', '10', '01', '00'):
            b = m['bounds'].get(cell)
            fmt = lambda x: '-' if x is None else f'{x:.3f}'
            lines.append(
                f'| {role} | {cell} {labels[cell]} | '
                f'{int(round(m["joint"].get(cell, 0.0) * m["n"]))} | '
                f'{fmt(m["empirical_precision"].get(cell))} | '
                f'{fmt(b["lower"] if b else None)} | '
                f'{fmt(b["upper"] if b else None)} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps({role: {'n': m['n'], 'q1': m['q1'], 'q2': m['q2'],
                             'joint': m['joint'],
                             'empirical': m['empirical_precision']}
                      for role, m in report['roles'].items()},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
