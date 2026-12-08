"""Round 547: bootstrap confidence intervals for UWF partial-ID bounds.

The LP bounds are conditional on fixed source-error assumptions; this adds
sampling uncertainty by resampling entity windows and recomputing the
observed 2x2 table and the LP bounds.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


U = load('uwf541', ROOT / 'annotation' / 'round541_partial_id_uwf.py')
PID = load('pid540', ROOT / 'annotation' / 'round540_partial_id.py')


def cell_stats(pool):
    p = defaultdict(float)
    pos = defaultdict(int)
    n = len(pool)
    for s1, s2, t in pool:
        p[(s1, s2)] += 1.0 / n
        pos[(s1, s2)] += t
    emp = {k: (pos[k] / (p[k] * n) if p[k] else None) for k in p}
    return p, emp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--csv', default=str(ROOT / 'annotation' /
                                        'entity_gt_windows.csv'))
    ap.add_argument('--boot', type=int, default=200)
    ap.add_argument('--a1', type=float, default=0.15)
    ap.add_argument('--b1', type=float, default=0.10)
    ap.add_argument('--a2', type=float, default=0.30)
    ap.add_argument('--b2', type=float, default=0.30)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    rows = []
    with open(args.csv, encoding='utf-8', newline='') as fh:
        import csv as _csv
        for r in _csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            rows.append({'day': r['source'][:10],
                         'window': int(float(r['window'])),
                         'label': r['label'], **U.feats(r)})
    by_day = defaultdict(list)
    for r in rows:
        by_day[r['day']].append(r)
    ws = sorted({r['window'] for r in by_day['2024-10-27']})
    keep = set(ws[:len(ws) // 2])
    ref_rows = [r for r in by_day['2024-10-27'] if r['window'] in keep]
    ref_keys = {(r['day'], r['window']) for r in ref_rows}
    ref = U.ref_of(ref_rows)
    q1 = {role: U.q95([U.score(r, ref)[role] for r in ref_rows])
          for role in ('scanner', 'exfil')}
    q2 = {role: U.q95([r[U.ROLE_FEATURE[role]] for r in ref_rows])
          for role in ('scanner', 'exfil')}
    rng = np.random.default_rng(547)

    report = {'boot': args.boot, 'roles': {}}
    for role in ('scanner', 'exfil'):
        pool = []
        for r in rows:
            if (r['day'], r['window']) in ref_keys:
                continue
            if r['label'] not in ('benign', role):
                continue
            s1 = int(U.score(r, ref)[role] >= q1[role])
            s2 = int(r[U.ROLE_FEATURE[role]] >= q2[role])
            pool.append((s1, s2, int(r['label'] == role)))
        p, emp = cell_stats(pool)
        full = {}
        for s1, s2 in ((1, 1), (1, 0), (0, 1), (0, 0)):
            b = PID.cell_bounds(p, args.a1, args.b1, args.a2, args.b2,
                                s1, s2)
            full[f'{s1}{s2}'] = {'empirical': emp.get((s1, s2)),
                                 'bound': b}
        lower = defaultdict(list)
        upper = defaultdict(list)
        emp_boot = defaultdict(list)
        n = len(pool)
        for _ in range(args.boot):
            idx = rng.integers(0, n, n)
            sample = [pool[i] for i in idx]
            bp, be = cell_stats(sample)
            for s1, s2 in ((1, 1), (0, 1)):
                b = PID.cell_bounds(bp, args.a1, args.b1, args.a2,
                                    args.b2, s1, s2)
                if b:
                    lower[f'{s1}{s2}'].append(b['lower'])
                    upper[f'{s1}{s2}'].append(b['upper'])
                if be.get((s1, s2)) is not None:
                    emp_boot[f'{s1}{s2}'].append(be[(s1, s2)])
        ci = {}
        for cell in ('11', '01'):
            ci[cell] = {}
            for name, vals in (('lower', lower[cell]),
                               ('upper', upper[cell]),
                               ('empirical', emp_boot[cell])):
                ci[cell][name] = ([round(float(x), 4) for x in
                                   np.quantile(vals, [0.025, 0.975])]
                                  if vals else None)
        report['roles'][role] = {'n': n, 'full': full, 'bootstrap_ci': ci}

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 547: bootstrap CIs for UWF partial identification', '',
             f'Bootstraps: {args.boot}, a1={args.a1}, b1={args.b1}, '
             f'a2={args.a2}, b2={args.b2}', '',
             '| role | cell | empirical | 95% empirical CI | bound | '
             '95% bound CI |', '|---|---|---:|---|---|---|']
    def fmt(x):
        return '-' if x is None else f'{x:.3f}'

    for role, m in report['roles'].items():
        for cell in ('11', '01'):
            f = m['full'][cell]
            ci = m['bootstrap_ci'][cell]
            b = f['bound']
            bound = (f'[{fmt(b["lower"])}, {fmt(b["upper"])}]'
                     if b else '-')
            ci_b = (f'[{ci["lower"]}, {ci["upper"]}]'
                    if ci.get('lower') else '-')
            lines.append(
                f'| {role} | {cell} | {fmt(f["empirical"])} | '
                f'{ci["empirical"]} | {bound} | {ci_b} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
