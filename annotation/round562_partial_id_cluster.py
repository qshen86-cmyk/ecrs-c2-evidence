"""Round 562: cluster bootstrap for the UWF partial-identification table.

Round 547 resampled entity windows, which the paper's own protocol calls
anti-conservative.  This script resamples capture days instead and reports the
empirical and LP-bound intervals for the agreement cell.

Usage:
  python -I annotation/round562_partial_id_cluster.py --boot 1000
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'r547', ROOT / 'annotation' / 'round547_partial_id_bootstrap.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
OUT = ROOT / 'results' / 'round562_partial_id_cluster'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--boot', type=int, default=1000)
    ap.add_argument('--seed', type=int, default=562)
    ap.add_argument('--a1', type=float, default=0.15)
    ap.add_argument('--b1', type=float, default=0.10)
    ap.add_argument('--a2', type=float, default=0.30)
    ap.add_argument('--b2', type=float, default=0.30)
    args = ap.parse_args()

    rows = []
    with open(ROOT / 'annotation' / 'entity_gt_windows.csv',
              encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            rows.append({'day': r['source'][:10],
                         'window': int(float(r['window'])),
                         'label': r['label'], **R.U.feats(r)})
    by_day = defaultdict(list)
    for r in rows:
        by_day[r['day']].append(r)
    ws = sorted({r['window'] for r in by_day['2024-10-27']})
    keep = set(ws[:len(ws) // 2])
    ref_rows = [r for r in by_day['2024-10-27'] if r['window'] in keep]
    ref_keys = {(r['day'], r['window']) for r in ref_rows}
    ref = R.U.ref_of(ref_rows)
    rng = np.random.default_rng(args.seed)
    report = {'boot': args.boot, 'seed': args.seed, 'roles': {}}

    for role in ('scanner', 'exfil'):
        q1 = R.U.q95([R.U.score(r, ref)[role] for r in ref_rows])
        q2 = R.U.q95([r[R.U.ROLE_FEATURE[role]] for r in ref_rows])
        day_pool = defaultdict(list)
        for r in rows:
            if (r['day'], r['window']) in ref_keys:
                continue
            if r['label'] not in ('benign', role):
                continue
            s1 = int(R.U.score(r, ref)[role] >= q1)
            s2 = int(r[R.U.ROLE_FEATURE[role]] >= q2)
            day_pool[r['day']].append((s1, s2, int(r['label'] == role)))
        days = sorted(day_pool)
        full_pool = [x for d in days for x in day_pool[d]]
        p, emp = R.cell_stats(full_pool)
        full = {}
        for s1, s2 in ((1, 1), (1, 0), (0, 1), (0, 0)):
            b = R.PID.cell_bounds(p, args.a1, args.b1, args.a2, args.b2,
                                  s1, s2)
            full[f'{s1}{s2}'] = {'empirical': emp.get((s1, s2)),
                                 'bound': b}
        lower = defaultdict(list)
        upper = defaultdict(list)
        empv = defaultdict(list)
        for _ in range(args.boot):
            pick = rng.choice(len(days), len(days), replace=True)
            sample = [x for i in pick for x in day_pool[days[i]]]
            bp, be = R.cell_stats(sample)
            for s1, s2 in ((1, 1), (0, 1)):
                b = R.PID.cell_bounds(bp, args.a1, args.b1, args.a2,
                                      args.b2, s1, s2)
                if b:
                    lower[f'{s1}{s2}'].append(b['lower'])
                    upper[f'{s1}{s2}'].append(b['upper'])
                if be.get((s1, s2)) is not None:
                    empv[f'{s1}{s2}'].append(be[(s1, s2)])
        ci = {}
        for cell in ('11', '01'):
            ci[cell] = {}
            for name, vals in (('lower', lower[cell]),
                               ('upper', upper[cell]),
                               ('empirical', empv[cell])):
                ci[cell][name] = ([round(float(x), 4) for x in
                                   np.quantile(vals, [0.025, 0.975])]
                                  if vals else None)
        report['roles'][role] = {'days': days, 'n': len(full_pool),
                                 'full': full, 'cluster_ci': ci}
        print(role, json.dumps(report['roles'][role]), flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 562: cluster bootstrap for partial identification', '',
             f'B={args.boot}, seed={args.seed}; clusters are capture days.', '',
             '| role | cell | empirical | cluster 95% CI | LP lower | lower 95% CI |',
             '|---|---|---:|---|---:|---|']
    for role, m in report['roles'].items():
        for cell in ('11', '01'):
            f = m['full'][cell]
            lines.append(
                f"| {role} | {cell} | {f['empirical']} | "
                f"{m['cluster_ci'][cell]['empirical']} | "
                f"{f['bound']['lower'] if f['bound'] else None} | "
                f"{m['cluster_ci'][cell]['lower']} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
