"""Round 566: sensitivity of UWF partial-identification bounds to source errors.

The LP bound is conditional on the anchor and second-source TPR/FPR
assumptions.  The paper fixes anchor TPR >= 0.85 / FPR <= 0.10 (a1=0.15,
b1=0.10) and second-source TPR >= 0.70 / FPR <= 0.30 (a2=0.30, b2=0.30), but
does not sweep them.  This script recomputes the UWF scanner and exfil 2x2
tables and evaluates the LP lower bound for the agreement cell (S1=1, S2=1)
over a grid of source-error assumptions.

Usage:
  python -I annotation/round566_lp_sensitivity.py
"""
from __future__ import annotations

import csv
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


R = load('r547', ROOT / 'annotation' / 'round547_partial_id_bootstrap.py')
OUT = ROOT / 'results' / 'round566_lp_sensitivity'
BASE = (0.15, 0.10, 0.30, 0.30)
A1 = [0.05, 0.10, 0.15, 0.20, 0.30]   # anchor TPR >= 1-a1
B1 = [0.05, 0.10, 0.15, 0.20]         # anchor FPR <= b1
A2 = [0.20, 0.30, 0.40]               # second-source TPR >= 1-a2
B2 = [0.20, 0.30, 0.40, 0.50, 0.60, 0.70]  # second-source FPR <= b2


def setup_pools():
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
    q1 = {role: R.U.q95([R.U.score(r, ref)[role] for r in ref_rows])
          for role in ('scanner', 'exfil')}
    q2 = {role: R.U.q95([r[R.U.ROLE_FEATURE[role]] for r in ref_rows])
          for role in ('scanner', 'exfil')}
    pools = {}
    for role in ('scanner', 'exfil'):
        pool = []
        for r in rows:
            if (r['day'], r['window']) in ref_keys:
                continue
            if r['label'] not in ('benign', role):
                continue
            s1 = int(R.U.score(r, ref)[role] >= q1[role])
            s2 = int(r[R.U.ROLE_FEATURE[role]] >= q2[role])
            pool.append((s1, s2, int(r['label'] == role)))
        pools[role] = pool
    return pools


def main():
    pools = setup_pools()
    report = {'grid': {'a1': A1, 'b1': B1, 'a2': A2, 'b2': B2},
              'baseline': {'a1': BASE[0], 'b1': BASE[1],
                           'a2': BASE[2], 'b2': BASE[3]},
              'roles': {}}
    for role, pool in pools.items():
        p, emp = R.cell_stats(pool)
        base = R.PID.cell_bounds(p, *BASE, 1, 1)
        grid = []
        for a1 in A1:
            for b1 in B1:
                for a2 in A2:
                    for b2 in B2:
                        b = R.PID.cell_bounds(p, a1, b1, a2, b2, 1, 1)
                        if b:
                            grid.append({'a1': a1, 'b1': b1, 'a2': a2,
                                         'b2': b2,
                                         'lower': round(b['lower'], 4),
                                         'upper': round(b['upper'], 4)})
        certified = [g for g in grid if g['lower'] >= 0.9]
        strict = [g for g in grid if (g['a1'], g['b1'], g['a2'], g['b2'])
                  == (0.05, 0.05, 0.20, 0.20)]
        loose = [g for g in grid if (g['a1'], g['b1'], g['a2'], g['b2'])
                 == (0.30, 0.20, 0.40, 0.40)]
        block = {
            'n': len(pool),
            'empirical': round(emp.get((1, 1)), 4) if emp.get((1, 1)) is not None else None,
            'baseline_lower': round(base['lower'], 4) if base else None,
            'baseline_upper': round(base['upper'], 4) if base else None,
            'grid_min_lower': min(g['lower'] for g in grid),
            'grid_max_lower': max(g['lower'] for g in grid),
            'n_certified': len(certified),
            'n_grid': len(grid),
            'strict_assumptions': strict[0] if strict else None,
            'loose_assumptions': loose[0] if loose else None,
            'certified_examples': certified[:8],
            'grid': grid,
        }
        # A compact 5x4 table at the paper's second-source assumptions.
        compact = {}
        for a1 in A1:
            for b1 in B1:
                b = R.PID.cell_bounds(p, a1, b1, BASE[2], BASE[3], 1, 1)
                compact[f'a1={a1},b1={b1}'] = round(b['lower'], 4) if b else None
        block['compact_anchor_sweep'] = compact
        report['roles'][role] = block
        print(role, json.dumps({k: v for k, v in block.items()
                                if k != 'grid'}, ensure_ascii=False), flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 566: LP sensitivity to source-error assumptions', '',
             f'Baseline a1={BASE[0]}, b1={BASE[1]}, a2={BASE[2]}, b2={BASE[3]}.',
             '', '| role | n | empirical agreement | baseline LP lower | grid min | grid max | certified cells (lower>=0.9) |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for role, m in report['roles'].items():
        lines.append(f"| {role} | {m['n']} | {m['empirical']} | "
                     f"{m['baseline_lower']} | {m['grid_min_lower']} | "
                     f"{m['grid_max_lower']} | {m['n_certified']}/{m['n_grid']} |")
    lines += ['', 'Anchor-only sweep (a2=0.30, b2=0.30):', '',
              '| role, a1 \\ b1 | ' + ' | '.join(str(b) for b in B1) + ' |',
              '|---|' + '|'.join('---:' for _ in B1) + '|']
    for role, m in report['roles'].items():
        for a1 in A1:
            lines.append(f'| {role}, {a1} | ' + ' | '.join(
                str(m['compact_anchor_sweep'][f'a1={a1},b1={b1}'])
                for b1 in B1) + ' |')
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
