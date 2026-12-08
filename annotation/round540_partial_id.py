"""Round 540: partial-identification bounds for identified/silver/candidate.

Two binary sources per flow-step pair:
  S1 = deterministic anchor (auditd PID + Zeek 5-tuple)
  S2 = network-only 3-role LLM support

Truth T is the scenario semantics (direction, port, exact window).  The
observed 2x2 table of (S1,S2) is fixed; source TPR/FPR are only bounded.
For each cell we solve a linear program for the sharp lower/upper bound on
P(T=1 | cell), without assuming conditional independence.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.optimize import linprog

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / 'lab' / 'chain_lab_20261205' / 'out' / 'runs'
FILES = ['A1/network_only.jsonl', 'B1/network_only.jsonl',
         'B2/network_only.jsonl', 'B3/network_only.jsonl']


def idx(t, s1, s2):
    return t * 4 + s1 * 2 + s2


def cell_bounds(p, a1, b1, a2, b2, s1, s2):
    """Sharp bounds on P(T=1 | S1=s1,S2=s2).

    Source 1 (anchor) has TPR >= 1-a1, FPR <= b1; source 2 (LLM) has
    TPR >= 1-a2, FPR <= b2.
    """
    if p.get((s1, s2), 0.0) <= 0:
        return None
    c = np.zeros(8)
    c[idx(1, s1, s2)] = -1.0  # maximize
    A_eq, b_eq = [], []
    A_eq.append(np.ones(8))
    b_eq.append(1.0)
    for u in (0, 1):
        for v in (0, 1):
            row = np.zeros(8)
            for t in (0, 1):
                row[idx(t, u, v)] = 1.0
            A_eq.append(row)
            b_eq.append(p.get((u, v), 0.0))
    A_ub, b_ub = [], []
    for src, (a, b) in ((1, (a1, b1)), (2, (a2, b2))):
        # TPR: P(S=1|T=1) >= 1-a
        row = np.zeros(8)
        for other in (0, 1):
            row[idx(1, 1, other) if src == 1 else idx(1, other, 1)] -= 1.0
        for u in (0, 1):
            for v in (0, 1):
                row[idx(1, u, v)] += (1 - a)
        A_ub.append(row)
        b_ub.append(0.0)
        # FPR: P(S=1|T=0) <= b
        row = np.zeros(8)
        for other in (0, 1):
            row[idx(0, 1, other) if src == 1 else idx(0, other, 1)] += 1.0
        for u in (0, 1):
            for v in (0, 1):
                row[idx(0, u, v)] -= b
        A_ub.append(row)
        b_ub.append(0.0)
    hi = linprog(c, A_ub=np.array(A_ub), b_ub=np.array(b_ub),
                 A_eq=np.array(A_eq), b_eq=np.array(b_eq),
                 bounds=[(0, None)] * 8, method='highs')
    lo = linprog(-c, A_ub=np.array(A_ub), b_ub=np.array(b_ub),
                 A_eq=np.array(A_eq), b_eq=np.array(b_eq),
                 bounds=[(0, None)] * 8, method='highs')
    if not hi.success or not lo.success:
        return None
    pcell = p[(s1, s2)]
    return {'lower': float(lo.fun / pcell),
            'upper': float(-hi.fun / pcell)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    ap.add_argument('--a1', type=float, default=0.05,
                    help='anchor TPR error bound')
    ap.add_argument('--b1', type=float, default=0.02,
                    help='anchor FPR bound')
    ap.add_argument('--grid', default='0.1,0.2,0.3,0.4',
                    help='LLM TPR-error / FPR grid')
    args = ap.parse_args()

    rows = []
    for rel in FILES:
        p = RUNS / rel
        if not p.exists():
            continue
        for line in p.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            rows.append((bool(r['truth']), bool(r.get('anchor')),
                         r['label'] == 'supports_step'))

    n = len(rows)
    p = defaultdict(float)
    tcount = defaultdict(int)
    ccount = defaultdict(int)
    for t, s1, s2 in rows:
        p[(int(s1), int(s2))] += 1.0 / n
        ccount[(int(s1), int(s2))] += 1
        if t:
            tcount[(int(s1), int(s2))] += 1
    empirical = {k: (tcount[k] / ccount[k] if ccount[k] else None)
                 for k in ccount}

    grid = [float(x) for x in args.grid.split(',')]
    results = []
    for a2 in grid:
        for b2 in grid:
            entry = {'a': a2, 'b': b2}
            for s1, s2 in ((1, 1), (1, 0), (0, 1), (0, 0)):
                entry[f'cell_{s1}{s2}'] = cell_bounds(
                    p, args.a1, args.b1, a2, b2, s1, s2)
            results.append(entry)

    report = {'n': n, 'joint': {f'{k[0]}{k[1]}': p[k] for k in p},
              'empirical_precision': {f'{k[0]}{k[1]}': empirical[k]
                                      for k in empirical},
              'bounds': results}
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 540: partial-identification bounds', '',
             f'Flow-step pairs: {n}', '',
             '| cell | meaning | n | empirical P(T=1) |',
             '|---|---|---:|---:|']
    labels = {(1, 1): 'anchor & LLM (identified)',
              (1, 0): 'anchor only',
              (0, 1): 'LLM only (silver)',
              (0, 0): 'neither (candidate)'}
    for k in ((1, 1), (1, 0), (0, 1), (0, 0)):
        e = empirical.get(k)
        lines.append(f'| {k[0]}{k[1]} | {labels[k]} | {ccount.get(k, 0)} | '
                     f'{"-" if e is None else f"{e:.3f}"} |')
    lines += ['', f'Anchor bounds fixed at a1={args.a1}, b1={args.b1}.', '',
              '| LLM a2 | LLM b2 | identified lower | identified upper | '
              'silver lower | silver upper |',
              '|---|---:|---:|---:|---:|---:|']
    for r in results:
        id_ = r['cell_11']
        sv = r['cell_01']
        fmt = lambda x: '-' if x is None else f'{x:.3f}'
        lines.append(
            f'| {r["a"]:.2f} | {r["b"]:.2f} | '
            f'{fmt(id_["lower"] if id_ else None)} | '
            f'{fmt(id_["upper"] if id_ else None)} | '
            f'{fmt(sv["lower"] if sv else None)} | '
            f'{fmt(sv["upper"] if sv else None)} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps({'n': n, 'joint': report['joint'],
                      'empirical': report['empirical_precision']},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
