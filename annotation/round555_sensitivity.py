"""Round 555: sensitivity sweep for q, margin, priority, and role weights.

The review notes that the per-role budget is not fixed and asks for a
sensitivity sweep.  This script re-scores UWF, CIC-IDS2017, and CTU windows
from the same entity table under

  * q in {0.90, 0.95, 0.97, 0.99},
  * margin in {0.00, 0.05, 0.10},
  * two priority orders (default exfil > flooder > scanner > victim, and
    scanner-first),
  * three weight variants (default, equal, dominant-term +0.1),

and reports attribution accuracy, benign false-role rate, and per-role recall.

Reference: first half of each dataset's benign rows (sorted by source/window);
benign test: second half.  Labels are used only for evaluation.

Usage:
  python -I annotation/round555_sensitivity.py
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
FEATS = ('ports_out', 'peers_out', 'bytes_out', 'bytes_per_flow',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'peers_in', 'in_ports',
         'dir_ratio', 'ext_ratio')
ROLES = ('exfil', 'flooder', 'scanner', 'victim')
QS = (0.90, 0.95, 0.97, 0.99)
MARGINS = (0.0, 0.05, 0.10)
ORDERS = {
    'default': ('exfil', 'flooder', 'scanner', 'victim'),
    'scanner_first': ('scanner', 'exfil', 'flooder', 'victim'),
}
WEIGHTS = {
    'default': {'exfil': (0.5, 0.3, 0.2), 'flooder': (0.6, 0.4)},
    'equal': {'exfil': (1 / 3, 1 / 3, 1 / 3), 'flooder': (0.5, 0.5)},
    'dominant': {'exfil': (0.6, 0.2, 0.2), 'flooder': (0.7, 0.3)},
}


def fnum(r, k):
    try:
        return float(r.get(k, '') or 0)
    except ValueError:
        return 0.0


def load():
    data = defaultdict(list)
    with open(ROOT / 'annotation' / 'entity_gt_windows.csv',
              encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            ds = r.get('dataset')
            if ds not in ('UWF', 'CICIDS', 'CTU'):
                continue
            data[ds].append({
                'source': r.get('source', ''),
                'window': int(float(r.get('window', 0) or 0)),
                'label': r.get('label', ''),
                **{k: fnum(r, k) for k in FEATS}})
    return data


def split(rows):
    benign = sorted([r for r in rows if r['label'] == 'benign'],
                    key=lambda r: (r['source'], r['window']))
    cut = len(benign) // 2
    ref, test = benign[:cut], benign[cut:]
    pos = [r for r in rows if r['label'] != 'benign']
    return ref, test, pos


def ref_of(ref):
    return {k: np.sort(np.asarray([r[k] for r in ref], dtype=float))
            for k in FEATS}


def pct(x, arr):
    return float(np.searchsorted(arr, x, side='left')) / len(arr)


def scores(r, ref, weights):
    p = {k: pct(r[k], ref[k]) for k in FEATS}
    we, wf = weights['exfil'], weights['flooder']
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': we[0] * p['bytes_out'] + we[1] * p['bytes_per_flow']
        + we[2] * (1 - p['resp_ratio']),
        'flooder': wf[0] * p['repeat_max'] + wf[1] * p['bytes_out'],
        'victim': 0.5 * p['peers_in'] + 0.3 * (1 - p['in_ports'])
        + 0.2 * p['dir_ratio'],
    }


def assign(sc, qs, margin, order, mode):
    if mode == 'priority':
        for role in order:
            if sc[role] >= qs[role]:
                return role
        return 'none'
    ordered = sorted(((sc[r], r) for r in order), reverse=True)
    best, role = ordered[0]
    second = ordered[1][0]
    if best >= qs[role] and best - second >= margin:
        return role
    return 'none'


def evaluate(rows, ref, q, margin, order, weights, mode):
    test, pos = rows
    qs = {'scanner': q, 'flooder': q,
          'exfil': min(0.99, q + 0.04), 'victim': 0.99}
    benign_hits = 0
    for r in test:
        if assign(scores(r, ref, weights), qs, margin, order, mode) != 'none':
            benign_hits += 1
    per = defaultdict(lambda: [0, 0])
    for r in pos:
        role = assign(scores(r, ref, weights), qs, margin, order, mode)
        per[r['label']][1] += 1
        if role == r['label']:
            per[r['label']][0] += 1
    return {
        'benign_false_role': round(benign_hits / max(len(test), 1), 4),
        'attribution': {k: round(v[0] / max(v[1], 1), 4)
                        for k, v in per.items()},
        'n_pos': {k: v[1] for k, v in per.items()},
    }


def main():
    data = load()
    report = {'q': QS, 'margins': MARGINS, 'datasets': {}}
    for ds, rows in data.items():
        ref_rows, benign_test, pos = split(rows)
        ref = ref_of(ref_rows)
        report['datasets'][ds] = {
            'ref_benign': len(ref_rows), 'test_benign': len(benign_test),
            'positives': {k: sum(1 for r in pos if r['label'] == k)
                          for k in sorted({r['label'] for r in pos})},
            'grid': []}
        for wname, weights in WEIGHTS.items():
            for oname, order in ORDERS.items():
                for mode in ('top1', 'priority'):
                    for q in QS:
                        margins = MARGINS if mode == 'top1' else (0.0,)
                        for margin in margins:
                            m = evaluate((benign_test, pos), ref, q, margin,
                                         order, weights, mode)
                            report['datasets'][ds]['grid'].append({
                                'weights': wname, 'order': oname,
                                'mode': mode, 'q': q,
                                'margin': margin, **m})
    out = ROOT / 'results' / 'round555_sensitivity'
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 555: q / margin / priority / weight sensitivity', '']
    for ds, block in report['datasets'].items():
        rows = block['grid']
        base = [r for r in rows if r['weights'] == 'default'
                and r['order'] == 'default' and r['q'] == 0.95
                and r['margin'] == 0.05]
        b = base[0] if base else None
        lines += [f'## {ds}', '',
                  f"Reference/test benign: {block['ref_benign']}/"
                  f"{block['test_benign']}; positives: "
                  f"{block['positives']}", '',
                  '| config | benign false-role | attribution |',
                  '|---|---:|---|']
        if b:
            lines.append(f"| default q=0.95 m=0.05 | "
                         f"{b['benign_false_role']} | {b['attribution']} |")
        for r in rows:
            if r['weights'] == 'default' and r['order'] == 'default':
                lines.append(
                    f"| q={r['q']} m={r['margin']} | "
                    f"{r['benign_false_role']} | {r['attribution']} |")
        # ranges over the full grid
        fr = [r['benign_false_role'] for r in rows]
        att = [v for r in rows for v in r['attribution'].values()]
        lines += ['', f'False-role range: {min(fr):.4f}--{max(fr):.4f}; '
                  f'attribution range: {min(att):.4f}--{max(att):.4f}.', '']
    (out / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
