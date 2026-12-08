"""Environment-Calibrated Role Scoring (ECRS).

Principle: role evidence is the rarity of a behavior relative to the benign
distribution *of the same environment*. The rule is shared across datasets;
the reference distribution (and therefore the threshold) is local.

Scores are empirical-CDF percentiles against benign windows:
    pct(f) in [0,1]  (1 = more extreme than all benign windows)

Roles:
    scanner  = pct(max(ports_out, peers_out))
    exfil    = 0.5*pct(ext_ratio) + 0.3*(1-pct(resp_ratio))
               + 0.2*(1-pct(peers_out))
    flooder  = 0.6*pct(repeat_max) + 0.4*pct(bytes_out)
    victim   = 0.5*pct(peers_in) + 0.3*(1-pct(in_ports))
               + 0.2*pct(dir_ratio)
    infected/c2 = 0.4*(1-pct(repeat_cv)) + 0.3*pct(repeat_max)
               + 0.3*pct(ext_ratio)

A role is emitted when its score >= q (default 0.99, i.e. 1% benign budget).
"""
from __future__ import annotations

import csv
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

CSV = Path('annotation/entity_gt_windows.csv')
FEATURES = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
            'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
            'bytes_out', 'bytes_per_flow']
ROLES = ['scanner', 'exfil', 'flooder', 'victim']


def fnum(r, k):
    try:
        return float(r[k] if r[k] != '' else 0)
    except (TypeError, ValueError):
        return 0.0


class BenignReference:
    """Empirical CDF of benign feature values for one environment."""

    def __init__(self, rows):
        self.values = {k: np.sort(np.asarray([fnum(r, k) for r in rows]))
                       for k in FEATURES}

    def pct(self, key, value):
        arr = self.values[key]
        if len(arr) == 0:
            return 0.5
        return float(np.searchsorted(arr, value, side='left')) / len(arr)


def scores_for(row, ref):
    p = {k: ref.pct(k, fnum(row, k)) for k in FEATURES}
    scanner = max(ref.pct('ports_out', fnum(row, 'ports_out')),
                  ref.pct('peers_out', fnum(row, 'peers_out')))
    exfil = (0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
             + 0.2 * (1 - p['resp_ratio']))
    flooder = (0.6 * p['repeat_max'] + 0.4 * p['bytes_out'])
    victim = (0.5 * p['peers_in'] + 0.3 * (1 - p['in_ports'])
              + 0.2 * p['dir_ratio'])
    infected = (0.4 * (1 - p['repeat_cv']) + 0.3 * p['repeat_max']
                + 0.3 * p['ext_ratio'])
    return {'scanner': scanner, 'exfil': exfil, 'flooder': flooder,
            'victim': victim, 'infected': infected}


def main():
    rows = list(csv.DictReader(open(CSV, encoding='utf-8')))
    by_ds = defaultdict(list)
    for r in rows:
        by_ds[r['dataset']].append(r)
    for ds, subset in sorted(by_ds.items()):
        ben = [r for r in subset if r['label'] == 'benign']
        if not ben:
            print(ds, 'no benign reference'); continue
        ref = BenignReference(ben)
        scored = []
        for r in subset:
            sc = scores_for(r, ref)
            scored.append((r, sc))
        print('=' * 20, ds, 'benign', len(ben))
        for role in ('scanner', 'exfil', 'flooder', 'victim'):
            pos = [r for r, _ in scored if r['label'] == role]
            if not pos:
                continue
            for q in (0.99, 0.95):
                tp = sum(1 for r, sc in scored
                         if r['label'] == role and sc[role] >= q)
                fp = sum(1 for r, sc in scored
                         if r['label'] == 'benign' and sc[role] >= q)
                rec = tp / max(len(pos), 1)
                fpr = fp / max(len(ben), 1)
                print(f'  {role:8s} q={q:.2f} pos={len(pos):5d} '
                      f'recall={rec:.3f} fpr={fpr:.3f}')
        # argmax@0.99 distribution
        cnt = Counter()
        for r, sc in scored:
            best = max(sc, key=sc.get)
            cnt[best if sc[best] >= 0.99 else 'unknown'] += 1
        print('  argmax@0.99', cnt)


if __name__ == '__main__':
    main()
