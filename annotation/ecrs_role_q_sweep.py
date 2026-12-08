"""Data-driven per-role q for ECRS on the windowed entity GT.

For each dataset, build the benign empirical CDF, score every window with the
ECRS role formulas, then report:
  * benign score quantiles per role (the FPR side),
  * positive score quantiles,
  * for q in {0.90,0.95,0.99,0.995,0.999}: benign alert rate and recall.

The point is to pick q_role from a stated benign budget rather than eyeballing.
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

WIN = Path('annotation/entity_gt_windows.csv')
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']
ROLES = ['scanner', 'exfil', 'flooder', 'victim', 'infected']
DEFAULT_Q = {'scanner': 0.95, 'exfil': 0.99, 'flooder': 0.95,
             'victim': 0.99, 'infected': 0.99}
GRID = [0.90, 0.95, 0.98, 0.99, 0.995, 0.999]


def num(v):
    try:
        return float(v) if v not in ('', None) else 0.0
    except (TypeError, ValueError):
        return 0.0


def features(r):
    fo = max(num(r['flows_out']), 1.0)
    bo = max(num(r['bytes_out']), 1.0)
    return {
        'ports_out': num(r.get('ports_out')),
        'peers_out': num(r.get('peers_out')),
        'peers_in': num(r.get('peers_in')),
        'in_ports': num(r.get('in_ports')),
        'ext_ratio': num(r.get('ext_bytes_out')) / bo,
        'resp_ratio': num(r.get('bytes_in')) / bo,
        'repeat_max': num(r.get('repeat_max')),
        'repeat_cv': num(r.get('repeat_cv')),
        'dir_ratio': num(r.get('flows_in')) / fo,
        'bytes_out': num(r.get('bytes_out')),
        'bytes_per_flow': num(r.get('bytes_out')) / fo,
    }


def pcts(f, ref):
    return {k: float(np.searchsorted(ref[k], f[k], side='left')) / len(ref[k])
            for k in FEATS}


def scores(p):
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
        'victim': 0.5 * p['peers_in'] + 0.3 * (1 - p['in_ports'])
        + 0.2 * p['dir_ratio'],
        'infected': 0.4 * (1 - p['repeat_cv']) + 0.3 * p['repeat_max']
        + 0.3 * p['ext_ratio'],
    }


def qtl(a, qs=(0.5, 0.9, 0.99, 0.999, 1.0)):
    a = np.asarray(a)
    return {str(q): round(float(np.quantile(a, q)), 4) for q in qs}


def main():
    rows = list(csv.DictReader(open(WIN, encoding='utf-8')))
    by_ds = defaultdict(list)
    for r in rows:
        by_ds[r['dataset']].append(r)
    report = {}
    for ds, rs in by_ds.items():
        ben = [features(r) for r in rs if r['label'] == 'benign']
        ref = {k: np.sort(np.asarray([b[k] for b in ben])) for k in FEATS}
        rec = {'n_benign': len(ben), 'positives': {}, 'roles': {}}
        for r in rs:
            r['_s'] = scores(pcts(features(r), ref))
        ben_s = {role: [r['_s'][role] for r in rs if r['label'] == 'benign']
                 for role in ROLES}
        for role in ROLES:
            pos = [r for r in rs if r['label'] == role]
            rec['positives'][role] = len(pos)
            block = {'benign_q': qtl(ben_s[role])}
            if pos:
                block['pos_q'] = qtl([r['_s'][role] for r in pos])
            thresholds = {}
            for q in GRID:
                alert = float(np.mean(np.asarray(ben_s[role]) >= q))
                hit = (float(np.mean([r['_s'][role] >= q for r in pos]))
                       if pos else None)
                thresholds[str(q)] = {'benign_alert': round(alert, 5),
                                      'recall': None if hit is None
                                      else round(hit, 4)}
            block['thresholds'] = thresholds
            block['default_q'] = DEFAULT_Q[role]
            if rec['positives'][role]:
                block['default_recall'] = thresholds[
                    str(DEFAULT_Q[role])]['recall']
                block['default_benign_alert'] = thresholds[
                    str(DEFAULT_Q[role])]['benign_alert']
            rec['roles'][role] = block
        report[ds] = rec
        print(ds, json.dumps(rec, ensure_ascii=False), flush=True)
    Path('annotation/ecrs_role_q_sweep.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote annotation/ecrs_role_q_sweep.json')


if __name__ == '__main__':
    main()
