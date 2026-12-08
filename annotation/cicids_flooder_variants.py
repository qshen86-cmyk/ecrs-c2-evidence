"""CICIDS side of the flooder score-variant comparison.

Reads the windowed entity GT, rebuilds the CICIDS benign reference, and scores
the 24 DDoS windows with the four flooder variants. Mirrors
annotation/uwf_bruteforce_second_source.py so the two datasets are comparable.
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict

import numpy as np

FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']
GRID = [0.90, 0.95, 0.98, 0.99, 0.995]


def num(v):
    try:
        return float(v) if v not in ('', None) else 0.0
    except (TypeError, ValueError):
        return 0.0


def row(r):
    fo = max(num(r['flows_out']), 1.0)
    bo = max(num(r['bytes_out']), 1.0)
    return {
        'ports_out': num(r['ports_out']), 'peers_out': num(r['peers_out']),
        'peers_in': num(r['peers_in']), 'in_ports': num(r['in_ports']),
        'ext_ratio': num(r['ext_bytes_out']) / bo,
        'resp_ratio': num(r['bytes_in']) / bo,
        'repeat_max': num(r['repeat_max']),
        'repeat_cv': num(r['repeat_cv']),
        'dir_ratio': num(r['flows_in']) / fo,
        'bytes_out': num(r['bytes_out']),
        'bytes_per_flow': num(r['bytes_out']) / fo,
    }


def variants(r, ref):
    p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
         for k in FEATS}
    return {
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
        'flooder_rate': p['repeat_max'],
        'flooder_rate_dom': 0.8 * p['repeat_max'] + 0.2 * p['bytes_out'],
        'flooder_vol': p['bytes_out'],
        'flooder_max': max(p['repeat_max'], p['bytes_out']),
        'flooder_gate75': p['bytes_out'] if p['repeat_max'] >= 0.75 else 0.0,
        'flooder_gate80': p['bytes_out'] if p['repeat_max'] >= 0.80 else 0.0,
        'flooder_gate50': p['bytes_out'] if p['repeat_max'] >= 0.50 else 0.0,
    }


def main():
    rows = [row(r) for r in csv.DictReader(
        open('annotation/entity_gt_windows.csv', encoding='utf-8'))
        if r['dataset'] == 'CICIDS']
    labels = [r['label'] for r in csv.DictReader(
        open('annotation/entity_gt_windows.csv', encoding='utf-8'))
        if r['dataset'] == 'CICIDS']
    # re-read labels zipped (the comprehension above is row-only)
    recs = [(row(r), r['label']) for r in csv.DictReader(
        open('annotation/entity_gt_windows.csv', encoding='utf-8'))
        if r['dataset'] == 'CICIDS']
    ben = [f for f, lab in recs if lab == 'benign']
    pos = [f for f, lab in recs if lab == 'flooder']
    ref = {k: np.sort(np.asarray([b[k] for b in ben])) for k in FEATS}
    ben_v = defaultdict(list)
    pos_v = defaultdict(list)
    for b in ben:
        for k, v in variants(b, ref).items():
            ben_v[k].append(v)
    for r in pos:
        for k, v in variants(r, ref).items():
            pos_v[k].append(v)
    out = {'n_benign': len(ben), 'n_pos': len(pos), 'variants': {}}
    for k in ben_v:
        block = {}
        for q in GRID:
            block[str(q)] = {
                'benign_alert': round(float(np.mean(
                    np.asarray(ben_v[k]) >= q)), 5),
                'recall': round(float(np.mean(np.asarray(pos_v[k]) >= q)), 4),
            }
        out['variants'][k] = block
        print(k, json.dumps(block), flush=True)
    open('annotation/cicids_flooder_variants.json', 'w', encoding='utf-8').write(
        json.dumps(out, indent=2))


if __name__ == '__main__':
    main()
