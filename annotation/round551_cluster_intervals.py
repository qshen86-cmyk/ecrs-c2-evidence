"""Round 551: cluster-robust intervals for UWF role metrics.

The review correctly notes that entity-window Wilson intervals are
anti-conservative when windows come from a few captures.  This script
recomputes scanner/exfil recall and benign alert with a cluster bootstrap
over captures (days), and reports the descriptive Wilson interval separately.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'c539', ROOT / 'annotation' / 'round539_conformal_aci.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]


def cluster_rate(rows, pred, cluster_key='day'):
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        by[r[cluster_key]][0] += int(pred(r))
        by[r[cluster_key]][1] += 1
    k = sum(v[0] for v in by.values())
    n = sum(v[1] for v in by.values())
    return k, n, len(by), dict(by)


def bootstrap(rows, pred, rng, B=10000, cluster_key='day'):
    by = defaultdict(list)
    for r in rows:
        by[r[cluster_key]].append(bool(pred(r)))
    clusters = list(by)
    vals = []
    for _ in range(B):
        pick = rng.choice(len(clusters), len(clusters), replace=True)
        hit = tot = 0
        for i in pick:
            v = by[clusters[i]]
            hit += sum(v)
            tot += len(v)
        if tot:
            vals.append(hit / tot)
    if not vals:
        return None
    return [round(float(x), 4) for x in np.quantile(vals, [0.025, 0.975])]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--csv', default=str(ROOT / 'annotation' /
                                        'entity_gt_windows.csv'))
    ap.add_argument('--boot', type=int, default=10000)
    ap.add_argument('--seed', type=int, default=551)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    rows = []
    import csv as _csv
    with open(args.csv, encoding='utf-8', newline='') as fh:
        for r in _csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            rows.append({'day': r['source'][:10],
                         'window': int(float(r['window'])),
                         'label': r['label'], **C.feats(r)})
    by_day = defaultdict(list)
    for r in rows:
        by_day[r['day']].append(r)
    ws = sorted({r['window'] for r in by_day['2024-10-27']})
    keep = set(ws[:len(ws) // 2])
    ref_rows = [r for r in by_day['2024-10-27'] if r['window'] in keep]
    ref = C.ref_of(ref_rows)
    rng = np.random.default_rng(args.seed)

    report = {'boot': args.boot, 'seed': args.seed, 'roles': {}}
    for role, q in (('scanner', 0.99), ('exfil', 0.99)):
        ref_scores = [C.score(r, ref)[role] for r in ref_rows]
        thr = float(np.quantile(ref_scores, q))
        neg = [r for r in rows if r['label'] == 'benign'
               and (r['day'], r['window']) not in {(x['day'], x['window'])
                                                   for x in ref_rows}]
        pos = [r for r in rows if r['label'] == role]

        def pos_hit(r):
            return C.score(r, ref)[role] >= thr

        def neg_hit(r):
            return C.score(r, ref)[role] >= thr

        pk, pn, pc, _ = cluster_rate(pos, pos_hit)
        nk, nn, nc, _ = cluster_rate(neg, neg_hit)
        report['roles'][role] = {
            'threshold': round(thr, 4), 'q': q,
            'pos_rows': pn, 'pos_clusters': pc,
            'recall': round(pk / pn, 4) if pn else None,
            'recall_cluster_ci': bootstrap(pos, pos_hit, rng, args.boot),
            'recall_wilson': wilson(pk, pn),
            'neg_rows': nn, 'neg_clusters': nc,
            'fpr': round(nk / nn, 5) if nn else None,
            'fpr_cluster_ci': bootstrap(neg, neg_hit, rng, args.boot),
            'fpr_wilson': wilson(nk, nn),
        }

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 551: cluster-robust UWF role intervals', '',
             f'B={args.boot}, seed={args.seed}; clusters are capture days.', '',
             '| role | q | positives (rows/clusters) | recall | cluster 95% CI | '
             'Wilson (descriptive) | benign (rows/clusters) | FPR | cluster 95% CI | '
             'Wilson (descriptive) |',
             '|---|---:|---|---:|---|---|---:|---|---:|---|---|']
    for role, m in report['roles'].items():
        lines.append(
            f'| {role} | {m["q"]} | {m["pos_rows"]}/{m["pos_clusters"]} | '
            f'{m["recall"]} | {m["recall_cluster_ci"]} | {m["recall_wilson"]} | '
            f'{m["neg_rows"]}/{m["neg_clusters"]} | {m["fpr"]} | '
            f'{m["fpr_cluster_ci"]} | {m["fpr_wilson"]} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
