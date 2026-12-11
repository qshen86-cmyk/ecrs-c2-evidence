"""Round 568: RITA-style beacon score on the same CTU-13 pair set.

RITA v5's beacon score is public in `activecm/rita` (`analysis/beacons.go`).
The score combines timestamp, data-size, duration, and histogram subscores
with configurable weights. The faithful Rust reimplementation in `flowscope`
uses ts=0.45, ds=0.35, dur=0.20 and omits the histogram term. This script
ports those three components to the same CTU-13 pair set used by Round 553:

  * timestamp score: `(skewScore + madScore)/2` over positive inter-arrival
    deltas, where `skewScore = 1 - |Bowley|` and
    `madScore = (median - MAD)/median`;
  * data-size score: the same statistical score over per-flow total bytes;
  * duration score: coverage and longest-run consistency over hourly bins,
    with RITA's minimum-6-hour guard;
  * final score: `0.45*ts + 0.35*ds + 0.20*dur`, rounded to 3 decimals.

This is a RITA-style port, not the full RITA v5 ingestion/ClickHouse stack.
The pair set and labels are those of Round 553: positives are pairs with a
C&C-labelled flow, negatives are all other pairs with at least two active
5-minute windows. Scores are compared at matched benign FPR.

Usage:
  python -I annotation/round568_rita_style_ctu13.py
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

DATA = (ROOT / 'data' / 'external_public' / 'ctu13_scan_round506' /
        'extracted' / 'CTU-13-Dataset' / '1' / 'capture20110810.binetflow')
OUT = ROOT / 'results' / 'round568_rita_style_ctu13'
CC = re.compile(r'-CC\d+-')
W = 300.0


def statistical_score(vals, default_mad):
    vals = np.asarray(vals, dtype=float)
    if len(vals) < 3:
        return 0.0
    q1, q2, q3 = np.percentile(vals, [25, 50, 75])
    if q3 > q1:
        bowley = (q1 + q3 - 2 * q2) / (q3 - q1)
    else:
        bowley = 0.0
    skew_score = 1.0 - abs(bowley)
    median = float(np.median(vals))
    mad = float(np.median(np.abs(vals - median)))
    if median >= 1:
        mad_score = (median - mad) / median
    else:
        mad_score = default_mad
    mad_score = max(0.0, min(1.0, mad_score))
    skew_score = max(0.0, min(1.0, skew_score))
    return round(((skew_score + mad_score) / 2.0), 3)


def timestamp_score(ts):
    if len(ts) < 4:
        return 0.0
    deltas = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
    positive = [d for d in deltas if d > 0]
    if len(positive) < 3:
        return 0.0
    return statistical_score(positive, 1.0)


def datasize_score(bytes_list):
    if len(bytes_list) < 3:
        return 0.0
    return statistical_score(sorted(bytes_list), 0.0)


def duration_score(ts, dataset_min, dataset_max):
    if not ts or dataset_max <= dataset_min:
        return 0.0
    first, last = min(ts), max(ts)
    # One-hour bins over the capture range; RITA uses a 24 h span and a
    # minimum of 6 non-empty bars.
    total_hours = max(1, int(math.ceil((dataset_max - dataset_min) / 3600.0)))
    bins = {int((t - dataset_min) // 3600.0) for t in ts}
    total_bars = len(bins)
    if total_bars < 6:
        return 0.0
    longest = 0
    cur = 0
    for b in range(total_hours):
        if b in bins:
            cur += 1
            longest = max(longest, cur)
        else:
            cur = 0
    coverage = min(1.0, (last - first) / max(dataset_max - dataset_min, 1.0))
    consistency = min(1.0, longest / 12.0)
    return round(max(coverage, consistency), 3)


def rita_components(pair, dataset_min, dataset_max):
    ts = pair['ts']
    t = timestamp_score(ts)
    d = datasize_score(pair['bytes'])
    u = duration_score(ts, dataset_min, dataset_max)
    return {'ts': t, 'ds': d, 'dur': u,
            'rita': round(0.45 * t + 0.35 * d + 0.20 * u, 3)}


def build():
    pairs = {}
    dataset_min = None
    dataset_max = None
    with open(DATA, encoding='utf-8', errors='replace', newline='') as fh:
        rd = csv.reader(fh)
        next(rd)
        for row in rd:
            if len(row) < 15:
                continue
            try:
                ts = dt.datetime.strptime(
                    row[0], '%Y/%m/%d %H:%M:%S.%f').timestamp()
                tot_bytes = float(row[12] or 0)
            except ValueError:
                continue
            dataset_min = ts if dataset_min is None else min(dataset_min, ts)
            dataset_max = ts if dataset_max is None else max(dataset_max, ts)
            key = f'{row[3]}|{row[6]}|{row[7]}'
            p = pairs.get(key)
            if p is None:
                p = {'key': key, 'pos': False, 'ts': [], 'bytes': [],
                     'wins': set()}
                pairs[key] = p
            p['ts'].append(ts)
            p['bytes'].append(tot_bytes)
            p['wins'].add(int(ts // W))
            if CC.search(row[14]):
                p['pos'] = True
    rows = []
    for p in pairs.values():
        if len(p['wins']) < 2:
            continue
        comp = rita_components(p, dataset_min, dataset_max)
        rows.append({'key': p['key'], 'pos': p['pos'],
                     'n': len(p['ts']), 'n_windows': len(p['wins']),
                     'ts_score': comp['ts'], 'ds_score': comp['ds'],
                     'dur_score': comp['dur'], 'rita_score': comp['rita']})
    return rows, dataset_min, dataset_max


def evaluate(rows, score_key='rita_score'):
    y = np.asarray([1 if r['pos'] else 0 for r in rows])
    s = np.asarray([r[score_key] for r in rows], dtype=float)
    pos = s[y == 1]
    neg = s[y == 0]
    out = {'n': len(rows), 'n_pos': int(len(pos)),
           'n_neg': int(len(neg)),
           'auc': round(st.auc(pos, neg), 4),
           'ap': round(float(average_precision_score(y, s)), 6) if len(pos) else None,
           'thresholds': {}}
    for budget in (0.005, 0.0074, 0.01):
        thr = st.budget_threshold(neg, budget)
        tp = int((pos > thr).sum())
        fp = int((neg > thr).sum())
        out['thresholds'][str(budget)] = {
            'threshold': round(float(thr), 4),
            'tp': tp, 'fp': fp,
            'recall': round(tp / max(len(pos), 1), 4),
            'fpr': round(fp / max(len(neg), 1), 5),
            'precision': round(tp / max(tp + fp, 1), 6),
        }
    return out


def main():
    rows, dmin, dmax = build()
    report = {'data': str(DATA), 'rule': 'RITA-style ts/ds/dur port',
              'weights': {'timestamp': 0.45, 'datasize': 0.35,
                          'duration': 0.20},
              'dataset_hours': round((dmax - dmin) / 3600.0, 2),
              'note': ('Ported components from activecm/rita analysis/beacons.go; '
                       'not the full RITA ingestion stack. Histogram term omitted, '
                       'as in the flowscope reimplementation.'),
              'summary': evaluate(rows),
              'components': {
                  'ts_only': evaluate(rows, 'ts_score'),
                  'ts_ds': evaluate(
                      [dict(r, ts_ds=round(0.45 * r['ts_score']
                                           + 0.35 * r['ds_score'], 3))
                       for r in rows], 'ts_ds'),
              },
              'positives': [
                  {k: r[k] for k in ('key', 'n', 'n_windows', 'ts_score',
                                     'ds_score', 'dur_score', 'rita_score')}
                  for r in rows if r['pos']
              ]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    s = report['summary']
    lines = ['# Round 568: RITA-style score on CTU-13 pairs', '',
             f"- pairs: {s['n']:,}; positives: {s['n_pos']}; negatives: {s['n_neg']:,}",
             f"- AUC: {s['auc']}; AP: {s['ap']}", '',
             '| budget | threshold | TP | FP | recall | FPR | precision |',
             '|---:|---:|---:|---:|---:|---:|---:|']
    for b, m in s['thresholds'].items():
        lines.append(f"| {b} | {m['threshold']} | {m['tp']} | {m['fp']} | "
                     f"{m['recall']} | {m['fpr']} | {m['precision']} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
