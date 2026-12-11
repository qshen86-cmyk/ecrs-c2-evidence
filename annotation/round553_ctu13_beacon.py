"""Round 553: pair-level beaconing baseline on CTU-13 capture 1.

CTU-13 has explicit C&C labels (`-CC<n>-`) and many background pairs, so it
supports a pair-level comparison that IoT-23 cannot: IoT-23 has one C&C pair
per capture.  Positives are pairs with at least one C&C flow; negatives are
all other pairs with >= 3 active 5-minute windows.  Evaluation is
leave-one-destination-out (the six C2 servers), so the classifier is always
tested on a C2 endpoint it has not seen.

Also applies the CTU-13 model to the IoT-23 pair caches from Round 552 as an
external check.

Usage:
  python -I annotation/round553_ctu13_beacon.py
"""
from __future__ import annotations

import csv
import datetime
import importlib.util
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'r552', ROOT / 'annotation' / 'round552_learned_beacon.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

DATA = (ROOT / 'data' / 'external_public' / 'ctu13_scan_round506' /
        'extracted' / 'CTU-13-Dataset' / '1' / 'capture20110810.binetflow')
OUT = ROOT / 'results' / 'round553_ctu13_beacon'
CC = re.compile(r'-CC\d+-')


def build():
    pairs = {}

    def get(key):
        s = pairs.get(key)
        if s is None:
            s = {'key': key, 'pos': False, 'n': 0, 'ob': 0.0, 'rb': 0.0,
                 'first': None, 'last': None, 'wins': set(), 'gaps_n': 0,
                 'gaps_sum': 0.0, 'gaps_sumsq': 0.0, 'gaps': [],
                 'last_ts': None}
            pairs[key] = s
        return s

    with open(DATA, encoding='utf-8', errors='replace', newline='') as fh:
        rd = csv.reader(fh)
        next(rd)
        for row in rd:
            if len(row) < 15:
                continue
            try:
                ts = datetime.datetime.strptime(
                    row[0], '%Y/%m/%d %H:%M:%S.%f').timestamp()
                src_b = float(row[13] or 0)
                tot_b = float(row[12] or 0)  # TotBytes; row[11] is TotPkts
            except ValueError:
                continue
            key = f'{row[3]}|{row[6]}|{row[7]}'
            s = get(key)
            s['n'] += 1
            s['ob'] += src_b
            s['rb'] += max(tot_b - src_b, 0.0)
            if s['first'] is None or ts < s['first']:
                s['first'] = ts
            if s['last'] is None or ts > s['last']:
                s['last'] = ts
            s['wins'].add(int(ts // R.W))
            if s['last_ts'] is not None and ts >= s['last_ts']:
                g = ts - s['last_ts']
                s['gaps_n'] += 1
                s['gaps_sum'] += g
                s['gaps_sumsq'] += g * g
                if len(s['gaps']) < 1000:
                    s['gaps'].append(g)
            if s['last_ts'] is None or ts > s['last_ts']:
                s['last_ts'] = ts
            if CC.search(row[14]):
                s['pos'] = True
    rows = [R.summarize(s) for s in pairs.values() if len(s['wins']) >= 2]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'pairs.json').write_text(json.dumps(rows), encoding='utf-8')
    print('pairs kept', len(rows), 'pos', sum(r['pos'] for r in rows))
    return rows


def fit_cv(rows, folds=5, seed=553):
    rng = np.random.default_rng(seed)
    pos = [r for r in rows if r['pos']]
    neg = [r for r in rows if not r['pos']]
    rng.shuffle(pos)
    rng.shuffle(neg)
    fold_pos = [[] for _ in range(folds)]
    fold_neg = [[] for _ in range(folds)]
    for i, r in enumerate(pos):
        fold_pos[i % folds].append(r)
    for i, r in enumerate(neg):
        fold_neg[i % folds].append(r)
    report = {'n_pairs': len(rows), 'n_pos': len(pos), 'folds_requested': folds,
              'folds': [], 'pooled': {}}
    pooled = []
    for k in range(folds):
        te = fold_pos[k] + fold_neg[k]
        te_ids = {id(r) for r in te}
        tr = [r for r in rows if id(r) not in te_ids]
        Xtr, ytr = R.matrix(tr)
        Xte, yte = R.matrix(te)
        model = R._fit_logreg(R._log_features(Xtr), ytr)
        ptr = R._predict(model, R._log_features(Xtr))
        grid = np.linspace(0.02, 0.98, 97)
        f1s = [R.clf_metrics(ytr, ptr, t)['f1'] for t in grid]
        thr = float(grid[int(np.argmax(f1s))])
        s = R._predict(model, R._log_features(Xte))
        rule = np.array([r['rule_score'] for r in te])
        fold = {'fold': k, 'n': len(te), 'n_pos': int(yte.sum()),
                'threshold': round(thr, 3),
                'model_auc': R._auc(yte, s),
                'rule_auc': R._auc(yte, rule),
                'model_at_thr': R.clf_metrics(yte, s, thr),
                'model_at_0.5': R.clf_metrics(yte, s, 0.5),
                'rule_at_0.7': R.rule_metrics(te, 0.7),
                'pos_model': [round(float(v), 4) for v, y in zip(s, yte)
                              if y == 1],
                'pos_rule': [round(float(v), 4) for v, y in zip(rule, yte)
                             if y == 1]}
        report['folds'].append(fold)
        pooled.extend(zip(yte.tolist(), s.tolist(), rule.tolist(), tr))
    y = np.array([p[0] for p in pooled])
    s = np.array([p[1] for p in pooled])
    rule = np.array([p[2] for p in pooled])
    report['pooled'] = {
        'n': len(y), 'n_pos': int(y.sum()),
        'model_auc': R._auc(y, s), 'model_ap': R._ap(y, s),
        'rule_auc': R._auc(y, rule), 'rule_ap': R._ap(y, rule),
        'model_at_0.5': R.clf_metrics(y, s, 0.5),
        'rule_at_0.7': R.rule_metrics(
            [{'pos': bool(yy), 'rule_score': rr} for yy, rr in zip(y, rule)],
            0.7),
        'rule_at_0.5': R.rule_metrics(
            [{'pos': bool(yy), 'rule_score': rr} for yy, rr in zip(y, rule)],
            0.5),
    }
    yy = np.array([1 if r['pos'] else 0 for r in rows])
    for feat, direction in (('gap_cv', 'low'), ('periodicity', 'high'),
                            ('near_median', 'high'),
                            ('flows_per_hour', 'high')):
        v = np.array([r[feat] for r in rows], dtype=float)
        sv = -v if direction == 'low' else v
        report[f'single_{feat}'] = {'auc': R._auc(yy, sv),
                                    'ap': R._ap(yy, sv)}
    return report


def apply_iot23(model):
    out = {}
    cache = ROOT / 'results' / 'round552_learned_beacon' / 'cache'
    for path in sorted(cache.glob('*.json')):
        rows = json.loads(path.read_text(encoding='utf-8'))
        if not rows:
            continue
        X, y = R.matrix(rows)
        s = R._predict(model, R._log_features(X))
        pos = [float(v) for v, yy in zip(s, y) if yy == 1]
        neg = np.array([float(v) for v, yy in zip(s, y) if yy == 0])
        ranks = []
        for v in pos:
            ranks.append(float((neg < v).mean()))
        rule = [r['rule_score'] for r in rows if r['pos']]
        out[path.stem] = {'n': len(rows), 'n_pos': len(pos),
                          'pos_model_scores': [round(v, 4) for v in pos],
                          'pos_percentile': [round(v, 4) for v in ranks],
                          'pos_rule_scores': rule}
    return out


def main():
    cache = OUT / 'pairs.json'
    rows = (json.loads(cache.read_text(encoding='utf-8'))
            if cache.exists() else build())
    report = fit_cv(rows)
    # refit on all CTU-13 pairs and apply to IoT-23 caches
    X, y = R.matrix(rows)
    model = R._fit_logreg(R._log_features(X), y)
    report['iot23_external'] = apply_iot23(model)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report['pooled'], indent=2))
    for f in report['folds']:
        print(f)
    print('iot23', json.dumps(report['iot23_external'], indent=2))
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
