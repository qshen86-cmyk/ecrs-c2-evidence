"""Round 552: learned beaconing baseline against the persistence x rate rule.

The review asks for a learned C2/beaconing baseline.  This script builds
pair-level features from IoT-23 conn.log.labeled captures and compares

  * the frozen C2 v2 score  min(active_hours/1.667,1) * min(flows_per_hour/120,1)
  * a regularity statistic  inter-arrival CV + FFT periodicity
  * a supervised classifier (logistic regression / random forest)

on the same pair-level task: C&C pairs versus other external pairs sampled
from the same captures.

Because a capture can contain millions of destination pairs, non-C&C pairs
are deterministically hash-sampled (1% by default).  C&C pairs are always
kept.  Pairs need >= 3 active 5-minute windows so that a cadence can exist.
The sampled negative prevalence is not the deployment prevalence; precision
is reported conditional on this audit sample.

Usage:
  python -I annotation/round552_learned_beacon.py cache 36-1 48-1 49-1 33-1
  python -I annotation/round552_learned_beacon.py fit --train 36-1 --test 48-1 49-1 33-1
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
import zlib
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _tpt_net_round452 import is_external

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data' / 'external_public' / 'iot23_c2_blind_20261204' / 'extracted'
OUT = ROOT / 'results' / 'round552_learned_beacon'
W = 300.0
SAMPLE_MOD = 100


def keep_negative(key):
    return zlib.crc32(key.encode('utf-8')) % SAMPLE_MOD == 0


def external_dst(dst):
    if not is_external(dst):
        return False
    return not dst.startswith(('224.', '239.', '255.'))


def positive_keys(path):
    keys = set()
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#') or len(row) < 6:
                continue
            if 'C&C' in row[-1]:
                keys.add(f'{row[2]}|{row[4]}|{row[5]}')
    return keys


def scan(path, pos_keys):
    stats = {}

    def get(key):
        s = stats.get(key)
        if s is None:
            s = {'key': key, 'pos': key in pos_keys, 'n': 0,
                 'ob': 0.0, 'rb': 0.0, 'first': None, 'last': None,
                 'wins': set(), 'gaps_n': 0, 'gaps_sum': 0.0,
                 'gaps_sumsq': 0.0, 'gaps': [], 'last_ts': None}
            stats[key] = s
        return s

    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#') or len(row) < 11:
                continue
            dst = row[4]
            if not external_dst(dst):
                continue
            key = f'{row[2]}|{dst}|{row[5]}'
            if key not in pos_keys and not keep_negative(key):
                continue
            try:
                ts = float(row[0])
                ob = float(row[9] or 0)
                rb = float(row[10] or 0)
            except ValueError:
                continue
            s = get(key)
            s['n'] += 1
            s['ob'] += ob
            s['rb'] += rb
            if s['first'] is None or ts < s['first']:
                s['first'] = ts
            if s['last'] is None or ts > s['last']:
                s['last'] = ts
            w = int(ts // W)
            if len(s['wins']) < 4000:
                s['wins'].add(w)
            if s['last_ts'] is not None and ts >= s['last_ts']:
                g = ts - s['last_ts']
                s['gaps_n'] += 1
                s['gaps_sum'] += g
                s['gaps_sumsq'] += g * g
                if len(s['gaps']) < 1000:
                    s['gaps'].append(g)
            if s['last_ts'] is None or ts > s['last_ts']:
                s['last_ts'] = ts
    return stats


def periodicity(wins):
    """FFT peak share on the 5-minute binary activity series."""
    if len(wins) < 3:
        return 0.0, 0.0
    ws = sorted(wins)
    lo, hi = ws[0], ws[-1]
    if hi - lo > 2000:
        lo = hi - 2000
    n = hi - lo + 1
    x = np.zeros(n)
    for w in ws:
        if w >= lo:
            x[w - lo] = 1.0
    x -= x.mean()
    if not np.any(x):
        return 0.0, 0.0
    p = np.abs(np.fft.rfft(x)) ** 2
    if len(p) <= 2:
        return 0.0, 0.0
    p = p[1:]
    k = int(np.argmax(p)) + 1
    share = float(p.max() / max(p.sum(), 1e-12))
    period_s = n * W / k
    return share, period_s


def summarize(s):
    n = s['n']
    wins = s['wins']
    hours = len(wins) * W / 3600.0
    per_h = n / hours if hours > 0 else 0.0
    gaps_n = s['gaps_n']
    if gaps_n >= 2:
        mean_g = s['gaps_sum'] / gaps_n
        var_g = max(s['gaps_sumsq'] / gaps_n - mean_g * mean_g, 0.0)
        cv = math.sqrt(var_g) / mean_g if mean_g > 0 else 0.0
    else:
        mean_g = cv = 0.0
    med_g = statistics.median(s['gaps']) if s['gaps'] else 0.0
    near = (np.mean([abs(g - med_g) <= 0.2 * med_g for g in s['gaps']])
            if s['gaps'] and med_g > 0 else 0.0)
    per_share, per_s = periodicity(wins)
    score = (min(hours / (20 * W / 3600.0), 1.0)
             * min(per_h / 120.0, 1.0))
    bpf = s['ob'] / max(n, 1)
    rpf = s['rb'] / max(n, 1)
    gated = bpf >= 200.0 or rpf >= 100.0
    return {
        'key': s['key'], 'pos': s['pos'], 'n': n,
        'win_count': len(wins), 'active_hours': round(hours, 4),
        'flows_per_hour': round(per_h, 3),
        'gap_mean': round(mean_g, 3), 'gap_median': round(med_g, 3),
        'gap_cv': round(cv, 4), 'near_median': round(float(near), 4),
        'periodicity': round(per_share, 6),
        'period_s': round(per_s, 1),
        'bytes_per_flow': round(bpf, 2),
        'resp_per_flow': round(rpf, 2),
        'resp_ratio': round(s['rb'] / max(s['ob'] + s['rb'], 1), 4),
        'rule_gated': bool(gated),
        'rule_score_raw': round(score, 4),
        'rule_score': 0.0 if gated else round(score, 4),
        'span_hours': round((s['last'] - s['first']) / 3600.0, 4),
    }


def cmd_cache(ids):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'cache').mkdir(exist_ok=True)
    for cid in ids:
        path = (DATA / f'CTU-IoT-Malware-Capture-{cid}' /
                'conn.log.labeled')
        cache = OUT / 'cache' / f'{cid}.json'
        if cache.exists():
            print('cache exists', cid)
            continue
        print('pass 1', cid, flush=True)
        pk = positive_keys(path)
        print('positive pairs in labels', len(pk), flush=True)
        print('pass 2', cid, flush=True)
        stats = scan(path, pk)
        rows = [summarize(s) for s in stats.values()]
        rows = [r for r in rows if r['win_count'] >= 3]
        cache.write_text(json.dumps(rows), encoding='utf-8')
        print(cid, 'pairs kept', len(rows),
              'pos', sum(r['pos'] for r in rows), flush=True)


def load(cid):
    return json.loads((OUT / 'cache' / f'{cid}.json').read_text(encoding='utf-8'))


FEATURES = ['n', 'win_count', 'active_hours', 'flows_per_hour',
            'gap_mean', 'gap_median', 'gap_cv', 'near_median',
            'periodicity', 'period_s', 'bytes_per_flow', 'resp_per_flow',
            'resp_ratio', 'span_hours']


def matrix(rows):
    X = np.array([[r[f] for f in FEATURES] for r in rows], dtype=float)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    y = np.array([1 if r['pos'] else 0 for r in rows], dtype=int)
    return X, y


def rule_metrics(rows, th):
    tp = sum(1 for r in rows if r['pos'] and r['rule_score'] >= th)
    fp = sum(1 for r in rows if not r['pos'] and r['rule_score'] >= th)
    fn = sum(1 for r in rows if r['pos'] and r['rule_score'] < th)
    p = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * p * rec / max(p + rec, 1e-12)
    return {'threshold': th, 'tp': tp, 'fp': fp, 'fn': fn,
            'precision': round(p, 4), 'recall': round(rec, 4),
            'f1': round(f1, 4)}


def clf_metrics(y, score, threshold):
    tp = int(np.sum((y == 1) & (score >= threshold)))
    fp = int(np.sum((y == 0) & (score >= threshold)))
    fn = int(np.sum((y == 1) & (score < threshold)))
    p = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * p * rec / max(p + rec, 1e-12)
    return {'threshold': round(float(threshold), 4), 'tp': tp, 'fp': fp,
            'fn': fn, 'precision': round(p, 4), 'recall': round(rec, 4),
            'f1': round(f1, 4)}


def _log_features(X):
    X = X.copy()
    for j, name in enumerate(FEATURES):
        if name in ('n', 'active_hours', 'flows_per_hour', 'span_hours',
                    'bytes_per_flow', 'resp_per_flow', 'period_s',
                    'gap_mean', 'gap_median'):
            X[:, j] = np.log1p(np.clip(X[:, j], 0, None))
    return X


def _fit_logreg(X, y, l2=1e-2):
    from scipy.optimize import minimize
    mu = X.mean(axis=0)
    sd = X.std(axis=0)
    sd[sd == 0] = 1.0
    Z = (X - mu) / sd
    n = len(y)
    npos = max(int(y.sum()), 1)
    nneg = max(n - npos, 1)
    w = np.where(y == 1, n / (2.0 * npos), n / (2.0 * nneg))
    Zb = np.hstack([np.ones((n, 1)), Z])

    def obj(theta):
        z = Zb @ theta
        # stable logistic loss
        loss = np.sum(w * (np.logaddexp(0, z) - y * z)) / n
        loss += 0.5 * l2 * np.sum(theta[1:] ** 2)
        p = 1.0 / (1.0 + np.exp(-z))
        grad = Zb.T @ (w * (p - y)) / n
        grad[1:] += l2 * theta[1:]
        return loss, grad

    res = minimize(obj, np.zeros(Zb.shape[1]), jac=True, method='L-BFGS-B',
                   options={'maxiter': 1000})
    return {'theta': res.x, 'mu': mu, 'sd': sd}


def _predict(model, X):
    Z = (X - model['mu']) / model['sd']
    Zb = np.hstack([np.ones((len(Z), 1)), Z])
    z = Zb @ model['theta']
    return 1.0 / (1.0 + np.exp(-z))


def _auc(y, score):
    y = np.asarray(y)
    pos = score[y == 1]
    neg = score[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    # Mann-Whitney with tie handling
    order = np.argsort(score, kind='mergesort')
    ranks = np.empty(len(score), dtype=float)
    s_sorted = score[order]
    i = 0
    while i < len(s_sorted):
        j = i
        while j + 1 < len(s_sorted) and s_sorted[j + 1] == s_sorted[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    rsum = ranks[y == 1].sum()
    return float((rsum - len(pos) * (len(pos) + 1) / 2.0) / (len(pos) * len(neg)))


def _ap(y, score):
    y = np.asarray(y)
    if y.sum() == 0:
        return None
    order = np.argsort(-score)
    y = y[order]
    tp = np.cumsum(y)
    prec = tp / np.arange(1, len(y) + 1)
    return float(np.sum(prec * y) / y.sum())


def clf_metrics(y, score, threshold):
    tp = int(np.sum((y == 1) & (score >= threshold)))
    fp = int(np.sum((y == 0) & (score >= threshold)))
    fn = int(np.sum((y == 1) & (score < threshold)))
    p = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * p * rec / max(p + rec, 1e-12)
    return {'threshold': round(float(threshold), 4), 'tp': tp, 'fp': fp,
            'fn': fn, 'precision': round(p, 4), 'recall': round(rec, 4),
            'f1': round(f1, 4)}


def cmd_fit(train_ids, test_ids):
    tr_rows = [r for cid in train_ids for r in load(cid)]
    Xtr, ytr = matrix(tr_rows)
    Xtr = _log_features(Xtr)
    print('train', Xtr.shape, 'pos', int(ytr.sum()), flush=True)

    variants = {'full': FEATURES,
                'regularity': ['gap_cv', 'near_median', 'periodicity',
                               'period_s', 'gap_median']}
    report = {'features': FEATURES, 'train': list(train_ids),
              'test': list(test_ids), 'sample_mod': SAMPLE_MOD,
              'captures': {}, 'variants': {}}
    for vname, feats in variants.items():
        idx = [FEATURES.index(f) for f in feats]
        model = _fit_logreg(Xtr[:, idx], ytr)
        prob = _predict(model, Xtr[:, idx])
        grid = np.linspace(0.02, 0.98, 97)
        f1s = [clf_metrics(ytr, prob, t)['f1'] for t in grid]
        best_t = float(grid[int(np.argmax(f1s))])
        report['variants'][vname] = {
            'features': feats, 'train_threshold': best_t,
            'train_auc': _auc(ytr, prob), 'train_ap': _ap(ytr, prob)}
        for cid in test_ids:
            rows = load(cid)
            X, y = matrix(rows)
            s = _predict(model, _log_features(X)[:, idx])
            block = {'n_pairs': len(rows), 'n_pos': int(y.sum()),
                     'rule_0.7': rule_metrics(rows, 0.7),
                     'rule_0.5': rule_metrics(rows, 0.5),
                     'model_0.5': clf_metrics(y, s, 0.5),
                     'model_best_thr': clf_metrics(y, s, best_t)}
            auc = _auc(y, s)
            if auc is not None:
                block['roc_auc'] = round(auc, 4)
                block['pr_auc'] = round(_ap(y, s), 4)
            block['pos_rule_scores'] = sorted(
                (r['rule_score'] for r in rows if r['pos']), reverse=True)[:20]
            block['pos_model_scores'] = sorted(
                (round(float(v), 4) for v, yy in zip(s, y) if yy == 1),
                reverse=True)[:20]
            report['captures'].setdefault(cid, {})[vname] = block
            print(cid, vname, json.dumps(block), flush=True)

    for cid in test_ids:
        rows = load(cid)
        y = np.array([1 if r['pos'] else 0 for r in rows])
        for feat, direction in (('gap_cv', 'low'), ('periodicity', 'high')):
            v = np.array([r[feat] for r in rows], dtype=float)
            s = -v if direction == 'low' else v
            block = {'n_pairs': len(rows), 'n_pos': int(y.sum()),
                     'single_feature': feat, 'direction': direction}
            auc = _auc(y, s)
            if auc is not None:
                block['roc_auc'] = round(auc, 4)
                block['pr_auc'] = round(_ap(y, s), 4)
            report['captures'].setdefault(cid, {})[f'single_{feat}'] = block
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', OUT / 'summary.json')


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('cache')
    c.add_argument('captures', nargs='+')
    f = sub.add_parser('fit')
    f.add_argument('--train', nargs='+', required=True)
    f.add_argument('--test', nargs='+', required=True)
    args = ap.parse_args()
    if args.cmd == 'cache':
        cmd_cache(args.captures)
    else:
        cmd_fit(args.train, args.test)


if __name__ == '__main__':
    main()
