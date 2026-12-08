"""Cross-dataset role calibration with benign-referenced normalization.

Three feature modes:
    raw        : absolute window features
    benign_pct : each feature mapped to its percentile w.r.t. the benign
                 distribution of the same dataset (domain adaptation)
    ratios     : scale-free ratios only

Trains balanced GBDT and reports cross-dataset AUC / recall@95%.
Input: annotation/entity_gt_windows.csv
"""
from __future__ import annotations

import csv
import random
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold

CSV = Path('annotation/entity_gt_windows.csv')
RAW = ['flows_out', 'flows_in', 'peers_out', 'peers_in', 'ports_out',
       'in_ports', 'bytes_out', 'bytes_in', 'ext_bytes_out', 'repeat_max',
       'repeat_cv', 'dir_ratio', 'resp_ratio', 'bytes_per_flow',
       'ext_ratio', 'has_445', 'has_53', 'has_80', 'is_internal']
RATIOS = ['dir_ratio', 'resp_ratio', 'bytes_per_flow', 'ext_ratio',
          'repeat_cv', 'has_445', 'has_53', 'has_80', 'is_internal']


def fnum(r, k):
    try:
        return float(r[k] if r[k] != '' else 0)
    except (TypeError, ValueError):
        return 0.0


def load():
    rows = list(csv.DictReader(open(CSV, encoding='utf-8')))
    return [r for r in rows if r['label'] in ('scanner', 'benign')]


def raw_matrix(rows):
    return np.asarray([[fnum(r, k) for k in RAW] for r in rows])


def benign_pct_matrix(rows):
    by_ds = defaultdict(list)
    for r in rows:
        if r['label'] == 'benign':
            by_ds[r['dataset']].append(r)
    refs = {}
    for ds, ben in by_ds.items():
        refs[ds] = {k: np.sort(np.asarray([fnum(r, k) for r in ben]))
                    for k in RAW}
    X = []
    for r in rows:
        ds = r['dataset']
        vec = []
        for k in RAW:
            ref = refs.get(ds)
            v = fnum(r, k)
            if ref is None or len(ref[k]) == 0:
                vec.append(0.5)
            else:
                vec.append(float(np.searchsorted(ref[k], v)) / len(ref[k]))
        X.append(vec)
    return np.asarray(X)


def ratio_matrix(rows):
    X = []
    for r in rows:
        X.append([fnum(r, k) for k in RATIOS])
    return np.asarray(X)


def balanced(rows, ratio=10, seed=0):
    pos = [r for r in rows if r['label'] == 'scanner']
    neg = [r for r in rows if r['label'] == 'benign']
    random.Random(seed).shuffle(neg)
    return pos + neg[:max(len(pos) * ratio, 50)]


def cross_eval(rows, X, tag):
    for train_ds, test_ds in (('CTU+CICIDS', 'UWF'), ('UWF', 'CTU+CICIDS')):
        tr_idx = [i for i, r in enumerate(rows)
                  if r['label'] in ('scanner', 'benign')
                  and ((r['dataset'] != 'UWF') if train_ds == 'CTU+CICIDS'
                       else (r['dataset'] == 'UWF'))]
        te_idx = [i for i, r in enumerate(rows)
                  if r['label'] in ('scanner', 'benign')
                  and ((r['dataset'] == 'UWF') if test_ds == 'UWF'
                       else (r['dataset'] != 'UWF'))]
        tr_pos = [i for i in tr_idx if rows[i]['label'] == 'scanner']
        tr_neg = [i for i in tr_idx if rows[i]['label'] == 'benign']
        random.Random(0).shuffle(tr_neg)
        use = tr_pos + tr_neg[:max(len(tr_pos) * 10, 50)]
        Xtr, ytr = X[use], np.asarray([1 if rows[i]['label'] == 'scanner' else 0
                                       for i in use])
        Xte, yte = X[te_idx], np.asarray([1 if rows[i]['label'] == 'scanner' else 0
                                          for i in te_idx])
        if len(set(ytr)) < 2 or len(set(yte)) < 2:
            print(tag, train_ds, '->', test_ds, 'single-class', flush=True)
            continue
        clf = GradientBoostingClassifier(random_state=0).fit(Xtr, ytr)
        p = clf.predict_proba(Xte)[:, 1]
        auc = roc_auc_score(yte, p)
        benign = p[yte == 0]
        thr = np.quantile(benign, 0.95) if len(benign) else 1
        rec = float(np.mean(p[yte == 1] >= thr)) if (yte == 1).any() else None
        print(tag, train_ds, '->', test_ds, 'train_pos', int(ytr.sum()),
              'test_pos', int(yte.sum()), 'auc', round(auc, 3),
              'recall95', round(rec, 3) if rec is not None else None, flush=True)


def within_eval(rows, X, tag):
    y = np.asarray([1 if r['label'] == 'scanner' else 0 for r in rows])
    groups = [r['dataset'] + '|' + r['source'] for r in rows]
    gk = GroupKFold(n_splits=5)
    aucs, recs = [], []
    for tr, te in gk.split(X, y, groups):
        pos = np.where(y[tr] == 1)[0]
        neg = np.where(y[tr] == 0)[0]
        if len(pos) == 0 or len(neg) == 0 or len(set(y[te])) < 2:
            continue
        neg = list(neg)
        random.Random(0).shuffle(neg)
        neg = neg[:max(len(pos) * 10, 50)]
        idx = np.concatenate([pos, neg])
        clf = GradientBoostingClassifier(random_state=0).fit(X[tr][idx], y[tr][idx])
        p = clf.predict_proba(X[te])[:, 1]
        aucs.append(roc_auc_score(y[te], p))
        benign = p[y[te] == 0]
        thr = np.quantile(benign, 0.95)
        recs.append(float(np.mean(p[y[te] == 1] >= thr)))
    print(tag, 'within CV auc', round(float(np.mean(aucs)), 3) if aucs else None,
          'recall95', round(float(np.mean(recs)), 3) if recs else None,
          'folds', len(aucs), flush=True)


def main():
    rows = load()
    print('rows', len(rows), 'pos', sum(1 for r in rows if r['label'] == 'scanner'))
    for tag, fn in (('raw', raw_matrix), ('benign_pct', benign_pct_matrix),
                    ('ratios', ratio_matrix)):
        X = fn(rows)
        print('===', tag, 'dim', X.shape, flush=True)
        cross_eval(rows, X, tag)
        within_eval(rows, X, tag)


if __name__ == '__main__':
    main()
