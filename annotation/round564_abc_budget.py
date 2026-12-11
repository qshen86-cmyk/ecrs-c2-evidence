"""Round 564: Alarm-Budget Calibration (ABC) comparator.

The second review asks for the closest published operating-point method:
a supervised classifier whose threshold is set from local benign traffic
under a stated false-alarm budget (Almalawi, Symmetry 2026).  This script
runs two supervised variants on the same entity-window rows and the same
budgets as Round 510:

  * in_dataset_cv: 5-fold out-of-fold logistic regression on the dataset's
    own benign + positive rows; threshold set on the OOF benign scores.
    This is a supervised in-dataset upper bound.
  * leave_one_dataset_out: train on the other datasets' benign + positive
    rows for the same role, threshold set on the held-out dataset's benign
    scores, evaluate on its positives.  This is the ABC-style cross-site
    protocol: the model is supervised elsewhere, the budget is local.

Both variants use the same 12 features and the same strict `>` threshold
convention as `scanner_tiebreak.evaluate`.  They are labelled as an adapted
ABC comparator, not the authors' released implementation.

Usage:
  python -I annotation/round564_abc_budget.py
"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

FEATURES = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
            'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
            'bytes_out', 'bytes_per_flow', 'flows_out']
TASKS = [('UWF', 'scanner', 0.01), ('UWF', 'exfil', 0.01),
         ('CICIDS', 'flooder', 0.05), ('CICIDS', 'scanner', 0.01),
         ('CTU', 'scanner', 0.01)]
OUT = ROOT / 'results' / 'round564_abc_budget'
SEED = 564


def matrix(rows):
    return np.asarray([[st.features(r)[k] for k in FEATURES] for r in rows],
                      dtype=float)


def fit_model(train_rows):
    scaler = StandardScaler().fit(matrix(train_rows))
    X_train = scaler.transform(matrix(train_rows))
    y_train = np.asarray([0 if r['label'] == 'benign' else 1
                          for r in train_rows])
    clf = LogisticRegression(max_iter=2000, class_weight='balanced',
                             solver='lbfgs', random_state=SEED)
    clf.fit(X_train, y_train)
    return scaler, clf


def score_rows(model, rows):
    scaler, clf = model
    X = scaler.transform(matrix(rows))
    return clf.predict_proba(X)[:, 1]


def in_dataset_cv(data, role, budget):
    labeled = [r for r in data if r['label'] in ('benign', role)]
    y = np.asarray([0 if r['label'] == 'benign' else 1 for r in labeled])
    n_splits = min(5, int(y.sum()), int((y == 0).sum()))
    if n_splits < 2:
        return None
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=SEED)
    oof = np.zeros(len(labeled), dtype=float)
    for tr_idx, te_idx in skf.split(np.zeros(len(labeled)), y):
        model = fit_model([labeled[i] for i in tr_idx])
        oof[te_idx] = score_rows(model, [labeled[i] for i in te_idx])
    ben = oof[y == 0]
    pos = oof[y == 1]
    res = st.evaluate(ben, pos, [budget])[str(budget)]
    res['auc'] = round(st.auc(pos, ben), 4) if len(ben) and len(pos) else None
    res['n_benign'] = int(len(ben))
    res['n_positive'] = int(len(pos))
    res['folds'] = n_splits
    return res


def leave_one_dataset_out(by_ds, role, budget, held_out):
    rows = []
    for ds, data in by_ds.items():
        ben = [r for r in data if r['label'] == 'benign']
        pos = [r for r in data if r['label'] == role]
        if ben and pos:
            rows.append((ds, ben, pos))
    held_rows = [x for x in rows if x[0] == held_out]
    if not held_rows or len(rows) < 2:
        return None
    _, ben_test, pos_test = held_rows[0]
    train = []
    for ds, ben, pos in rows:
        if ds == held_out:
            continue
        train.extend(ben)
        train.extend(pos)
    if not train:
        return None
    model = fit_model(train)
    scores_ben = score_rows(model, ben_test)
    scores_pos = score_rows(model, pos_test)
    res = st.evaluate(scores_ben, scores_pos, [budget])[str(budget)]
    res['auc'] = round(st.auc(scores_pos, scores_ben), 4)
    res['held_out'] = held_out
    res['train_datasets'] = sorted({d for d, _, _ in rows if d != held_out})
    res['n_benign'] = len(scores_ben)
    res['n_positive'] = len(scores_pos)
    return res


def main():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by_ds = defaultdict(list)
    for row in rows:
        by_ds[row['dataset']].append(row)

    report = {'params': {'features': FEATURES, 'seed': SEED,
                         'classifier': 'LogisticRegression(class_weight=balanced)',
                         'threshold': 'scanner_tiebreak.budget_threshold (strict >)'},
              'tasks': []}
    lines = []
    for dataset, role, budget in TASKS:
        data = by_ds[dataset]
        if not any(r['label'] == role for r in data):
            continue
        block = {'dataset': dataset, 'role': role, 'budget': budget}
        cv = in_dataset_cv(data, role, budget)
        if cv:
            block['in_dataset_cv'] = cv
            lines.append((dataset, role, budget, 'in-dataset CV',
                          cv['recall'], cv['benign_alert']))
        lodo = leave_one_dataset_out(by_ds, role, budget, dataset)
        if lodo:
            block['leave_one_dataset_out'] = lodo
            lines.append((dataset, role, budget,
                          f"LODO ({lodo['held_out']})",
                          lodo['recall'], lodo['benign_alert']))
        report['tasks'].append(block)
        print(json.dumps(block, ensure_ascii=False), flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    tex = []
    for dataset, role, budget, mode, recall, alert in lines:
        tex.append(f"{dataset} & {role} & {int(budget * 100)}\\% & {mode} & "
                   f"{recall:.3f} & {alert * 100:.2f}\\% \\\\")
    (OUT / 'table_body.tex').write_text('\n'.join(tex) + '\n', encoding='utf-8')
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
