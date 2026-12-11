"""Round 510: same-protocol unsupervised baselines on entity windows.

All methods see the same 12 ECRS features and the same benign rows, and are
thresholded at the same benign budget. The comparison is not a cross-dataset
SOTA claim; it isolates how much of the role recall comes from the role
formula + local calibration versus a generic anomaly score.

Methods:
  * ECRS role score (scanner base / tie-break, flooder, exfil)
  * Isolation Forest (100 trees)
  * One-Class SVM (RBF, fit on a 500-row benign subsample)
  * Local Outlier Factor (novelty, 20 neighbours, 1,000-row benign subsample)

Output:
  results/round510_baselines/summary.json
  results/round510_baselines/table_body.tex
"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st
from ecrs_role_q_sweep import features as role_features
from ecrs_role_q_sweep import pcts, scores as role_scores
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

RNG = np.random.default_rng(510)
OC_SUB = 500
LOF_SUB = 1000
FEATURES = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
            'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
            'bytes_out', 'bytes_per_flow', 'flows_out']
# (dataset, role, budget)
TASKS = [('UWF', 'scanner', 0.01), ('UWF', 'exfil', 0.01),
         ('CICIDS', 'flooder', 0.05), ('CICIDS', 'scanner', 0.01),
         ('CTU', 'scanner', 0.01)]


def matrix(rows):
    return np.asarray([[st.features(r)[k] for k in FEATURES]
                       for r in rows])


def ecrs_scores_for(rows, benign_rows):
    ref = {k: np.sort(np.asarray([st.features(r)[k]
                                  for r in benign_rows]))
           for k in FEATURES}
    out = []
    for row in rows:
        out.append(role_scores(pcts(st.features(row), ref)))
    return out, ref


def evaluate(benign_scores, positive_scores, budget):
    return st.evaluate(benign_scores, positive_scores, [budget])[str(budget)]


def main():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by_ds = defaultdict(list)
    for row in rows:
        by_ds[row['dataset']].append(row)

    report = {
        'params': {
            'seed': 510,
            'features': FEATURES,
            'isolation_forest': {'n_estimators': 100, 'random_state': 42},
            'one_class_svm': {'subsample': OC_SUB, 'kernel': 'rbf',
                              'nu': 0.05, 'gamma': 'scale'},
            'lof': {'subsample': LOF_SUB, 'n_neighbors': 20,
                    'novelty': True},
            'threshold': 'scanner_tiebreak.budget_threshold (strict >)',
        },
        'tasks': [],
    }
    table = []
    for dataset, role, budget in TASKS:
        data = by_ds[dataset]
        benign = [r for r in data if r['label'] == 'benign']
        positive = [r for r in data if r['label'] == role]
        if not positive:
            continue

        X_ben = matrix(benign)
        scaler = StandardScaler().fit(X_ben)
        Z_ben = scaler.transform(X_ben)
        X_pos = matrix(positive)
        Z_pos = scaler.transform(X_pos)

        iso = IsolationForest(n_estimators=100, random_state=42, n_jobs=1)
        iso.fit(Z_ben)
        iso_ben = -iso.score_samples(Z_ben)
        iso_pos = -iso.score_samples(Z_pos)

        oc_idx = RNG.choice(len(Z_ben), min(OC_SUB, len(Z_ben)),
                            replace=False)
        oc = OneClassSVM(kernel='rbf', nu=0.05, gamma='scale').fit(
            Z_ben[oc_idx])
        oc_ben = -oc.score_samples(Z_ben)
        oc_pos = -oc.score_samples(Z_pos)

        lof_idx = RNG.choice(len(Z_ben), min(LOF_SUB, len(Z_ben)),
                             replace=False)
        lof = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(
            Z_ben[lof_idx])
        lof_ben = -lof.score_samples(Z_ben)
        lof_pos = -lof.score_samples(Z_pos)

        ecrs, ref = ecrs_scores_for(data, benign)
        pos_rows = [r for r in data if r['label'] == role]
        pos_idx = [i for i, r in enumerate(data) if r['label'] == role]
        ben_idx = [i for i, r in enumerate(data) if r['label'] == 'benign']
        ecrs_ben = {k: [ecrs[i][k] for i in ben_idx]
                    for k in ('scanner', 'flooder', 'exfil')}
        ecrs_pos = {k: [ecrs[i][k] for i in pos_idx]
                    for k in ('scanner', 'flooder', 'exfil')}

        base_ref = st.BenignRef(benign)
        base_scanner_ben = [st.scanner_score(r, base_ref, 0.0)
                            for r in benign]
        base_scanner_pos = [st.scanner_score(r, base_ref, 0.0)
                            for r in positive]
        tb_ref = st.BenignRef(benign)
        tb_ben = [st.scanner_score(r, tb_ref, 0.045) for r in benign]
        tb_pos = [st.scanner_score(r, tb_ref, 0.045) for r in positive]

        methods = {
            'ECRS': (ecrs_ben[role], ecrs_pos[role]),
            'IsolationForest': (iso_ben, iso_pos),
            'OneClassSVM': (oc_ben, oc_pos),
            'LOF': (lof_ben, lof_pos),
        }
        if role == 'scanner':
            methods['ECRS-v2'] = (base_scanner_ben, base_scanner_pos)
            methods['ECRS-v2.1'] = (tb_ben, tb_pos)

        block = {'dataset': dataset, 'role': role, 'budget': budget,
                 'n_benign': len(benign), 'n_positive': len(positive),
                 'methods': {}}
        for name, (ben_scores, pos_scores) in methods.items():
            res = evaluate(ben_scores, pos_scores, budget)
            block['methods'][name] = res
            table.append((dataset, role, budget, name, res))
        report['tasks'].append(block)
        print(dataset, role, budget, json.dumps(
            block['methods'], ensure_ascii=False), flush=True)

    dst = ROOT / 'results' / 'round510_baselines'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = []
    for dataset, role, budget, name, res in table:
        lines.append(
            f"{dataset} & {role} & {int(budget*100)}\\% & {name} & "
            f"{res['recall']:.3f} & {res['benign_alert']*100:.2f}\\% \\\\")
    (dst / 'table_body.tex').write_text('\n'.join(lines) + '\n',
                                        encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
