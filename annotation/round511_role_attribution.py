"""Round 511: role attribution, not just per-role recall.

ECRS emits a role (scanner/flooder/exfil/victim/infected) with a per-role
budget and a margin. A generic anomaly detector emits one score; to compare
role attribution we wrap it with the same per-role budgets: assign the role
whose benign threshold is exceeded by the largest margin, otherwise "none".
This is a generous wrapper, not a strawman.

Outputs:
  results/round511_role_attribution/summary.json
  results/round511_role_attribution/table_body.tex
"""
from __future__ import annotations

import csv
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st
from ecrs_role_q_sweep import pcts, scores as role_scores
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

RNG = np.random.default_rng(511)
OC_SUB = 500
LOF_SUB = 1000
FEATURES = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
            'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
            'bytes_out', 'bytes_per_flow', 'flows_out']
Q = {'scanner': 0.95, 'flooder': 0.95, 'exfil': 0.99,
     'victim': 0.99, 'infected': 0.99}
BUDGET = {'scanner': 0.01, 'flooder': 0.05, 'exfil': 0.01,
          'victim': 0.01, 'infected': 0.01}
GT_ROLES = ('scanner', 'flooder', 'exfil', 'victim')
Z = 1.959963984540054


def wilson(k, n):
    if n == 0:
        return None
    p = k / n
    denom = 1 + Z * Z / n
    center = (p + Z * Z / (2 * n)) / denom
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / denom
    return [round(max(0.0, center - half), 4),
            round(min(1.0, center + half), 4)]


def matrix(rows):
    return np.asarray([[st.features(r)[k] for k in FEATURES] for r in rows])


def unsup_scores(benign, all_rows):
    X_ben = matrix(benign)
    scaler = StandardScaler().fit(X_ben)
    Z_ben = scaler.transform(X_ben)
    Z_all = scaler.transform(matrix(all_rows))
    out = {}
    iso = IsolationForest(n_estimators=100, random_state=42, n_jobs=1)
    iso.fit(Z_ben)
    out['IsolationForest'] = -iso.score_samples(Z_all)
    oc_idx = RNG.choice(len(Z_ben), min(OC_SUB, len(Z_ben)), replace=False)
    oc = OneClassSVM(kernel='rbf', nu=0.05, gamma='scale').fit(Z_ben[oc_idx])
    out['OneClassSVM'] = -oc.score_samples(Z_all)
    lof_idx = RNG.choice(len(Z_ben), min(LOF_SUB, len(Z_ben)), replace=False)
    lof = LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Z_ben[lof_idx])
    out['LOF'] = -lof.score_samples(Z_all)
    return out


def ecrs_assign(rows, benign):
    from ecrs_role_q_sweep import features as role_features
    ref = {k: np.sort(np.asarray([role_features(r)[k] for r in benign]))
           for k in role_features(benign[0])}
    out = []
    for row in rows:
        sc = role_scores(pcts(role_features(row), ref))
        order = sorted(sc.items(), key=lambda kv: -kv[1])
        top, second = order[0], order[1]
        if top[1] >= Q[top[0]] and (top[1] - second[1]) >= 0.05:
            out.append(top[0])
        else:
            out.append('none')
    return out


def summarize(rows, predicted):
    gt = [r['label'] if r['label'] in GT_ROLES else 'benign' for r in rows]
    labels = list(GT_ROLES) + ['infected']
    confusion = Counter((g, p if p in labels else 'none')
                        for g, p in zip(gt, predicted))
    role_rows = [i for i, g in enumerate(gt) if g in GT_ROLES]
    benign_rows = [i for i, g in enumerate(gt) if g == 'benign']
    correct = sum(1 for i in role_rows if predicted[i] == gt[i])
    coverage = sum(1 for i in role_rows if predicted[i] != 'none')
    benign_false = sum(1 for i in benign_rows if predicted[i] != 'none')
    per_role = {}
    for role in GT_ROLES:
        tp = sum(1 for i in role_rows
                 if gt[i] == role and predicted[i] == role)
        n_gt = sum(1 for i in role_rows if gt[i] == role)
        n_pred = sum(1 for i in role_rows if predicted[i] == role)
        per_role[role] = {
            'n_gt': n_gt, 'tp': tp,
            'recall': round(tp / n_gt, 4) if n_gt else None,
            'precision': round(tp / n_pred, 4) if n_pred else None,
        }
    return {
        'n_role_windows': len(role_rows),
        'top1_accuracy': round(correct / max(len(role_rows), 1), 4),
        'top1_ci': wilson(correct, len(role_rows)),
        'any_role_coverage': round(coverage / max(len(role_rows), 1), 4),
        'benign_false_role': round(benign_false / max(len(benign_rows), 1), 5),
        'benign_false_role_ci': wilson(benign_false, len(benign_rows)),
        'per_role': per_role,
        'confusion': {f'{g}->{p}': c for (g, p), c in confusion.items()},
    }


def wrapper_assign(data, scores, benign):
    """Assign the role whose benign threshold is exceeded by max margin."""
    benign_idx = [i for i, r in enumerate(data) if r['label'] == 'benign']
    out = {}
    for method, arr in scores.items():
        qs = np.sort(np.asarray([arr[i] for i in benign_idx]))
        thresholds = {}
        for role in Q:
            k = max(int(round(BUDGET[role] * len(qs))), 1)
            thresholds[role] = float(qs[-k - 1])
        assigned = []
        for value in arr:
            margins = {r: value - thresholds[r] for r in Q}
            best = max(margins, key=margins.get)
            assigned.append(best if margins[best] > 0 else 'none')
        out[method] = assigned
    return out


def main():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by = defaultdict(list)
    for row in rows:
        by[row['dataset']].append(row)

    report = {'datasets': {}}
    table = []
    for dataset in ('UWF', 'CICIDS', 'CTU'):
        data = by[dataset]
        benign = [r for r in data if r['label'] == 'benign']
        role_rows = [r for r in data if r['label'] in GT_ROLES]
        if not role_rows:
            continue
        ecrs_pred = ecrs_assign(data, benign)
        ecrs = summarize(data, ecrs_pred)
        report['datasets'][dataset] = {
            'n_benign': len(benign), 'n_role': len(role_rows),
            'gt_counts': dict(Counter(r['label'] for r in role_rows)),
            'ECRS': ecrs,
        }
        table.append((dataset, 'ECRS', ecrs['top1_accuracy'],
                      ecrs['any_role_coverage'], ecrs['benign_false_role']))
        print(dataset, 'ECRS', json.dumps(ecrs, ensure_ascii=False),
              flush=True)

        all_scores = unsup_scores(benign, data)
        wrapper = wrapper_assign(data, all_scores, benign)
        for method, assigned in wrapper.items():
            summary = summarize(data, assigned)
            report['datasets'][dataset][method] = summary
            table.append((dataset, method, summary['top1_accuracy'],
                          summary['any_role_coverage'],
                          summary['benign_false_role']))
            print(dataset, method, json.dumps(summary, ensure_ascii=False),
                  flush=True)

    dst = ROOT / 'results' / 'round511_role_attribution'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = []
    for dataset, method, top1, coverage, false_role in table:
        lines.append(f"{dataset} & {method} & {top1:.3f} & "
                     f"{coverage:.3f} & {false_role*100:.2f}\\% \\\\")
    (dst / 'table_body.tex').write_text('\n'.join(lines) + '\n',
                                        encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
