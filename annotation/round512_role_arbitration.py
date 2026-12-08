"""Round 512: two-stage role arbitration for exfil/flooder attribution.

Problem: the scanner score saturates for any high-fanout entity, so the
top-1 + margin rule often assigns scanner to exfil/flooder windows.

Stage 1 (candidate): keep every role whose ECRS score passes its benign q.

Stage 2 (specificity): each role has necessary conditions, scored as the
minimum of the defining benign percentiles:

  scanner : min(pct_ports, pct_peers)
  exfil   : min(pct_bytes, pct_bytes_per_flow, 1-pct_resp, 1-pct_peers)
  flooder : min(pct_repeat, pct_bytes, 1-pct_resp, 1-pct_peers)
  victim  : min(pct_peers_in, 1-pct_in_ports, pct_dir)

Assign the candidate with the largest specificity if it is at least q_spec
(0.95); otherwise `none`. This keeps the role scores unchanged and only
changes the assignment. q_spec is pre-registered, not tuned on the target.

Output:
  results/round512_role_arbitration/summary.json
  results/round512_role_arbitration/table_body.tex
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

from ecrs_role_q_sweep import features as role_features
from ecrs_role_q_sweep import pcts, scores as role_scores

GT_ROLES = ('scanner', 'flooder', 'exfil', 'victim')
Q = {'scanner': 0.95, 'flooder': 0.95, 'exfil': 0.99,
     'victim': 0.99, 'infected': 0.99}
Q_SPEC = 0.95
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


def specificity(p):
    low_peers = 1.0 - p['peers_out']
    low_resp = 1.0 - p['resp_ratio']
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': min(p['bytes_out'], p['bytes_per_flow'],
                     low_resp, low_peers),
        'flooder': min(p['repeat_max'], p['bytes_out'],
                       low_resp, low_peers),
        'victim': min(p['peers_in'], 1.0 - p['in_ports'], p['dir_ratio']),
        'infected': min(1.0 - p['repeat_cv'], p['repeat_max'],
                        p['ext_ratio']),
    }


def gate_exfil(p, f):
    return (p['bytes_out'] >= 0.99 and p['bytes_per_flow'] >= 0.95
            and f['resp_ratio'] <= 0.10 and f['peers_out'] <= 2)


def gate_flooder(p, f):
    return (p['repeat_max'] >= 0.98 and p['bytes_out'] >= 0.90
            and f['resp_ratio'] <= 0.10 and f['peers_out'] <= 3)


def assign(rows, benign, mode):
    ref = {k: np.sort(np.asarray([role_features(r)[k] for r in benign]))
           for k in role_features(benign[0])}
    out = []
    for row in rows:
        f = role_features(row)
        p = pcts(f, ref)
        sc = role_scores(p)
        spec = specificity(p)
        cand = [r for r in Q if sc.get(r, 0.0) >= Q[r]]
        if mode == 'top1':
            order = sorted(sc.items(), key=lambda kv: -kv[1])
            top, second = order[0], order[1]
            out.append(top[0] if (top[1] >= Q[top[0]]
                                  and top[1] - second[1] >= 0.05) else 'none')
        elif mode == 'spec':
            best = max(cand, key=lambda r: spec[r], default=None)
            out.append(best if best and spec[best] >= Q_SPEC else 'none')
        elif mode == 'gate':
            if sc.get('exfil', 0.0) >= Q['exfil'] and gate_exfil(p, f):
                out.append('exfil')
            elif sc.get('flooder', 0.0) >= Q['flooder'] and gate_flooder(p, f):
                out.append('flooder')
            elif sc.get('scanner', 0.0) >= Q['scanner']:
                out.append('scanner')
            elif sc.get('victim', 0.0) >= Q['victim']:
                out.append('victim')
            else:
                out.append('none')
        else:
            raise ValueError(mode)
    return out


def summarize(rows, predicted):
    gt = [r['label'] if r['label'] in GT_ROLES else 'benign' for r in rows]
    role_idx = [i for i, g in enumerate(gt) if g in GT_ROLES]
    benign_idx = [i for i, g in enumerate(gt) if g == 'benign']
    correct = sum(1 for i in role_idx if predicted[i] == gt[i])
    coverage = sum(1 for i in role_idx if predicted[i] != 'none')
    false_role = sum(1 for i in benign_idx if predicted[i] != 'none')
    per = {}
    for role in GT_ROLES:
        tp = sum(1 for i in role_idx
                 if gt[i] == role and predicted[i] == role)
        n_gt = sum(1 for i in role_idx if gt[i] == role)
        n_pred = sum(1 for i in role_idx if predicted[i] == role)
        per[role] = {'n_gt': n_gt, 'tp': tp,
                     'recall': round(tp / n_gt, 4) if n_gt else None,
                     'precision': round(tp / n_pred, 4) if n_pred else None}
    return {
        'top1_accuracy': round(correct / max(len(role_idx), 1), 4),
        'top1_ci': wilson(correct, len(role_idx)),
        'coverage': round(coverage / max(len(role_idx), 1), 4),
        'benign_false_role': round(false_role / max(len(benign_idx), 1), 5),
        'benign_false_role_ci': wilson(false_role, len(benign_idx)),
        'per_role': per,
        'confusion': dict(Counter(
            f'{g}->{p}' for g, p in zip(gt, predicted) if g in GT_ROLES)),
    }


def main():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by = defaultdict(list)
    for row in rows:
        by[row['dataset']].append(row)

    report = {'q_spec': Q_SPEC, 'datasets': {}}
    table = []
    for dataset in ('UWF', 'CICIDS', 'CTU'):
        data = by[dataset]
        benign = [r for r in data if r['label'] == 'benign']
        if not any(r['label'] in GT_ROLES for r in data):
            continue
        report['datasets'][dataset] = {'n_benign': len(benign),
                                       'n_role': sum(
                                           1 for r in data
                                           if r['label'] in GT_ROLES)}
        for mode in ('top1', 'gate', 'spec'):
            pred = assign(data, benign, mode)
            summary = summarize(data, pred)
            report['datasets'][dataset][mode] = summary
            table.append((dataset, mode, summary['top1_accuracy'],
                          summary['coverage'], summary['benign_false_role']))
            print(dataset, mode, json.dumps(summary, ensure_ascii=False),
                  flush=True)

    dst = ROOT / 'results' / 'round512_role_arbitration'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = []
    for dataset, mode, top1, coverage, false_role in table:
        lines.append(f"{dataset} & {mode} & {top1:.3f} & {coverage:.3f} & "
                     f"{false_role*100:.2f}\\% \\\\")
    (dst / 'table_body.tex').write_text('\n'.join(lines) + '\n',
                                        encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
