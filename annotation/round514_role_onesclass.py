"""Round 514: role-specific one-class arbitration (ECRS-v4 candidate).

Fixed percentile gates did not transfer (Round513). This variant learns a
role-specific one-class model on the local benign rows *in that role's own
feature subspace*, thresholds it at the local benign budget, and assigns the
role with the largest normalized anomaly margin.

Role subspaces (all oriented so larger = more role-like):
  scanner : ports_out, peers_out
  exfil   : bytes_out, bytes_per_flow, -resp_ratio, -peers_out
  flooder : repeat_max, bytes_out, -resp_ratio, -peers_out
  victim  : peers_in, -in_ports, dir_ratio

No attack labels are used to fit. Evaluation is UWF/CICIDS/CTU (development)
plus AIT-NDS and IoT-SFC (external, not used for design).

Output:
  results/round514_role_onesclass/summary.json
  results/round514_role_onesclass/table_body.tex
"""
from __future__ import annotations

import csv
import importlib.util
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

ROLE_FEATS = {
    'scanner': ['ports_out', 'peers_out'],
    'exfil': ['bytes_out', 'bytes_per_flow', 'neg_resp', 'neg_peers'],
    'flooder': ['repeat_max', 'bytes_out', 'neg_resp', 'neg_peers'],
    'victim': ['peers_in', 'neg_in_ports', 'dir_ratio'],
}
BUDGET = {'scanner': 0.01, 'exfil': 0.01, 'flooder': 0.05,
          'victim': 0.01}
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


def orient(f):
    out = dict(f)
    out['neg_resp'] = -f['resp_ratio']
    out['neg_peers'] = -f['peers_out']
    out['neg_in_ports'] = -f['in_ports']
    return out


def matrix(rows, role):
    keys = ROLE_FEATS[role]
    return np.asarray([[orient(f)[k] for k in keys] for f in rows])


def fit_role(benign_feats, role):
    X = matrix(benign_feats, role)
    scaler = StandardScaler().fit(X)
    Zb = scaler.transform(X)
    model = IsolationForest(n_estimators=100, random_state=42, n_jobs=1)
    model.fit(Zb)
    ben = -model.score_samples(Zb)
    mean, std = float(ben.mean()), float(ben.std()) + 1e-9
    k = max(int(round(BUDGET[role] * len(ben))), 1)
    thr = float(np.sort(ben)[-k - 1])
    return scaler, model, mean, std, thr


def score_rows(rows, role, fitted):
    scaler, model, mean, std, thr = fitted
    X = matrix(rows, role)
    s = -model.score_samples(scaler.transform(X))
    z = (s - mean) / std
    return s, z


BASE_FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports',
              'ext_ratio', 'resp_ratio', 'repeat_max', 'repeat_cv',
              'dir_ratio', 'bytes_out', 'bytes_per_flow']


def gate_ok(role, p):
    if role == 'exfil':
        return p['bytes_out'] >= 0.90 and p['bytes_per_flow'] >= 0.90
    if role == 'flooder':
        return p['repeat_max'] >= 0.90 and p['bytes_out'] >= 0.90
    return True


def assign(rows, benign_feats):
    fitted = {r: fit_role(benign_feats, r) for r in ROLE_FEATS}
    per_role = {r: score_rows(rows, r, fitted[r]) for r in ROLE_FEATS}
    ref = {k: np.sort(np.asarray([f[k] for f in benign_feats]))
           for k in BASE_FEATS}
    out = []
    for i, row in enumerate(rows):
        p = {k: float(np.searchsorted(ref[k], row[k], side='left'))
             / len(ref[k]) for k in BASE_FEATS}
        cand = [r for r in ROLE_FEATS
                if per_role[r][0][i] >= fitted[r][4] and gate_ok(r, p)]
        if not cand:
            out.append('none')
            continue
        best = max(cand, key=lambda r: per_role[r][1][i])
        out.append(best)
    return out


def summarize(gt, pred, benign_pred):
    role_idx = [i for i, g in enumerate(gt) if g not in ('benign', 'none')]
    correct = sum(1 for i in role_idx if pred[i] == gt[i])
    coverage = sum(1 for i in role_idx if pred[i] != 'none')
    per = {}
    for role in sorted({gt[i] for i in role_idx}):
        tp = sum(1 for i in role_idx
                 if gt[i] == role and pred[i] == role)
        n_gt = sum(1 for i in role_idx if gt[i] == role)
        n_pred = sum(1 for i in role_idx if pred[i] == role)
        per[role] = {'n_gt': n_gt, 'tp': tp,
                     'recall': round(tp / n_gt, 4) if n_gt else None,
                     'precision': round(tp / n_pred, 4) if n_pred else None}
    false = sum(1 for p in benign_pred if p != 'none')
    return {'n_role': len(role_idx),
            'top1_accuracy': round(correct / max(len(role_idx), 1), 4),
            'top1_ci': wilson(correct, len(role_idx)),
            'coverage': round(coverage / max(len(role_idx), 1), 4),
            'benign_false_role': round(false / max(len(benign_pred), 1), 5),
            'benign_false_role_ci': wilson(false, len(benign_pred)),
            'per_role': per}


def eval_entity_csv():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by = defaultdict(list)
    for row in rows:
        by[row['dataset']].append(row)
    out = {}
    for ds in ('UWF', 'CICIDS', 'CTU'):
        data = by[ds]
        benign = [st.features(r) for r in data if r['label'] == 'benign']
        allf = [st.features(r) for r in data]
        gt = [r['label'] if r['label'] in ROLE_FEATS else 'benign'
              for r in data]
        pred = assign(allf, benign)
        benign_idx = [i for i, g in enumerate(gt) if g == 'benign']
        out[ds] = summarize(gt, pred, [pred[i] for i in benign_idx])
    return out


def eval_ait():
    spec = importlib.util.spec_from_file_location(
        'ait', ROOT / 'annotation' / 'ait_nds_exfil_scanner.py')
    ait = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ait)
    out = {}
    for proto in ('udp', 'tcp'):
        flows = ait.read_udp() if proto == 'udp' else ait.read_tcp()
        benign_labels = ait.BENIGN_UDP if proto == 'udp' else ait.BENIGN_TCP
        ben = ait.window(flows, lambda lab: lab in benign_labels)
        allw = ait.window(flows, lambda lab: True)
        gt_map = {}
        for flow in flows:
            w = int(flow['ts'] // ait.W)
            if flow['label'] in ait.EXFIL:
                gt_map[(w, flow['src'])] = 'exfil'
            elif flow['label'] in ait.SCAN:
                gt_map[(w, flow['src'])] = 'scanner'
            elif flow['label'] in ait.CRACK:
                gt_map[(w, flow['src'])] = 'flooder'
        keys = list(allw)
        allf = [dict(allw[k]) for k in keys]
        benign = [dict(v) for v in ben.values()]
        pred = assign(allf, benign)
        gt = [gt_map.get(k, 'benign') for k in keys]
        benign_idx = [i for i, g in enumerate(gt) if g == 'benign']
        out[f'ait_{proto}'] = summarize(
            gt, pred, [pred[i] for i in benign_idx])
    return out


def eval_iot_sfc():
    spec = importlib.util.spec_from_file_location(
        'sfc', ROOT / 'annotation' / 'iot_sfc_chain.py')
    sfc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sfc)
    ben = [sfc.feats(r, True) for r in pq.read_table(sfc.BEN).to_pylist()]
    types = {r['wi']: r for r in pq.read_table(sfc.TYPES).to_pylist()}
    atk = pq.read_table(sfc.ATK).to_pylist()
    allf, gt = [], []
    for r in atk:
        meta = types.get(r['wi'])
        if not meta:
            continue
        atypes = [a for a in (meta['atype'] or '').split(',') if a]
        roles = [sfc.ROLE[a] for a in atypes if a in sfc.ROLE]
        allf.append(sfc.feats(r))
        gt.append(roles[0] if roles else 'none')
    pred = assign(allf, ben)
    benign_pred = assign([sfc.feats(r, True)
                          for r in pq.read_table(sfc.BEN).to_pylist()], ben)
    return summarize(gt, pred, benign_pred)


def main():
    report = {'entity_csv': eval_entity_csv(),
              'ait': eval_ait(),
              'iot_sfc': eval_iot_sfc()}
    dst = ROOT / 'results' / 'round514_role_onesclass'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
