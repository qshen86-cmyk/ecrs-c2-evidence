"""Round 513: frozen ECRS-v3 gate on independent role datasets.

Gate thresholds were fixed in Round512 on UWF/CICIDS. This script applies them
unchanged to AIT-NDS (UDP exfil / TCP scan) and IoT-SFC (scanner/flooder),
which were not used to choose the thresholds.

Output:
  results/round513_gate_external/summary.json
  results/round513_gate_external/table_body.tex
"""
from __future__ import annotations

import importlib.util
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

Q = {'scanner': 0.95, 'flooder': 0.95, 'exfil': 0.99, 'c2': 0.95}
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


def pcts(row, ref, feats):
    return {k: float(np.searchsorted(ref[k], row[k], side='left'))
            / len(ref[k]) for k in feats}


def gate_exfil(p, f):
    return (p['bytes_out'] >= 0.99 and p['bytes_per_flow'] >= 0.95
            and f['resp_ratio'] <= 0.10 and f['peers_out'] <= 2)


def gate_flooder(p, f):
    return (p['repeat_max'] >= 0.98 and p['bytes_out'] >= 0.90
            and f['resp_ratio'] <= 0.10 and f['peers_out'] <= 3)


def gate_assign(sc, p, f, q=Q):
    if sc.get('exfil', 0.0) >= q.get('exfil', 0.99) and gate_exfil(p, f):
        return 'exfil'
    if sc.get('flooder', 0.0) >= q.get('flooder', 0.95) and gate_flooder(p, f):
        return 'flooder'
    if sc.get('scanner', 0.0) >= q.get('scanner', 0.95):
        return 'scanner'
    return 'none'


def top1_assign(sc, q=Q):
    order = sorted(sc.items(), key=lambda kv: -kv[1])
    top, second = order[0], order[1]
    return top[0] if (top[1] >= q.get(top[0], 0.99)
                      and top[1] - second[1] >= 0.05) else 'none'


def summarize(gt, pred, benign_pred=None):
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
    out = {'n_role': len(role_idx),
           'top1_accuracy': round(correct / max(len(role_idx), 1), 4),
           'top1_ci': wilson(correct, len(role_idx)),
           'coverage': round(coverage / max(len(role_idx), 1), 4),
           'per_role': per}
    if benign_pred is not None:
        false = sum(1 for p in benign_pred if p != 'none')
        out['n_benign'] = len(benign_pred)
        out['benign_false_role'] = round(
            false / max(len(benign_pred), 1), 5)
        out['benign_false_role_ci'] = wilson(false, len(benign_pred))
    return out


def load_ait():
    spec = importlib.util.spec_from_file_location(
        'ait', ROOT / 'annotation' / 'ait_nds_exfil_scanner.py')
    ait = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ait)
    return ait


def eval_ait(ait, proto):
    flows = ait.read_udp() if proto == 'udp' else ait.read_tcp()
    benign_labels = ait.BENIGN_UDP if proto == 'udp' else ait.BENIGN_TCP
    ben = ait.window(flows, lambda lab: lab in benign_labels)
    ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
           for k in ait.FEATS}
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
    gt = [gt_map.get(k, 'benign') for k in keys]
    q_local = {'scanner': 0.95, 'flooder': 0.95, 'exfil': 0.95}
    top1, gate = [], []
    for k in keys:
        row = allw[k]
        p = pcts(row, ref, ait.FEATS)
        sc = ait.scores(row, ref)
        top1.append(top1_assign(sc, q_local))
        gate.append(gate_assign(sc, p, row, q_local))
    benign_idx = [i for i, g in enumerate(gt) if g == 'benign']
    return {
        'n_windows': len(keys),
        'gt': dict(Counter(gt)),
        'top1': summarize(gt, top1, [top1[i] for i in benign_idx]),
        'gate': summarize(gt, gate, [gate[i] for i in benign_idx]),
    }


def eval_iot_sfc():
    spec = importlib.util.spec_from_file_location(
        'sfc', ROOT / 'annotation' / 'iot_sfc_chain.py')
    sfc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sfc)
    ben = [sfc.feats(r, True) for r in pq.read_table(sfc.BEN).to_pylist()]
    ref = {k: np.sort(np.asarray([r[k] for r in ben])) for k in sfc.FEATS}
    types = {r['wi']: r for r in pq.read_table(sfc.TYPES).to_pylist()}
    atk = pq.read_table(sfc.ATK).to_pylist()
    rows, gt = [], []
    for r in atk:
        meta = types.get(r['wi'])
        if not meta:
            continue
        atypes = [a for a in (meta['atype'] or '').split(',') if a]
        roles = [sfc.ROLE[a] for a in atypes if a in sfc.ROLE]
        f = sfc.feats(r)
        sc = sfc.score(f, ref)
        p = pcts(f, ref, sfc.FEATS)
        rows.append((sc, p, f))
        gt.append(roles[0] if roles else 'none')
    q_local = {'scanner': 0.95, 'flooder': 0.95, 'c2': 0.95}
    top1 = [top1_assign(sc, q_local) for sc, _, _ in rows]
    gate = [gate_assign(sc, p, f, q_local) for sc, p, f in rows]
    benign_top1, benign_gate = [], []
    for r in pq.read_table(sfc.BEN).to_pylist():
        f = sfc.feats(r, True)
        sc = sfc.score(f, ref)
        p = pcts(f, ref, sfc.FEATS)
        benign_top1.append(top1_assign(sc, q_local))
        benign_gate.append(gate_assign(sc, p, f, q_local))
    return {'n_windows': len(rows), 'gt': dict(Counter(gt)),
            'top1': summarize(gt, top1, benign_top1),
            'gate': summarize(gt, gate, benign_gate)}


def main():
    report = {}
    ait = load_ait()
    for proto in ('udp', 'tcp'):
        block = eval_ait(ait, proto)
        report[f'ait_{proto}'] = block
        print('ait', proto, json.dumps(block, ensure_ascii=False), flush=True)
    sfc = eval_iot_sfc()
    report['iot_sfc'] = sfc
    print('iot_sfc', json.dumps(sfc, ensure_ascii=False), flush=True)

    dst = ROOT / 'results' / 'round513_gate_external'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = []
    for data, block in report.items():
        for mode in ('top1', 'gate'):
            b = block[mode]
            lines.append(
                f"{data} & {mode} & {b['top1_accuracy']:.3f} & "
                f"{b['coverage']:.3f} & "
                f"{b.get('benign_false_role', 0)*100:.2f}\\% \\\\")
    (dst / 'table_body.tex').write_text('\n'.join(lines) + '\n',
                                        encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
