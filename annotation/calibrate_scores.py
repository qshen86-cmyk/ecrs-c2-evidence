"""Calibrate continuous role scores with dataset-native labels (no human labels).

Ground truth sources:
    CTU: portscan captures -> scanner (Malicious flow sources);
         benign capture -> benign IPs.
    UWF 2024: label_technique T1595/T1046 -> scanner; T1048 -> exfil;
         files whose label_binary is all False -> benign IPs.

Reports AUC and recall at a benign-calibrated threshold for scanner/exfil.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

import pyarrow.parquet as pq
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _tpt_net_round452 import parse_conn

ROOT = Path('data/external_public')
SCORES = Path('annotation/role_scores_v1.jsonl')


def ctu_labels():
    scanner, benign = set(), set()
    base = ROOT / 'ctu_idseval6_round73/extracted_zeek/zeek'
    for path in base.glob('*.conn-labeled.log'):
        if 'portscan' in path.name:
            for f in parse_conn(path):
                if f['label'] == 'Malicious':
                    scanner.add(f['src'])
        elif 'benign' in path.name:
            for f in parse_conn(path):
                benign.add(f['src'])
                benign.add(f['dst'])
    return scanner, benign


def uwf_labels():
    scanner, exfil, benign = set(), set(), set()
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'label_binary', 'label_technique']
    for path in sorted((ROOT / 'uwf_zeekdata24_round294').glob('*.parquet')):
        t = pq.read_table(path, columns=cols)
        src = t.column('src_ip_zeek').to_pylist()
        dst = t.column('dest_ip_zeek').to_pylist()
        binary = t.column('label_binary').to_pylist()
        tech = t.column('label_technique').to_pylist()
        if all(str(b) == 'False' for b in binary if b is not None):
            for s in src:
                benign.add(s)
            continue
        for s, techv in zip(src, tech):
            if techv in ('T1595', 'T1046'):
                scanner.add(s)
            elif techv == 'T1048':
                exfil.add(s)
    return scanner, exfil, benign


def evaluate(rows, score_key, pos, benign_keys, tag):
    xs, ys = [], []
    for r in rows:
        key = (r['dataset'], r['ip'])
        if key in pos or key in benign_keys:
            xs.append(r['scores'][score_key])
            ys.append(1 if key in pos else 0)
    if len(set(ys)) < 2:
        print(tag, 'not enough classes', len(xs))
        return
    auc = roc_auc_score(ys, xs)
    benign_scores = [x for x, y in zip(xs, ys) if y == 0]
    benign_scores.sort()
    thr = benign_scores[int(0.95 * (len(benign_scores) - 1))] if benign_scores else 0
    tp = sum(1 for x, y in zip(xs, ys) if y == 1 and x >= thr)
    fp = sum(1 for x, y in zip(xs, ys) if y == 0 and x >= thr)
    pos_n = sum(ys)
    print(tag, 'n', len(xs), 'pos', pos_n, 'auc', round(auc, 3),
          'thr95', round(thr, 3), 'recall', round(tp / max(pos_n, 1), 3),
          'fp', fp)


def main():
    ctu_scan, ctu_benign = ctu_labels()
    uwf_scan, uwf_exfil, uwf_benign = uwf_labels()
    gt = {
        'scanner': {('CTU-IDSEVAL-6', ip) for ip in ctu_scan}
        | {('UWF-ZeekData24', ip) for ip in uwf_scan},
        'exfil': {('UWF-ZeekData24', ip) for ip in uwf_exfil},
        'benign': {('CTU-IDSEVAL-6', ip) for ip in ctu_benign}
        | {('UWF-ZeekData24', ip) for ip in uwf_benign},
    }
    print('gt sizes', {k: len(v) for k, v in gt.items()})
    rows = []
    for line in SCORES.read_text(encoding='utf-8').splitlines():
        r = json.loads(line)
        ds = r['sample_id'].split('|')[0]
        rows.append({'dataset': ds, 'ip': r['ip'], 'scores': r['scores']})
    print('score rows', len(rows))
    evaluate(rows, 'scanner', gt['scanner'], gt['benign'], 'scanner')
    evaluate(rows, 'exfil', gt['exfil'], gt['benign'], 'exfil')


if __name__ == '__main__':
    main()
