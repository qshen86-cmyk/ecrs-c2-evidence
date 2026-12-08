"""Round 515: score-priority role assignment.

The top-1 + margin rule suppresses exfil/flooder when scanner scores higher;
the fixed gates did not transfer. This variant is simpler: assign the
highest-priority role whose *score* passes the local benign budget, with
priority exfil > flooder > scanner > victim. No top-1 competition and no
extra feature gates.

Output:
  results/round515_role_priority/summary.json
"""
from __future__ import annotations

import csv
import importlib.util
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


r513 = load('r513', ROOT / 'annotation' / 'round513_gate_external.py')


def priority_assign(sc, p, f, q):
    if sc.get('exfil', 0.0) >= q.get('exfil', 0.99):
        return 'exfil'
    if sc.get('flooder', 0.0) >= q.get('flooder', 0.95):
        return 'flooder'
    if sc.get('scanner', 0.0) >= q.get('scanner', 0.95):
        return 'scanner'
    if sc.get('victim', 0.0) >= q.get('victim', 0.99):
        return 'victim'
    return 'none'


def eval_entity_csv():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by = defaultdict(list)
    for row in rows:
        by[row['dataset']].append(row)
    out = {}
    for ds in ('UWF', 'CICIDS', 'CTU'):
        data = by[ds]
        benign = [r for r in data if r['label'] == 'benign']
        ref = {k: np.sort(np.asarray([role_features(r)[k]
                                      for r in benign]))
               for k in role_features(benign[0])}
        q = {'scanner': 0.95, 'flooder': 0.95, 'exfil': 0.99,
             'victim': 0.99}
        pred = []
        for row in data:
            f = role_features(row)
            p = pcts(f, ref)
            pred.append(priority_assign(role_scores(p), p, f, q))
        roles = ('scanner', 'flooder', 'exfil', 'victim')
        gt = [r['label'] if r['label'] in roles else 'benign'
              for r in data]
        benign_idx = [i for i, g in enumerate(gt) if g == 'benign']
        out[ds] = r513.summarize(gt, pred, [pred[i] for i in benign_idx])
    return out


def main():
    r513.gate_assign = priority_assign
    ait = r513.load_ait()
    report = {'entity_csv': eval_entity_csv(),
              'ait_udp': r513.eval_ait(ait, 'udp'),
              'ait_tcp': r513.eval_ait(ait, 'tcp'),
              'iot_sfc': r513.eval_iot_sfc()}
    dst = ROOT / 'results' / 'round515_role_priority'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    for group, block in report.items():
        print('###', group, flush=True)
        if 'top1_accuracy' in block:
            print(' top1', block['top1_accuracy'], 'benign',
                  block.get('benign_false_role'), block['per_role'],
                  flush=True)
        else:
            for key, sub in block.items():
                print(' ', key, 'top1', sub['top1_accuracy'], 'benign',
                      sub.get('benign_false_role'), sub['per_role'],
                      flush=True)
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
