"""Cross-dataset check of the prev-day quantile calibration on UWF 2024.

Frozen rules, reference frozen at initialization (no pseudo-label updates):
  scanner = max(pct(ports), pct(peers)) + 0.03*pct(flows)
  exfil   = 0.5*pct(bytes_out)+0.3*pct(bytes_per_flow)+0.2*(1-pct(resp))
Thresholds:
  fixed : 0.95
  prev  : 95th percentile of the previous capture's observed scores (causal)
Captures are processed in the order benign(10-27) -> benign(11-03) ->
five attack weeks; labels only for evaluation.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
spec = importlib.util.spec_from_file_location(
    'oc', 'annotation/online_calibration_uwf.py')
oc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oc)


def score(r, ref):
    p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
         for k in oc.FEATS}
    return {
        'scanner': max(p['ports_out'], p['peers_out'])
        + 0.03 * p.get('flows_out', 0.0),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
    }


def main():
    files = sorted(Path(oc.ROOT).glob('*.parquet'))
    benign = [f for f in files if '2024-10-27' in f.name or '2024-11-03' in f.name]
    attack = [f for f in files if f not in benign]
    order = benign + attack

    # initial reference from the first half of 10-27
    wins0, _, _ = oc.parse_week(order[0])
    ws0 = sorted(wins0)
    init = [oc.feats(s) for w in ws0[:len(ws0) // 2]
            for s in wins0[w].values()]
    ref = {k: np.sort(np.asarray([r[k] for r in init])) for k in oc.FEATS}
    init_scores = [score(r, ref) for r in init]
    base = {}
    for role, target in (('scanner', 0.95), ('exfil', 0.99)):
        vals = np.asarray([x[role] for x in init_scores])
        base[role] = {'median': float(np.median(vals)),
                      'thr': float(np.quantile(vals, target))}

    rows = []
    last_scores = None
    for path in order:
        name = path.name[:10]
        wins, labels, tainted = oc.parse_week(path)
        scores = []
        pos = {'scanner': [], 'exfil': []}
        neg = {'scanner': [], 'exfil': []}
        for w in sorted(wins):
            for ip, s in wins[w].items():
                f = oc.feats(s)
                sc = score(f, ref)
                scores.append(sc)
                labs = labels.get((w, ip), set())
                for role in ('scanner', 'exfil'):
                    if role in labs:
                        pos[role].append(sc[role])
                    elif not labs and w not in tainted:
                        neg[role].append(sc[role])
        block = {'capture': name, 'n_entity': len(scores),
                 'roles': {}}
        for role in ('scanner', 'exfil'):
            p = np.asarray(pos[role]); n = np.asarray(neg[role])
            target = 0.95 if role == 'scanner' else 0.99
            thr_prev = (float(np.quantile(
                [x[role] for x in last_scores], target))
                if last_scores else (0.95 if role == 'scanner' else 0.99))
            med_all = float(np.median([x[role] for x in scores]))
            thr_shift = base[role]['thr'] + (med_all - base[role]['median'])
            block['roles'][role] = {
                'n_pos': len(p), 'n_neg': len(n),
                'shift': {
                    'thr': round(thr_shift, 4),
                    'recall': round(float((p >= thr_shift).mean()), 4)
                    if len(p) else None,
                    'fpr': round(float((n >= thr_shift).mean()), 5)
                    if len(n) else None},
                'fixed': {
                    'recall': round(float((p >= 0.95).mean()), 4) if len(p) else None,
                    'fpr': round(float((n >= 0.95).mean()), 5) if len(n) else None},
                'prev': {
                    'thr': round(thr_prev, 4),
                    'recall': round(float((p >= thr_prev).mean()), 4) if len(p) else None,
                    'fpr': round(float((n >= thr_prev).mean()), 5) if len(n) else None},
            }
        rows.append(block)
        last_scores = scores
        print(json.dumps(block, ensure_ascii=False), flush=True)

    out = Path('results/round497_prevday_uwf')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps({'captures': rows}, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
