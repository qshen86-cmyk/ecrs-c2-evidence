"""Prev-day quantile calibration on UWF 2025 (scanner only).

Weeks are processed chronologically: 05-18 (first half = reference, second
half = benign eval), then 05-25, 06-01, 06-08. Thresholds use the previous
week's 95th score percentile; labels only for evaluation.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
spec = importlib.util.spec_from_file_location(
    'u25', 'annotation/ecrs_uwf2025_holdout.py')
u25 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u25)

FEATS = u25.FEATS + ['flows_out']


def pcts(r, ref):
    return {k: float(np.searchsorted(ref[k], r[k], side='left'))
            / len(ref[k]) for k in FEATS}


def score(r, ref):
    p = pcts(r, ref)
    return max(p['ports_out'], p['peers_out']) + 0.03 * p['flows_out']


def main():
    paths = sorted(Path(u25.ROOT).glob('*.parquet'))
    ref_rows = []
    weeks = []
    for path in paths:
        rows = u25.windows_for(path)
        name = path.name[:10]
        if '2025-05-18' in path.name:
            ws = sorted({r['window'] for r in rows})
            cut = set(ws[:max(len(ws) // 2, 1)])
            ref_rows = [r for r in rows if r['window'] in cut]
            eval_rows = [r for r in rows if r['window'] not in cut]
        else:
            eval_rows = rows
        weeks.append((name, eval_rows))
    ref = {k: np.sort(np.asarray([r[k] for r in ref_rows])) for k in FEATS}
    init_scores = np.asarray([score(r, ref) for r in ref_rows])
    base_med = float(np.median(init_scores))
    base_thr = float(np.quantile(init_scores, 0.95))
    print('ref rows', len(ref_rows), 'base_med', round(base_med, 4),
          'base_thr', round(base_thr, 4), flush=True)

    last_scores = None
    out = []
    for name, rows in weeks:
        scores = [score(r, ref) for r in rows]
        pos = [s for s, r in zip(scores, rows) if r['label'] == 'scanner']
        neg = [s for s, r in zip(scores, rows) if r['label'] == 'benign']
        thr_prev = (float(np.quantile(last_scores, 0.95))
                    if last_scores else 0.95)
        thr_shift = base_thr + (float(np.median(scores)) - base_med)
        block = {'week': name, 'n_pos': len(pos), 'n_neg': len(neg),
                 'shift': {'thr': round(thr_shift, 4),
                           'recall': round(float(np.mean(
                               np.asarray(pos) >= thr_shift)), 4)
                           if pos else None,
                           'fpr': round(float(np.mean(
                               np.asarray(neg) >= thr_shift)), 5)
                           if neg else None},
                 'fixed': {'recall': round(float(np.mean(
                     np.asarray(pos) >= 0.95)), 4) if pos else None,
                     'fpr': round(float(np.mean(
                         np.asarray(neg) >= 0.95)), 5) if neg else None},
                 'prev': {'thr': round(thr_prev, 4),
                          'recall': round(float(np.mean(
                              np.asarray(pos) >= thr_prev)), 4) if pos else None,
                          'fpr': round(float(np.mean(
                              np.asarray(neg) >= thr_prev)), 5) if neg else None}}
        out.append(block)
        last_scores = scores
        print(json.dumps(block, ensure_ascii=False), flush=True)
    Path('results/round498_prevday_uwf2025').mkdir(parents=True, exist_ok=True)
    Path('results/round498_prevday_uwf2025/summary.json').write_text(
        json.dumps({'weeks': out}, indent=2), encoding='utf-8')
    print('wrote summary')


if __name__ == '__main__':
    main()
