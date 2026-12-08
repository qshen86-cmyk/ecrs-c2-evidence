"""Third data family: median-shift calibration on AIT-NDS shaw (UDP exfil).

Feature reference is built from benign-labelled flows (local calibration
period). Thresholds are label-free: base = 95th percentile of the first day's
observed scores; each day thr = base + (median_day - median_base).
Recall is measured on `data exfiltration` entity-windows; FPR on entities in
windows without any attack label.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
spec = importlib.util.spec_from_file_location(
    'ait', 'annotation/ait_nds_exfil_scanner.py')
ait = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ait)


def main():
    flows = ait.read_udp()
    ben = ait.window(flows, lambda lab: lab in ait.BENIGN_UDP)
    ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
           for k in ait.FEATS}
    allw = ait.window(flows, lambda lab: True)
    gt = {(int(f['ts'] // ait.W), f['src']) for f in flows
          if f['label'] in ait.EXFIL}

    scores = {}
    for k, r in allw.items():
        scores[k] = ait.scores(r, ref)['exfil']
    day_all = defaultdict(list)
    day_pos = defaultdict(list)
    day_neg = defaultdict(list)
    for k, s in scores.items():
        d = datetime.utcfromtimestamp(k[0] * ait.W).strftime('%Y-%m-%d')
        day_all[d].append(s)
        if k in gt:
            day_pos[d].append(s)
        elif k not in gt:
            day_neg[d].append(s)

    days = sorted(day_all)
    base_day = days[0]
    base = np.asarray(day_all[base_day])
    base_med = float(np.median(base))
    base_thr = float(np.quantile(base, 0.95))
    out = {'base_day': base_day, 'base_median': round(base_med, 4),
           'base_thr': round(base_thr, 4), 'days': {}}
    print('base', out, flush=True)
    for d in days:
        a = np.asarray(day_all[d])
        med = float(np.median(a))
        thr = base_thr + (med - base_med)
        p = np.asarray(day_pos.get(d, []))
        n = np.asarray(day_neg.get(d, []))
        block = {
            'n_pos': len(p), 'n_neg': len(n), 'thr': round(thr, 4),
            'fixed': {'recall': round(float((p >= 0.95).mean()), 4)
                      if len(p) else None,
                      'fpr': round(float((np.asarray(day_neg.get(d, []))
                                          >= 0.95).mean()), 5)
                      if len(n) else None},
            'shift': {'recall': round(float((p >= thr).mean()), 4)
                      if len(p) else None,
                      'fpr': round(float((n >= thr).mean()), 5)
                      if len(n) else None},
        }
        out['days'][d] = block
        print(d, json.dumps(block), flush=True)

    Path('results/round499_ait_calibration').mkdir(parents=True, exist_ok=True)
    Path('results/round499_ait_calibration/summary.json').write_text(
        json.dumps(out, indent=2), encoding='utf-8')
    print('wrote summary')


if __name__ == '__main__':
    main()
