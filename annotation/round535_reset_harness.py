"""Round 535: continual-learning reset simulation on UWF 2024.

At each weekly capture boundary the reference is optionally reset to the
first half of that capture.  Three policies are compared:

  frozen    reference from the initial benign capture, never updated
  full      reset to the new capture's first half, unconditionally
  guarded   reset only if the warmup exceeds the external prior threshold
            at no more than 2x the nominal 5% rate

Labels are used only for evaluation.  This is a replay simulation, not a
deployment: reset points are capture boundaries and the truth is fixed.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'uwf_online', ROOT / 'annotation' / 'online_calibration_uwf.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

from annotation.warmup_admissibility import admissibility  # noqa: E402

ROLES = ('scanner', 'exfil')


def eval_ref(ref, wins, labels):
    acc = {r: [0, 0, 0, 0] for r in ROLES}  # hit, pos, fp, neg
    for w in sorted(wins):
        for ip, s in wins[w].items():
            r = base.feats(s)
            labs = labels.get((w, ip), set())
            sc = base.score(r, ref)
            for role in ROLES:
                if role in labs:
                    acc[role][1] += 1
                    if sc[role] >= base.Q[role]:
                        acc[role][0] += 1
                elif not labs:
                    acc[role][3] += 1
                    if sc[role] >= base.Q[role]:
                        acc[role][2] += 1
    out = {}
    for role, (hit, pos, fp, neg) in acc.items():
        out[role] = {
            'recall': round(hit / pos, 4) if pos else None,
            'n_pos': pos,
            'benign_alert': round(fp / neg, 5) if neg else None,
            'n_neg': neg,
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--factor', type=float, default=2.0)
    args = ap.parse_args()
    files = sorted(glob.glob(str(base.ROOT / '*.parquet')))
    benign = [f for f in files if '2024-10-27' in f or '2024-11-03' in f]
    order = benign + [f for f in files if f not in benign]

    wins0, _, _ = base.parse_week(order[0])
    ws0 = sorted(wins0)
    init_rows = [base.feats(s) for w in ws0[:len(ws0) // 2]
                 for s in wins0[w].values()]
    frozen_ref = base.ref_of(init_rows)
    guarded_ref = frozen_ref

    report = {'init_rows': len(init_rows), 'captures': []}
    for path in order:
        name = Path(path).name[:10]
        wins, labels, tainted = base.parse_week(path)
        ws = sorted(wins)
        warm_rows = [base.feats(s) for w in ws[:max(1, len(ws) // 2)]
                     for s in wins[w].values()]
        warm_ref = base.ref_of(warm_rows)

        # Guard against the frozen reference as the external prior.
        verdicts = {}
        for role in ROLES:
            scores = [base.score(r, frozen_ref)[role] for r in warm_rows]
            verdicts[role] = admissibility(
                scores, prior_threshold=base.Q[role], expected=0.05,
                factor=args.factor)
        admissible = all(v['verdict'] == 'admissible'
                         for v in verdicts.values())
        if admissible:
            guarded_ref = warm_ref

        cap = {
            'capture': name,
            'warm_rows': len(warm_rows),
            'guard': verdicts,
            'guard_admissible': admissible,
            'frozen': eval_ref(frozen_ref, wins, labels),
            'guarded': eval_ref(guarded_ref, wins, labels),
            'full': eval_ref(warm_ref, wins, labels),
        }
        report['captures'].append(cap)
        print(json.dumps({'capture': name, 'admissible': admissible,
                          'guard': {r: verdicts[r]['ratio'] for r in ROLES},
                          'frozen': cap['frozen'],
                          'guarded': cap['guarded'],
                          'full': cap['full']}, ensure_ascii=False),
              flush=True)

    out = ROOT / 'results' / 'round535_reset_harness' / f'factor_{args.factor:g}'
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
