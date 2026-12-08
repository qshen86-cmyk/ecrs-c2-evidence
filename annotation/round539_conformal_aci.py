"""Round 539: split-conformal and ACI prototype on UWF role scores.

Reference: first half of 2024-10-27 benign windows.
Calibration: first half of 2024-11-03 benign windows.
Test: second half of 2024-11-03 (FPR).
Attack recall: five 2024-02/03 captures.

Compares:
  fixed       empirical 1-alpha quantile of the reference
  conformal   finite-sample split-conformal quantile of calibration
  ACI         adaptive alpha with a sliding benign-score window

Labels are used only for evaluation, never for threshold updates.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
FEATS = ('ports_out', 'peers_out', 'bytes_out', 'bytes_per_flow',
         'resp_ratio')
BENIGN = {'2024-10-27', '2024-11-03'}
ATTACK = {'2024-02-25', '2024-03-03', '2024-03-10', '2024-03-17',
          '2024-03-24'}


def fnum(r, key):
    v = r.get(key, '')
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def feats(r):
    return {k: fnum(r, k) for k in FEATS}


def ref_of(rows):
    return {k: np.sort(np.asarray([r[k] for r in rows], dtype=float))
            for k in FEATS}


def pct(x, ref):
    return float(np.searchsorted(ref, x, side='left')) / len(ref)


def score(r, ref):
    p = {k: pct(r[k], ref[k]) for k in FEATS}
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
    }


def conformal_q(cal, alpha):
    n = len(cal)
    if n == 0:
        return 1.0
    k = math.ceil((n + 1) * (1 - alpha))
    k = min(max(k, 1), n)
    return float(np.sort(cal)[k - 1])


def quantile(vals, q):
    return float(np.quantile(np.asarray(vals, dtype=float), q))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--csv', default=str(ROOT / 'annotation' /
                                        'entity_gt_windows.csv'))
    ap.add_argument('--output', default=None)
    ap.add_argument('--alpha', type=float, default=0.05)
    ap.add_argument('--gamma', type=float, default=0.01)
    ap.add_argument('--window', type=int, default=500)
    args = ap.parse_args()

    rows = []
    with open(args.csv, encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            day = r['source'][:10]
            rows.append({'day': day, 'window': int(float(r['window'])),
                         'label': r['label'], **feats(r)})
    by_day = defaultdict(list)
    for r in rows:
        by_day[r['day']].append(r)

    def half(day, first):
        ws = sorted({r['window'] for r in by_day[day]})
        cut = len(ws) // 2
        keep = set(ws[:cut] if first else ws[cut:])
        return [r for r in by_day[day] if r['window'] in keep]

    ref_rows = half('2024-10-27', True)
    cal_rows = half('2024-11-03', True)
    test_rows = half('2024-11-03', False)
    ref = ref_of(ref_rows)
    cal_scores = {role: [score(r, ref)[role] for r in cal_rows]
                  for role in ('scanner', 'exfil')}
    test_scores = {role: [score(r, ref)[role] for r in test_rows]
                   for role in ('scanner', 'exfil')}
    attack = {}
    for day in sorted(ATTACK):
        attack[day] = {role: [score(r, ref)[role] for r in by_day[day]
                              if r['label'] == role]
                       for role in ('scanner', 'exfil')}

    report = {'alpha': args.alpha, 'gamma': args.gamma,
              'reference_rows': len(ref_rows),
              'calibration_rows': len(cal_rows),
              'test_rows': len(test_rows), 'roles': {}}
    for role in ('scanner', 'exfil'):
        ref_scores = [score(r, ref)[role] for r in ref_rows]
        fixed = quantile(ref_scores, 1 - args.alpha)
        conf = conformal_q(cal_scores[role], args.alpha)
        fpr_fixed = float(np.mean(np.asarray(test_scores[role]) > fixed))
        fpr_conf = float(np.mean(np.asarray(test_scores[role]) > conf))
        rec_fixed = {d: float(np.mean(np.asarray(v) > fixed)) if v else None
                     for d, v in ((d, attack[d][role]) for d in attack)}
        rec_conf = {d: float(np.mean(np.asarray(v) > conf)) if v else None
                    for d, v in ((d, attack[d][role]) for d in attack)}

        # ACI on a mixed stream: benign days first, then attack captures.
        stream = half('2024-10-27', False) + half('2024-11-03', True) \
            + half('2024-11-03', False)
        for day in sorted(ATTACK):
            stream.extend(sorted(by_day[day], key=lambda r: r['window']))
        thr = conf
        ben = ben_al = pos = hit = 0
        thrs = []
        for r in stream:
            s = score(r, ref)[role]
            err = int(s > thr)
            if r['label'] == 'benign':
                ben += 1
                ben_al += err
            elif r['label'] == role:
                pos += 1
                hit += err
            # Classical score-space ACI update: raise on error, lower on hit.
            thr = min(1.0, max(0.0,
                               thr + args.gamma * (err - args.alpha)))
            thrs.append(thr)
        aci_thr = thrs[-1] if thrs else conf
        aci_fpr = ben_al / ben if ben else None
        aci_rec = hit / pos if pos else None
        report['roles'][role] = {
            'fixed_threshold': fixed, 'conformal_threshold': conf,
            'aci_final_threshold': aci_thr,
            'aci_threshold_min': min(thrs) if thrs else None,
            'aci_threshold_max': max(thrs) if thrs else None,
            'fpr_fixed': fpr_fixed, 'fpr_conformal': fpr_conf,
            'fpr_aci_stream': aci_fpr,
            'recall_fixed': rec_fixed, 'recall_conformal': rec_conf,
            'recall_aci_stream': aci_rec,
            'aci_stream_pos': pos, 'aci_stream_benign': ben,
        }

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 539: conformal and ACI prototype (UWF)', '',
             f'alpha={args.alpha}, gamma={args.gamma}', '',
             '| role | method | threshold | benign FPR | attack recall |',
             '|---|---|---:|---:|---:|']
    for role, m in report['roles'].items():
        fixed_rec = [v for v in m['recall_fixed'].values() if v is not None]
        conf_rec = [v for v in m['recall_conformal'].values() if v is not None]
        rows = [
            ('fixed', m['fixed_threshold'], m['fpr_fixed'],
             float(np.mean(fixed_rec))),
            ('conformal', m['conformal_threshold'], m['fpr_conformal'],
             float(np.mean(conf_rec))),
            ('ACI-stream', m['aci_final_threshold'], m['fpr_aci_stream'],
             m['recall_aci_stream']),
        ]
        for name, thr, fpr, rec in rows:
            lines.append(f'| {role} | {name} | {thr:.4f} | {fpr:.4f} | '
                         f'{rec:.4f} |')
    if args.output:
        Path(args.output).with_suffix('.md').write_text(
            '\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
