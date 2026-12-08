"""Round 554: marginal vs Mondrian (class-conditional) conformal baseline.

The review asks for a learned class-conditional conformal comparison.  This
script fits a label-free one-class k-NN anomaly score on the benign reference,
then compares

  * one marginal threshold over all 12 features, and
  * per-role (Mondrian) thresholds over role-specific feature subsets,

on the same UWF windows.  ECRS with per-role conformal thresholds is the
third comparator.  Labels are used only for evaluation.

Reference: first half of 2024-10-27.  Calibration: first half of 2024-11-03.
Benign test: second half of 2024-11-03.  Attacks: five 2024-02/03 captures.

Usage:
  python -I annotation/round554_mondrian_conformal.py
"""
from __future__ import annotations

import csv
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'c539', ROOT / 'annotation' / 'round539_conformal_aci.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

ALL = ['flows_out', 'flows_in', 'peers_out', 'peers_in', 'ports_out',
       'in_ports', 'bytes_out', 'bytes_in', 'ext_bytes_out', 'repeat_max',
       'repeat_cv', 'dir_ratio', 'resp_ratio', 'bytes_per_flow',
       'ext_ratio']
ROLE_FEATURES = {
    'scanner': ['flows_out', 'peers_out', 'ports_out', 'ext_ratio'],
    'exfil': ['bytes_out', 'ext_bytes_out', 'bytes_per_flow', 'resp_ratio'],
}
ALPHA = 0.05
K = 10


def load():
    rows = []
    with open(ROOT / 'annotation' / 'entity_gt_windows.csv',
              encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            row = {'day': r['source'][:10],
                   'window': int(float(r['window'])), 'label': r['label']}
            for k in ALL:
                try:
                    row[k] = float(r.get(k, '') or 0)
                except ValueError:
                    row[k] = 0.0
            rows.append(row)
    return rows


def split(rows):
    by = defaultdict(list)
    for r in rows:
        by[r['day']].append(r)

    def half(day, first):
        ws = sorted({r['window'] for r in by[day]})
        cut = len(ws) // 2
        keep = set(ws[:cut] if first else ws[cut:])
        return [r for r in by[day] if r['window'] in keep]

    ref = half('2024-10-27', True)
    cal = half('2024-11-03', True)
    test = half('2024-11-03', False)
    attack = {d: [r for r in v if r['label'] != 'benign']
              for d, v in by.items()
              if d.startswith('2024-0') and d not in ('2024-10-27',
                                                      '2024-11-03')}
    return ref, cal, test, attack


def fit_scaler(ref, feats):
    X = np.array([[r[f] for f in feats] for r in ref], dtype=float)
    mu = X.mean(axis=0)
    sd = X.std(axis=0)
    sd[sd == 0] = 1.0
    return mu, sd


def transform(rows, feats, mu, sd):
    X = np.array([[r[f] for f in feats] for r in rows], dtype=float)
    return (X - mu) / sd


def knn_score(Xref, Xq, k=K, chunk=512):
    # Subsample the reference deterministically for a bounded distance matrix.
    if len(Xref) > 4000:
        idx = np.linspace(0, len(Xref) - 1, 4000).astype(int)
        Xref = Xref[idx]
    out = np.empty(len(Xq))
    for i in range(0, len(Xq), chunk):
        block = Xq[i:i + chunk]
        d = ((block[:, None, :] - Xref[None, :, :]) ** 2).sum(axis=2)
        kk = min(k, d.shape[1])
        part = np.partition(d, kk - 1, axis=1)[:, :kk]
        out[i:i + chunk] = np.sqrt(part).mean(axis=1)
    return out


def eval_scores(cal_rows, test_rows, attack, score_fn):
    cal = score_fn(cal_rows)
    thr = C.conformal_q(cal, ALPHA)
    test_hi = score_fn(test_rows) > thr
    per_day = {}
    for day, rows in sorted(attack.items()):
        s = score_fn(rows) > thr
        for role in ROLE_FEATURES:
            mask = np.array([r['label'] == role for r in rows])
            if mask.any():
                per_day.setdefault(day, {})[role] = {
                    'n': int(mask.sum()),
                    'recall': round(float(s[mask].mean()), 4)}
    return {
        'threshold': float(thr),
        'benign_fpr': round(float(test_hi.mean()), 5),
        'attack': per_day,
    }


def main():
    rows = load()
    ref, cal, test, attack = split(rows)
    print('ref/cal/test', len(ref), len(cal), len(test),
          'attack days', {k: len(v) for k, v in attack.items()}, flush=True)

    report = {'alpha': ALPHA, 'k': K, 'ref': len(ref),
              'cal': len(cal), 'test': len(test), 'models': {}}

    # Marginal k-NN: one score over all features, one threshold.
    mu, sd = fit_scaler(ref, ALL)
    Xref = transform(ref, ALL, mu, sd)
    marg = eval_scores(
        cal, test, attack,
        lambda rs: knn_score(Xref, transform(rs, ALL, mu, sd)))
    marg['per_role_fpr'] = {}
    test_s = knn_score(Xref, transform(test, ALL, mu, sd))
    for role in ROLE_FEATURES:
        # benign FPR is the same marginal threshold for every role
        marg['per_role_fpr'][role] = marg['benign_fpr']
    report['models']['marginal_knn'] = marg

    # Mondrian k-NN: per-role feature space and threshold.
    mond = {'roles': {}, 'benign_union': None}
    test_flags = []
    for role, feats in ROLE_FEATURES.items():
        mu, sd = fit_scaler(ref, feats)
        Xref = transform(ref, feats, mu, sd)
        fn = lambda rs, Xref=Xref, feats=feats, mu=mu, sd=sd: knn_score(
            Xref, transform(rs, feats, mu, sd))
        res = eval_scores(cal, test, attack, fn)
        test_flags.append(fn(test) > res['threshold'])
        mond['roles'][role] = res
    union = np.logical_or.reduce(test_flags)
    mond['benign_union'] = round(float(union.mean()), 5)
    report['models']['mondrian_knn'] = mond

    # ECRS: per-role score with a per-role conformal threshold.
    ecrs = {'roles': {}, 'benign_union': None}
    eref = C.ref_of(ref)
    test_flags = []
    for role in ROLE_FEATURES:
        def fn(rs, role=role, eref=eref):
            return np.array([C.score(r, eref)[role] for r in rs])
        res = eval_scores(cal, test, attack, fn)
        test_flags.append(fn(test) > res['threshold'])
        ecrs['roles'][role] = res
    ecrs['benign_union'] = round(
        float(np.logical_or.reduce(test_flags).mean()), 5)
    report['models']['ecrs_conformal'] = ecrs

    out = ROOT / 'results' / 'round554_mondrian_conformal'
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 554: marginal vs Mondrian conformal (UWF)', '',
             f'alpha={ALPHA}, k={K}; reference/cal/test = '
             f'{len(ref)}/{len(cal)}/{len(test)}.', '',
             '| model | threshold | benign FPR | scanner recall | exfil recall |',
             '|---|---:|---:|---:|---:|']
    for name, m in report['models'].items():
        if name == 'marginal_knn':
            sr = _pooled(m, 'scanner')
            er = _pooled(m, 'exfil')
            lines.append(f'| {name} | {m["threshold"]:.4f} | {m["benign_fpr"]} | '
                         f'{sr} | {er} |')
        else:
            sr = _pooled_role(m, 'scanner')
            er = _pooled_role(m, 'exfil')
            lines.append(f'| {name} | per role | {m["benign_union"]} (union) | '
                         f'{sr} | {er} |')
    (out / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


def _pooled(m, role):
    hits = tot = 0
    for day in m['attack'].values():
        if role in day:
            hits += round(day[role]['recall'] * day[role]['n'])
            tot += day[role]['n']
    return round(hits / tot, 4) if tot else None


def _pooled_role(m, role):
    return _pooled(m['roles'][role], role)


if __name__ == '__main__':
    main()
