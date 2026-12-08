"""Round 559: disjoint temporal check for the 0.045 scanner tie-break.

The review correctly notes that 0.392 -> 0.743 was measured on the same UWF
2024 attack weeks that selected the weight.  This script selects the weight on
a prefix of attack weeks and evaluates it on held-out weeks, and repeats with
leave-one-week-out folds.

Reference: first half of 2024-10-27 benign windows.  Budget: 1%.
Labels are used to select the weight on training weeks only; the held-out weeks
are never used for selection.

Usage:
  python -I annotation/round559_tiebreak_disjoint.py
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
    'st', ROOT / 'annotation' / 'scanner_tiebreak.py')
ST = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ST)
OUT = ROOT / 'results' / 'round559_tiebreak_disjoint'
WEIGHTS = (0.0, 0.02, 0.03, 0.04, 0.045, 0.05, 0.06)
BUDGET = 0.01


def load():
    rows = []
    with open(ROOT / 'annotation' / 'entity_gt_windows.csv',
              encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            if r.get('dataset') != 'UWF':
                continue
            rows.append({'day': r['source'][:10],
                         'window': int(float(r['window'])),
                         'label': r['label'], **ST.features(r)})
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
    benign_test = half('2024-11-03', False)
    attack_days = sorted(d for d in by if d.startswith('2024-0')
                         and d not in ('2024-10-27', '2024-11-03'))
    attacks = {d: [r for r in by[d] if r['label'] == 'scanner']
               for d in attack_days}
    return ref, benign_test, attacks


def scores(rows, ref, w):
    br = ref if hasattr(ref, 'pct') else ST.BenignRef(ref)
    return np.asarray([ST.scanner_score(r, br, w) for r in rows], float)


def evaluate(rows, ref, w, benign_test):
    # Threshold from the benign reference; FPR on a separate benign day.
    ben_ref = scores(ref, ref, w)
    thr = ST.budget_threshold(ben_ref, BUDGET)
    fpr = float((scores(benign_test, ref, w) > thr).mean())
    return {
        'threshold': round(float(thr), 4),
        'benign_alert': round(fpr, 5),
        'score': lambda rr: float((scores(rr, ref, w) > thr).mean())
        if len(rr) else None,
    }


def main():
    rows = load()
    ref, benign_test, attacks = split(rows)
    days = sorted(attacks)
    report = {'weights': WEIGHTS, 'days': days, 'splits': {},
              'leave_one_out': {}}

    def one_split(train_days, test_days):
        train = [r for d in train_days for r in attacks[d]]
        test = [r for d in test_days for r in attacks[d]]
        curve = {}
        for w in WEIGHTS:
            ev = evaluate(train, ref, w, benign_test)
            curve[w] = round(ev['score'](train), 4)
        best_rec = max(curve.values())
        # plateau: smallest weight within 0.005 of the best training recall
        best = min(w for w, v in curve.items() if v >= best_rec - 0.005)
        test_scores = {w: evaluate(test, ref, w, benign_test)['score'](test)
                       for w in WEIGHTS}
        return {
            'train_days': list(train_days),
            'test_days': list(test_days),
            'train_recall_curve': curve,
            'selected_weight': best,
            'train_recall_at_selected': curve[best],
            'test_recall_base': round(test_scores[0.0], 4),
            'test_recall_selected': round(test_scores[best], 4),
            'test_recall_0045': round(test_scores[0.045], 4),
            'test_benign_alert': evaluate(
                benign_test, ref, best, benign_test)['benign_alert'],
        }

    report['splits']['first2_last3'] = one_split(days[:2], days[2:])
    report['splits']['first3_last2'] = one_split(days[:3], days[3:])
    report['splits']['last2_first3'] = one_split(days[3:], days[:3])

    folds = {}
    for d in days:
        tr = [x for x in days if x != d]
        folds[d] = one_split(tr, [d])
    report['leave_one_out'] = folds
    report['loo_mean_test_base'] = round(
        float(np.mean([v['test_recall_base'] for v in folds.values()])), 4)
    report['loo_mean_test_0045'] = round(
        float(np.mean([v['test_recall_0045'] for v in folds.values()])), 4)
    report['loo_mean_test_selected'] = round(
        float(np.mean([v['test_recall_selected'] for v in folds.values()])), 4)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 559: disjoint temporal check for the scanner tie-break',
             '', f'Weights: {WEIGHTS}; budget: {BUDGET}.', '',
             '| split | selected w | train recall | test base | test w* | test 0.045 |',
             '|---|---:|---:|---:|---:|---:|']
    for name, v in report['splits'].items():
        lines.append(f"| {name} | {v['selected_weight']} | "
                     f"{v['train_recall_at_selected']} | "
                     f"{v['test_recall_base']} | {v['test_recall_selected']} | "
                     f"{v['test_recall_0045']} |")
    lines += ['', f"LOO mean: base {report['loo_mean_test_base']}, "
              f"w=0.045 {report['loo_mean_test_0045']}, "
              f"selected {report['loo_mean_test_selected']}."]
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
