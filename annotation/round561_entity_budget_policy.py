"""Round 561: rank-budget policy for entity-window C2 alerts.

The fixed 0.7 threshold and per-window quantiles cannot reach a 5% entity
budget because the pair score saturates at 1.0.  This script evaluates two
causal rank-budget policies on held-out CIDDS benign weeks:

  * per-window budget: alert the top k_t entities in each 5-minute window,
    with k_t = round(0.05 * n_t);
  * sliding cumulative budget: allow alerts up to 5% of all entity-windows
    seen so far, carrying unused budget forward.

Both use only the current and past windows.  They control FPR by construction;
detection recall cannot be measured on benign-only weeks.

Usage:
  python -I annotation/round561_entity_budget_policy.py
"""
from __future__ import annotations

import importlib.util
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'r560', ROOT / 'annotation' / 'round560_entity_window_calibration.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
OUT = ROOT / 'results' / 'round561_entity_budget_policy'
BUDGET = 0.05


def policy(active, ent_max, budget=BUDGET):
    by_w = defaultdict(list)
    for k in active:
        by_w[k[1]].append((ent_max[k], k[0]))
    cum_n = 0
    cum_alerts = 0
    per_window_alerts = 0
    zero_windows = 0
    max_k = 0
    for w in sorted(by_w):
        vals = sorted(by_w[w], reverse=True)
        n_t = len(vals)
        k_t = int(budget * n_t + 0.5)
        per_window_alerts += k_t
        if k_t == 0:
            zero_windows += 1
        max_k = max(max_k, k_t)
        cum_n += n_t
        target = int(budget * cum_n + 0.5)
        allow = min(n_t, max(0, target - cum_alerts))
        cum_alerts += allow
    total = sum(len(v) for v in by_w.values())
    return {
        'entity_windows': total,
        'time_windows': len(by_w),
        'per_window_budget': {
            'alerts': per_window_alerts,
            'fpr': round(per_window_alerts / max(total, 1), 5),
            'zero_k_windows': zero_windows,
            'max_k': max_k},
        'cumulative_budget': {
            'alerts': cum_alerts,
            'fpr': round(cum_alerts / max(total, 1), 5)},
    }


def main():
    report = {'budget': BUDGET, 'pairs': {}}
    for name, _cal_path, test_path, label_col in R.PAIRS:
        test = R.read_week(test_path, label_col)
        active, ent_max, _ = R.window_scores(test)
        report['pairs'][name] = policy(active, ent_max)
        print(name, json.dumps(report['pairs'][name]), flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 561: rank-budget entity-window policy', '',
             f'Budget: {BUDGET:.0%}. Causal; no attack labels used.', '',
             '| dataset | entity windows | per-window FPR | cumulative FPR |',
             '|---|---:|---:|---:|']
    for name, m in report['pairs'].items():
        lines.append(f"| {name} | {m['entity_windows']} | "
                     f"{m['per_window_budget']['fpr']:.4f} | "
                     f"{m['cumulative_budget']['fpr']:.4f} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
