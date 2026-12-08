"""Create a clock-skewed view of steps.csv for robustness tests.

Truth evaluation keeps the original steps.csv; the annotation system sees
this jittered view.  Clock skew is modelled as a common offset plus a
deterministic per-step jitter, optionally widening the end.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path


def step_offset(step_id, amplitude):
    if not amplitude:
        return 0.0
    h = sum((i + 1) * ord(c) for i, c in enumerate(step_id))
    return ((h % 7) - 3) / 3.0 * amplitude


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--steps', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--offset', type=float, default=0.0,
                    help='common shift applied to start and end')
    ap.add_argument('--jitter', type=float, default=0.0,
                    help='maximum per-step deterministic shift')
    ap.add_argument('--stretch', type=float, default=0.0,
                    help='added to end only')
    args = ap.parse_args()

    rows = []
    with open(args.steps, encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            d = step_offset(r['step_id'], args.jitter) + args.offset
            r['start'] = f"{float(r['start']) + d:.6f}"
            r['end'] = f"{float(r['end']) + d + args.stretch:.6f}"
            rows.append(r)
    with open(args.output, 'w', encoding='utf-8', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=['step_id', 'start', 'end', 'pid',
                                          'technique'])
        w.writeheader()
        w.writerows(rows)
    print(f'wrote {len(rows)} jittered steps -> {args.output}')


if __name__ == '__main__':
    main()
