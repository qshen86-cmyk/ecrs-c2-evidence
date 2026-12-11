"""Round 563: entity-window recall@k for the persistent-pair C2 policy.

Round 560/561 showed that a fixed 0.7 pair threshold alerts 30.7% of benign
CIDDS entity-windows, and that top-k capping lowers the held-out benign
window alert rate to 8.6--12.4%.  Those runs measured false positives only.
This round asks the complementary question on labelled C2 captures:

    when the policy keeps the top-k entities per 5-minute window,
    does the labelled C2 source survive in the retained set?

The unit is the entity-window (source, 5-min window).  For every window we
rank all active sources by the frozen C2 v2 score and keep the top-k with a
strictly positive score.  A window is a hit when at least one labelled C2
source for that window is in the retained set.  We report recall@1/@3/@5 and
the candidate workload, not attack-detection recall.

Captures:
  * CTU-IoT-Malware-Capture-34-1 (C&C det_label)
  * IoT-23 36-1, 48-1, 49-1, 33-1 (C&C label)

Usage:
  python -I annotation/round563_entity_window_recall.py
  python -I annotation/round563_entity_window_recall.py --captures 34-1 48-1
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import c2_persistence_rule as c2
import ctu34_chain_roles as cr

W = 300.0
OUT = ROOT / 'results' / 'round563_entity_window_recall'
CAP34 = (ROOT / 'results' / 'round122_target_materialization_audit_20261119_v3'
         / 'raw' / 'CTU-IoT-Malware-Capture-34-1' / 'conn.log.labeled')
IOT23 = (ROOT / 'data' / 'external_public' / 'iot23_c2_blind_20261204'
         / 'extracted')


def _num(x, default=0.0):
    """Zeek uses '-' and '(empty)' for missing numeric fields."""
    s = str(x).strip()
    if s in ('', '-', '(empty)'):
        return default
    try:
        return float(s)
    except ValueError:
        return default


def parse_iot23(path):
    """Read all rows of an IoT-23 conn.log.labeled and return flows + GT."""
    flows, gt = [], set()
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#'):
                continue
            if len(row) < 11:
                continue
            try:
                ts = float(row[0])
            except ValueError:
                continue
            dport = int(_num(row[5]))
            ob = _num(row[9])
            rb = _num(row[10])
            src, dst = row[2], row[4]
            if not src or not dst:
                continue
            label = row[-1].strip()
            flows.append({'ts': ts, 'src': src, 'sport': 0, 'dst': dst,
                          'dport': dport, 'proto': '', 'ob': ob, 'rb': rb})
            if 'C&C' in label:
                gt.add((int(ts // W), src))
    flows.sort(key=lambda f: f['ts'])
    return flows, gt


def parse_ctu34(path):
    flows = cr.parse_detail(str(path))
    gt = {(int(f['ts'] // W), f['src'])
          for f in flows if f.get('detail') == 'C&C'}
    return flows, gt


def rank_windows(rows):
    """Group scored rows by window; return {w: [(score, src), ...]}."""
    by_w = defaultdict(list)
    for r in rows:
        by_w[r['w']].append((r['score'], r['src']))
    for w in by_w:
        by_w[w].sort(key=lambda x: (-x[0], x[1]))
    return by_w


def evaluate(name, rows, gt):
    by_w = rank_windows(rows)
    gt_windows = sorted({w for w, _ in gt})
    out = {
        'capture': name,
        'n_windows': len(by_w),
        'n_gt_windows': len(gt_windows),
        'n_gt_entities': len(gt),
        'mean_candidates_per_window': round(
            float(np.mean([len(v) for v in by_w.values()])) if by_w else 0.0, 2),
        'mean_positive_scores_per_window': round(
            float(np.mean([sum(1 for s, _ in v if s > 0)
                           for v in by_w.values()])) if by_w else 0.0, 2),
        'threshold_recall': {},
        'recall_at_k': {},
    }
    for th in (0.5, 0.7, 0.9):
        hits = 0
        for w in gt_windows:
            if any(s >= th and src in {g_src for gw, g_src in gt if gw == w}
                   for s, src in by_w.get(w, [])):
                hits += 1
        out['threshold_recall'][str(th)] = {
            'hits': hits,
            'recall': round(hits / max(len(gt_windows), 1), 4),
        }
    for k in (1, 3, 5):
        hits = 0
        retained = 0
        for w in gt_windows:
            positives = [(s, src) for s, src in by_w.get(w, []) if s > 0][:k]
            retained += len(positives)
            if positives and any(src in {g_src for gw, g_src in gt if gw == w}
                                 for _, src in positives):
                hits += 1
        out['recall_at_k'][str(k)] = {
            'hits': hits,
            'recall': round(hits / max(len(gt_windows), 1), 4),
            'mean_retained_per_gt_window': round(
                retained / max(len(gt_windows), 1), 2),
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--captures', nargs='*',
                    default=['34-1', '48-1', '49-1', '36-1'],
                    help='capture ids; 34-1 is CTU-34, others are IoT-23')
    args = ap.parse_args()

    report = {'window_s': W, 'policy': 'top-k positive-score entities per window',
              'captures': []}
    for cid in args.captures:
        if cid == '34-1':
            name = 'CTU-34'
            flows, gt = parse_ctu34(CAP34)
        else:
            name = f'IoT-23 {cid}'
            path = IOT23 / f'CTU-IoT-Malware-Capture-{cid}' / 'conn.log.labeled'
            if not path.exists():
                print(f'skip {name}: {path} not found', flush=True)
                continue
            flows, gt = parse_iot23(path)
        rows = c2.score_windows(flows)
        block = evaluate(name, rows, gt)
        block['n_flows'] = len(flows)
        report['captures'].append(block)
        print(name, json.dumps(block, ensure_ascii=False), flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 563: entity-window recall@k', '',
             '| capture | GT windows | recall@1 | recall@3 | recall@5 | '
             'mean candidates/window |',
             '|---|---:|---:|---:|---:|---:|']
    for b in report['captures']:
        lines.append(
            f"| {b['capture']} | {b['n_gt_windows']} | "
            f"{b['recall_at_k']['1']['recall']} | "
            f"{b['recall_at_k']['3']['recall']} | "
            f"{b['recall_at_k']['5']['recall']} | "
            f"{b['mean_candidates_per_window']} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
