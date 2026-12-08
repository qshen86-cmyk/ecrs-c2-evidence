"""Round 560: entity-window C2 calibration and capping.

The review notes that the fixed 0.7 score alerts 30.7% of benign CIDDS
entity-windows because the window is an existential OR over pairs.  This
script calibrates the *entity-window* maximum pair score on one benign week
and tests it on the next, and compares three policies:

  * fixed 0.7 on any pair;
  * per-pair 5% conformal threshold, then any pair;
  * per-entity-window 5% threshold on the maximum pair score.

CIDDS-001 weeks 3/4 and CIDDS-002 weeks 1/2 are used as two temporal
calibration/test pairs.  No attack windows are used; this measures FPR control,
not recall.

Usage:
  python -I annotation/round560_entity_window_calibration.py
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
W = 300.0
OUT = ROOT / 'results' / 'round560_entity_window_calibration'
PAIRS = [
    ('CIDDS-001', ROOT / 'data' / 'external_public' / 'cidds001_download' /
     'CIDDS-001' / 'traffic' / 'OpenStack' / 'CIDDS-001-internal-week3.csv',
     ROOT / 'data' / 'external_public' / 'cidds001_download' / 'CIDDS-001' /
     'traffic' / 'OpenStack' / 'CIDDS-001-internal-week4.csv', 'class'),
    ('CIDDS-002', ROOT / 'data' / 'external_public' / 'cidds002_download' /
     'CIDDS-002' / 'traffic' / 'week1.csv',
     ROOT / 'data' / 'external_public' / 'cidds002_download' / 'CIDDS-002' /
     'traffic' / 'week2.csv', 'label'),
]


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]


def read_week(path, label_col):
    pairs = defaultdict(lambda: defaultdict(lambda: [0, 0.0]))
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        rd = csv.DictReader(fh)
        for r in rd:
            if str(r.get(label_col, '')).strip() != 'normal':
                continue
            src = str(r.get('Src IP Addr', '')).strip()
            dst = str(r.get('Dst IP Addr', '')).strip()
            if not src.startswith('192.168.') or dst.startswith('192.168.'):
                continue
            try:
                ts = dt.datetime.fromisoformat(
                    str(r['Date first seen']).strip()).timestamp()
                dport = int(float(str(r.get('Dst Pt', 0)).strip() or 0))
                n = int(float(str(r.get('Flows', 1)).strip() or 1))
                b = float(str(r.get('Bytes', 0)).strip() or 0)
            except (ValueError, KeyError):
                continue
            w = int(ts // W)
            proto = str(r.get('Proto', '')).strip()
            cell = pairs[(src, dst, dport, proto)][w]
            cell[0] += 1
            cell[1] += b
    return pairs


def window_scores(pairs):
    ent_max = defaultdict(float)
    ent_pairs = defaultdict(list)
    active = set()
    for (src, _dst, _dport, _proto), wins in pairs.items():
        n = 0.0
        total = 0.0
        first = min(wins)
        for w in sorted(wins):
            n += wins[w][0]
            total += wins[w][1]
            hours = max((w - first + 1) * W / 3600.0, 1.0 / 12.0)
            fph = n / hours
            bpf = total / max(n, 1)
            score = min(hours / 1.667, 1.0) * min(fph / 120.0, 1.0)
            if bpf >= 200.0:
                score = 0.0
            key = (src, w)
            active.add(key)
            ent_max[key] = max(ent_max[key], score)
            ent_pairs[key].append(score)
    return active, ent_max, ent_pairs


def fpr_at(scores, thr):
    return float(np.mean(np.asarray(scores) > thr)) if len(scores) else 0.0


def evaluate(cal, test):
    cal_active, cal_max, cal_pairs = window_scores(cal)
    te_active, te_max, te_pairs = window_scores(test)
    cal_max_v = np.asarray([cal_max[k] for k in cal_active])
    te_max_v = np.asarray([te_max[k] for k in te_active])
    cal_pair_v = np.asarray([s for k in cal_active for s in cal_pairs[k]])
    te_pair_v = np.asarray([s for k in te_active for s in te_pairs[k]])
    pair_thr = float(np.quantile(cal_pair_v, 0.95)) if len(cal_pair_v) else 1.0
    max_thr = float(np.quantile(cal_max_v, 0.95)) if len(cal_max_v) else 1.0
    # Entity alerts: any pair above the threshold.
    pair_alert = [k for k in te_active if max(te_pairs[k]) > pair_thr]
    fixed_alert = [k for k in te_active if max(te_pairs[k]) >= 0.7]
    # The 5% max-score quantile saturates at 1.0 when more than 5% of benign
    # windows have a maximal pair. Report both strict and >=, plus capping.
    max_alert = [k for k in te_active if te_max[k] >= max_thr]
    by_w = defaultdict(list)
    for k in te_active:
        by_w[k[1]].append(te_max[k])
    top5 = sum(max(1, math.ceil(0.05 * len(v))) for v in by_w.values())
    top1 = len(by_w)
    sat_cal = float(np.mean(cal_max_v >= 1.0)) if len(cal_max_v) else 0.0
    sat_test = float(np.mean(te_max_v >= 1.0)) if len(te_max_v) else 0.0
    return {
        'cal_windows': len(cal_active), 'test_windows': len(te_active),
        'pair_threshold': round(pair_thr, 4),
        'window_threshold': round(max_thr, 4),
        'fixed_0.7': {'alerts': len(fixed_alert),
                      'fpr': round(len(fixed_alert) / max(len(te_active), 1), 4),
                      'wilson': wilson(len(fixed_alert), len(te_active))},
        'pair_5pct': {'alerts': len(pair_alert),
                      'fpr': round(len(pair_alert) / max(len(te_active), 1), 4),
                      'wilson': wilson(len(pair_alert), len(te_active))},
        'window_5pct_ge': {'alerts': len(max_alert),
                           'fpr': round(len(max_alert) / max(len(te_active), 1), 4),
                           'wilson': wilson(len(max_alert), len(te_active))},
        'cal_max_at_one': round(sat_cal, 4),
        'test_max_at_one': round(sat_test, 4),
        'top5pct_cap': {'alerts': top5,
                        'fpr': round(top5 / max(len(te_active), 1), 4)},
        'top1_cap': {'alerts': top1,
                     'fpr': round(top1 / max(len(te_active), 1), 4)},
    }


def main():
    report = {'pairs': {}}
    for name, cal_path, test_path, label_col in PAIRS:
        cal = read_week(cal_path, label_col)
        test = read_week(test_path, label_col)
        report['pairs'][name] = evaluate(cal, test)
        print(name, json.dumps(report['pairs'][name]), flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 560: entity-window C2 calibration', '',
             '| dataset | test windows | fixed 0.7 | pair 5% | window >=5% | top-5% cap | top-1 cap |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for name, m in report['pairs'].items():
        lines.append(f"| {name} | {m['test_windows']} | "
                     f"{m['fixed_0.7']['fpr']} | {m['pair_5pct']['fpr']} | "
                     f"{m['window_5pct_ge']['fpr']} | {m['top5pct_cap']['fpr']} | "
                     f"{m['top1_cap']['fpr']} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
