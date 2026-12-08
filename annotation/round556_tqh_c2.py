"""Round 556: TQH-C2 (Mythic HTTP, AES) pair-level cadence test.

The review names TQH-C2 as the right low-and-slow benchmark.  The full pcap
archive is 33--40 GB; the published feature Parquet files are small and carry
the same flow fields plus labels.  We use profile C (Mythic HTTP with an
AES-encrypted body) at beacon intervals 30/300/1800/3600 s and jitter
0/30/70%.

For each file we build (orig_h, resp_h, resp_p) pair statistics and compare
the frozen persistence x rate score with a learned logistic-regression
beaconing model, using the same pair-level audit as Round 553.

Usage:
  python -I annotation/round556_tqh_c2.py
"""
from __future__ import annotations

import glob
import importlib.util
import json
import statistics
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'r552', ROOT / 'annotation' / 'round552_learned_beacon.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
DATA = ROOT / 'data' / 'external_public' / 'tqh_c2_round556' / 'features' / 'features'
OUT = ROOT / 'results' / 'round556_tqh_c2'
W = 300.0
TH = (0.3, 0.5, 0.7)


def build(path):
    rows = pq.read_table(path).to_pylist()
    pairs = {}

    def get(key):
        s = pairs.get(key)
        if s is None:
            s = {'key': key, 'pos': False, 'neg': True, 'n': 0, 'ob': 0.0,
                 'rb': 0.0, 'first': None, 'last': None, 'wins': set(),
                 'gaps_n': 0, 'gaps_sum': 0.0, 'gaps_sumsq': 0.0, 'gaps': [],
                 'last_ts': None}
            pairs[key] = s
        return s

    for r in rows:
        key = f"{r['orig_h']}|{r['resp_h']}|{r['resp_p']}"
        s = get(key)
        ts = float(r['ts'])
        s['n'] += 1
        s['ob'] += float(r['orig_bytes'] or 0)
        s['rb'] += float(r['resp_bytes'] or 0)
        s['wins'].add(int(ts // W))
        if s['first'] is None or ts < s['first']:
            s['first'] = ts
        if s['last'] is None or ts > s['last']:
            s['last'] = ts
        if s['last_ts'] is not None and ts >= s['last_ts']:
            g = ts - s['last_ts']
            s['gaps_n'] += 1
            s['gaps_sum'] += g
            s['gaps_sumsq'] += g * g
            if len(s['gaps']) < 1000:
                s['gaps'].append(g)
        if s['last_ts'] is None or ts > s['last_ts']:
            s['last_ts'] = ts
        lab = r.get('label_raw', '')
        if lab == 'malicious_c2':
            s['pos'] = True
            s['neg'] = False
        elif lab == 'malicious_recon':
            s['neg'] = False
    out = []
    for s in pairs.values():
        if len(s['wins']) < 3:
            continue
        m = R.summarize(s)
        m['neg'] = bool(s['neg'])
        out.append(m)
    return out


def eval_rule(rows, th, key='rule_score'):
    tp = sum(1 for r in rows if r['pos'] and r[key] >= th)
    fp = sum(1 for r in rows if r['neg'] and r[key] >= th)
    fn = sum(1 for r in rows if r['pos'] and r[key] < th)
    p = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {'threshold': th, 'tp': tp, 'fp': fp, 'fn': fn,
            'precision': round(p, 4), 'recall': round(rec, 4)}


def main():
    files = sorted(glob.glob(str(DATA / 'C_*.parquet')))
    report = {'files': {}, 'learned': {}}
    all_rows = {}
    for path in files:
        name = Path(path).stem
        rows = build(path)
        all_rows[name] = rows
        pos = [r for r in rows if r['pos']]
        neg = [r for r in rows if r['neg']]
        block = {'n_pairs': len(rows), 'pos': len(pos), 'neg': len(neg),
                 'rule': {str(t): eval_rule(rows, t) for t in TH},
                 'raw_rule': {str(t): eval_rule(rows, t, 'rule_score_raw')
                              for t in TH},
                 'pos_raw_median': round(
                     float(np.median([r['rule_score_raw'] for r in pos]))
                     if pos else 0.0, 3),
                 'pos_flow_rate': round(
                     float(np.median([r['flows_per_hour'] for r in pos]))
                     if pos else 0.0, 3),
                 'pos_gap_median': round(
                     float(np.median([r['gap_median'] for r in pos]))
                     if pos else 0.0, 3),
                 'pos_active_h': round(
                     float(np.median([r['active_hours'] for r in pos]))
                     if pos else 0.0, 3)}
        if pos and neg:
            X = np.array([[r[f] for f in R.FEATURES] for r in rows], float)
            y = np.array([1 if r['pos'] else 0 for r in rows])
            block['pos_rule_scores'] = sorted(
                (r['rule_score'] for r in pos), reverse=True)[:10]
        report['files'][name] = block
        print(name, json.dumps(block), flush=True)

    # Learned model: train on 30/300 s, test on 1800/3600 s, and reverse.
    def matrix(names):
        rows = [r for n in names for r in all_rows[n]
                if r['pos'] or r['neg']]
        X = np.array([[r[f] for f in R.FEATURES] for r in rows], float)
        y = np.array([1 if r['pos'] else 0 for r in rows])
        return rows, X, y

    def run(train, test):
        tr_rows, Xtr, ytr = matrix(train)
        te_rows, Xte, yte = matrix(test)
        model = R._fit_logreg(R._log_features(Xtr), ytr)
        ptr = R._predict(model, R._log_features(Xtr))
        grid = np.linspace(0.02, 0.98, 97)
        f1s = [R.clf_metrics(ytr, ptr, t)['f1'] for t in grid]
        best = float(grid[int(np.argmax(f1s))])
        s = R._predict(model, R._log_features(Xte))
        return {'train': train, 'test': test,
                'train_pos': int(ytr.sum()), 'test_pos': int(yte.sum()),
                'train_threshold': round(best, 3),
                'test_auc': R._auc(yte, s), 'test_ap': R._ap(yte, s),
                'at_0.5': R.clf_metrics(yte, s, 0.5),
                'at_train_thr': R.clf_metrics(yte, s, best),
                'rule_at_0.3': eval_rule(te_rows, 0.3),
                'rule_at_0.7': eval_rule(te_rows, 0.7)}

    fast = [n for n in all_rows if '_i30_' in n or '_i300_' in n]
    slow = [n for n in all_rows if '_i1800_' in n or '_i3600_' in n]
    report['learned']['fast_to_slow'] = run(fast, slow)
    report['learned']['slow_to_fast'] = run(slow, fast)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 556: TQH-C2 profile C (Mythic HTTP/AES)', '',
             '| file | pairs | pos/neg | rule recall@0.7 | rule recall@0.5 | '
             'rule recall@0.3 | pos flows/h | pos gap (s) |',
             '|---|---:|---|---:|---:|---:|---:|---:|']
    for name, b in report['files'].items():
        r7, r5, r3 = (b['rule'][str(t)] for t in (0.7, 0.5, 0.3))
        lines.append(
            f"| {name} | {b['n_pairs']} | {b['pos']}/{b['neg']} | "
            f"{r7['recall']} | {r5['recall']} | {r3['recall']} | "
            f"{b['pos_flow_rate']} | {b['pos_gap_median']} |")
    lines += ['', '## Learned transfer', '']
    for k, v in report['learned'].items():
        lines.append(f"- {k}: AUC {v['test_auc']}, AP {v['test_ap']}, "
                     f"rule@0.3 recall {v['rule_at_0.3']['recall']}")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
