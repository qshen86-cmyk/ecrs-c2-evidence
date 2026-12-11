"""Round 569: audit the CTU-13 byte-column indexing behind the C2 rule AUC.

Round 553 built CTU-13 pair statistics with `row[11]` (TotPkts) where the
binetflow header puts `TotBytes` at `row[12]`. That makes
`rb = TotPkts - SrcBytes`, not `TotBytes - SrcBytes`, and changes the C2
rule's response-byte gate and the learned baseline's response features.

This script parses the capture once and builds both variants:
  * correct: ob = SrcBytes, rb = TotBytes - SrcBytes;
  * buggy:   ob = SrcBytes, rb = TotPkts - SrcBytes.
It reports the rule AUC, recall at 0.7, gate counts, and positive-pair
statistics for both. The learned model is reported as an in-sample diagnostic;
the paper's 0.782 is cross-validated in Round 553.

Usage:
  python -I annotation/round569_ctu13_column_audit.py
"""
from __future__ import annotations

import csv
import datetime as dt
import importlib.util
import json
import re
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = load('r552', ROOT / 'annotation' / 'round552_learned_beacon.py')
R553 = load('r553', ROOT / 'annotation' / 'round553_ctu13_beacon.py')
DATA = (ROOT / 'data' / 'external_public' / 'ctu13_scan_round506' /
        'extracted' / 'CTU-13-Dataset' / '1' / 'capture20110810.binetflow')
OUT = ROOT / 'results' / 'round569_ctu13_column_audit'
CC = re.compile(r'-CC\d+-')
W = 300.0


def new_pair(key):
    return {'key': key, 'pos': False, 'n': 0, 'ob': 0.0, 'rb': 0.0,
            'first': None, 'last': None, 'wins': set(), 'gaps_n': 0,
            'gaps_sum': 0.0, 'gaps_sumsq': 0.0, 'gaps': [],
            'last_ts': None}


def add(s, ts, ob, rb, label):
    s['n'] += 1
    s['ob'] += ob
    s['rb'] += rb
    if s['first'] is None or ts < s['first']:
        s['first'] = ts
    if s['last'] is None or ts > s['last']:
        s['last'] = ts
    s['wins'].add(int(ts // W))
    if s['last_ts'] is not None and ts >= s['last_ts']:
        g = ts - s['last_ts']
        s['gaps_n'] += 1
        s['gaps_sum'] += g
        s['gaps_sumsq'] += g * g
        if len(s['gaps']) < 1000:
            s['gaps'].append(g)
    if s['last_ts'] is None or ts > s['last_ts']:
        s['last_ts'] = ts
    if CC.search(label):
        s['pos'] = True


def build():
    correct, buggy = {}, {}
    with open(DATA, encoding='utf-8', errors='replace', newline='') as fh:
        rd = csv.reader(fh)
        next(rd)
        for row in rd:
            if len(row) < 15:
                continue
            try:
                ts = dt.datetime.strptime(
                    row[0], '%Y/%m/%d %H:%M:%S.%f').timestamp()
                tot_pkts = float(row[11] or 0)
                tot_bytes = float(row[12] or 0)
                src_bytes = float(row[13] or 0)
            except ValueError:
                continue
            key = f'{row[3]}|{row[6]}|{row[7]}'
            ob = src_bytes
            rb_correct = max(tot_bytes - src_bytes, 0.0)
            rb_buggy = max(tot_pkts - src_bytes, 0.0)
            c = correct.get(key)
            if c is None:
                c = new_pair(key)
                correct[key] = c
            b = buggy.get(key)
            if b is None:
                b = new_pair(key)
                buggy[key] = b
            add(c, ts, ob, rb_correct, row[14])
            add(b, ts, ob, rb_buggy, row[14])
    rows_c = [R.summarize(s) for s in correct.values()
              if len(s['wins']) >= 2]
    rows_b = [R.summarize(s) for s in buggy.values()
              if len(s['wins']) >= 2]
    return rows_c, rows_b


def summarize_variant(rows):
    y = np.asarray([1 if r['pos'] else 0 for r in rows])
    rule = np.asarray([r['rule_score'] for r in rows], dtype=float)
    pos = [r for r in rows if r['pos']]
    neg = [r for r in rows if not r['pos']]
    out = {
        'n_pairs': len(rows), 'n_pos': len(pos), 'n_neg': len(neg),
        'rule_auc': round(R._auc(y, rule), 4),
        'rule_at_0.7': R.rule_metrics(rows, 0.7),
        'pos_gated': sum(1 for r in pos if r['rule_gated']),
        'neg_gated': sum(1 for r in neg if r['rule_gated']),
        'pos_flow_rate': {
            'min': round(min(r['flows_per_hour'] for r in pos), 2),
            'median': round(float(np.median([r['flows_per_hour'] for r in pos])), 2),
            'max': round(max(r['flows_per_hour'] for r in pos), 2),
        },
        'pos_bytes_per_flow': {
            'min': round(min(r['bytes_per_flow'] for r in pos), 2),
            'median': round(float(np.median([r['bytes_per_flow'] for r in pos])), 2),
            'max': round(max(r['bytes_per_flow'] for r in pos), 2),
        },
        'pos_resp_per_flow': {
            'min': round(min(r['resp_per_flow'] for r in pos), 2),
            'median': round(float(np.median([r['resp_per_flow'] for r in pos])), 2),
            'max': round(max(r['resp_per_flow'] for r in pos), 2),
        },
        'pos_rule_scores': sorted(
            (r['rule_score'] for r in pos), reverse=True),
        'pos_keys': [r['key'] for r in pos],
    }
    return out


def learned_diagnostic(rows):
    X, y = R.matrix(rows)
    model = R._fit_logreg(R._log_features(X), y)
    s = R._predict(model, R._log_features(X))
    return {'in_sample_auc': round(R._auc(y, s), 4),
            'in_sample_ap': round(R._ap(y, s), 6),
            'n': len(rows), 'n_pos': int(y.sum())}


def main():
    rows_c, rows_b = build()
    report = {
        'data': str(DATA),
        'header': ['StartTime', 'Dur', 'Proto', 'SrcAddr', 'Sport', 'Dir',
                   'DstAddr', 'Dport', 'State', 'sTos', 'dTos', 'TotPkts',
                   'TotBytes', 'SrcBytes', 'Label'],
        'correct': summarize_variant(rows_c),
        'buggy': summarize_variant(rows_b),
        'learned_in_sample': {
            'correct': learned_diagnostic(rows_c),
            'buggy': learned_diagnostic(rows_b),
        },
        'learned_cv_correct': R553.fit_cv(rows_c),
        'learned_cv_buggy': R553.fit_cv(rows_b),
        'note': ('Round 553 used row[11] (TotPkts) as total bytes; the '
                 'header puts TotBytes at row[12]. The correct rb is '
                 'TotBytes - SrcBytes.'),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report, indent=2, ensure_ascii=False)[:6000])
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
