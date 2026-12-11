"""Round 565: PairFlow-style adapted supervised baseline.

EarlyCrow/PairFlow (Alageel & Maffeis, ISC 2022) is the closest supervised
pair-level C2 baseline.  The published model uses APT captures and the
PairFlow contextual summary.  This project has C&C flow labels for CTU-34 and
IoT-23 but no APT-level pair truth, so a like-for-like reproduction is not
available.  This script runs a bounded adaptation:

  * unit: pair-window (source, destination, destination port, protocol,
    5-minute window);
  * positives: pair-windows with at least one C&C-labelled flow;
  * negatives: pair-windows with only Benign-labelled flows, plus CTU-IDSEVAL
    benign pair-windows;
  * features: PairFlow-style contextual summaries (flow count, bytes,
    response bytes, unique source ports, cumulative active windows, flow rate,
    bytes per flow, response ratio, window gap, destination port, protocol);
  * model: balanced logistic regression on standardised features (a linear
    adaptation, not the published neural PairFlow model);
  * protocol: leave-one-capture-out across IoT-23 36-1/48-1/49-1, with
    CTU-IDSEVAL benign rows in every training set and a held-out share of
    IDSEVAL benign rows in every test set; threshold at 0.74% FPR on the test
    benign rows (EarlyCrow's reported operating point).

The result is reported as an adapted supervised reference, not as the
published EarlyCrow number.

Usage:
  python -I annotation/round565_pairflow_adapted.py
"""
from __future__ import annotations

import csv
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

W = 300.0
OUT = ROOT / 'results' / 'round565_pairflow_adapted'
IOT23 = ROOT / 'data' / 'external_public' / 'iot23_c2_blind_20261204' / 'extracted'
IDSEVAL = (ROOT / 'data' / 'external_public' / 'ctu_idseval6_round73'
           / 'extracted_zeek' / 'zeek' / 'ctu-idseval-6-benign-user-traffic-1.conn-labeled.log')
FPR_TARGET = 0.0074
SEED = 565


def _num(x):
    s = str(x).strip()
    if s in ('', '-', '(empty)'):
        return 0.0
    try:
        return float(s)
    except ValueError:
        return 0.0


def proto_code(p):
    p = str(p).lower()
    return {'tcp': 0, 'udp': 1, 'icmp': 2}.get(p, 3)


def collect_iot23(path):
    """Return pair-window cells with C&C/Benign counts for one capture."""
    cells = {}
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#'):
                continue
            if len(row) < 11:
                continue
            label = row[-1]
            is_c2 = 'C&C' in label
            is_ben = 'Benign' in label
            if not is_c2 and not is_ben:
                continue
            try:
                ts = float(row[0])
            except ValueError:
                continue
            src, dst = row[2], row[4]
            if not src or not dst:
                continue
            dport = int(_num(row[5]))
            proto = row[6]
            w = int(ts // W)
            key = (src, dst, dport, proto)
            cell = cells.get((key, w))
            if cell is None:
                cell = {'n': 0, 'ob': 0.0, 'rb': 0.0, 'sports': set(),
                        'c2': 0}
                cells[(key, w)] = cell
            cell['n'] += 1
            cell['ob'] += _num(row[9])
            cell['rb'] += _num(row[10])
            cell['sports'].add(row[3])
            if is_c2:
                cell['c2'] = 1
    return cells


def collect_idseval(path):
    """Return benign pair-window cells from the IDSEVAL benign capture."""
    cells = {}
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for line in fh:
            if line.startswith('#'):
                continue
            row = line.rstrip('\n').split('\t')
            if len(row) < 21:
                continue
            try:
                ts = float(row[0])
            except ValueError:
                continue
            src, dst = row[2], row[4]
            if not src or not dst:
                continue
            dport = int(_num(row[5]))
            proto = row[6]
            w = int(ts // W)
            key = (src, dst, dport, proto)
            cell = cells.get((key, w))
            if cell is None:
                cell = {'n': 0, 'ob': 0.0, 'rb': 0.0, 'sports': set(),
                        'c2': 0}
                cells[(key, w)] = cell
            cell['n'] += 1
            cell['ob'] += _num(row[9])
            cell['rb'] += _num(row[10])
            cell['sports'].add(row[3])
    return cells


def rows_from_cells(cells):
    """Turn pair-window cells into cumulative feature rows."""
    by_pair = defaultdict(dict)
    for (key, w), cell in cells.items():
        by_pair[key][w] = cell
    rows = []
    for (src, dst, dport, proto), wins in by_pair.items():
        active = 0
        total_n = 0.0
        total_ob = 0.0
        total_rb = 0.0
        prev_w = None
        for w in sorted(wins):
            cell = wins[w]
            active += 1
            total_n += cell['n']
            total_ob += cell['ob']
            total_rb += cell['rb']
            gap = 0 if prev_w is None else w - prev_w
            prev_w = w
            rows.append({
                'x': [
                    math.log1p(cell['n']),
                    math.log1p(cell['ob']),
                    math.log1p(cell['rb']),
                    math.log1p(len(cell['sports'])),
                    active,
                    math.log1p(total_n),
                    total_n / active,
                    cell['ob'] / max(cell['n'], 1.0),
                    cell['rb'] / max(cell['n'], 1.0),
                    cell['rb'] / max(cell['ob'], 1.0),
                    gap,
                    math.log1p(dport),
                    proto_code(proto),
                ],
                'y': 1 if cell['c2'] else 0,
                'capture': src,
            })
    return rows


def fit_predict(train, test):
    X_train = np.asarray([r['x'] for r in train], dtype=float)
    y_train = np.asarray([r['y'] for r in train], dtype=int)
    X_test = np.asarray([r['x'] for r in test], dtype=float)
    scaler = StandardScaler().fit(X_train)
    clf = LogisticRegression(max_iter=3000, class_weight='balanced',
                             solver='lbfgs', random_state=SEED)
    clf.fit(scaler.transform(X_train), y_train)
    return clf.predict_proba(scaler.transform(X_test))[:, 1]


def evaluate(test, scores):
    y = np.asarray([r['y'] for r in test], dtype=int)
    ben = scores[y == 0]
    pos = scores[y == 1]
    thr = st.budget_threshold(ben, FPR_TARGET)
    pred = (scores > thr).astype(int)
    return {
        'n_test': int(len(test)),
        'n_positive': int(len(pos)),
        'n_negative': int(len(ben)),
        'threshold': round(float(thr), 6),
        'fpr': round(float((ben > thr).mean()), 5) if len(ben) else None,
        'recall': round(float((pos > thr).mean()), 4) if len(pos) else None,
        'macro_f1': round(float(f1_score(y, pred, average='macro')), 4),
        'auroc': round(float(roc_auc_score(y, scores)), 4) if len(pos) and len(ben) else None,
        'ap': round(float(average_precision_score(y, scores)), 4) if len(pos) else None,
    }


def main():
    captures = {}
    for cid in ('36-1', '48-1', '49-1'):
        path = IOT23 / f'CTU-IoT-Malware-Capture-{cid}' / 'conn.log.labeled'
        captures[cid] = rows_from_cells(collect_iot23(path))
    benign = rows_from_cells(collect_idseval(IDSEVAL))
    # IDSEVAL benign rows are training-only.  The test set for a held-out
    # capture uses that capture's own benign pair-windows, so the classifier
    # cannot separate C2 from benign by dataset identity.
    ben_train = benign

    report = {'params': {'unit': 'pair-window', 'fpr_target': FPR_TARGET,
                         'seed': SEED, 'model': 'balanced logistic regression',
                         'features': 13, 'note': 'adapted PairFlow-style, not official',
                         'test_negatives': 'held-out capture benign pair-windows'},
              'lodo': []}
    for held in ('36-1', '48-1', '49-1'):
        train = list(ben_train)
        for cid in ('36-1', '48-1', '49-1'):
            if cid != held:
                train.extend(captures[cid])
        test = captures[held]
        scores = fit_predict(train, test)
        res = evaluate(test, scores)
        res['held_out'] = held
        res['n_train'] = len(train)
        res['n_train_positive'] = int(sum(r['y'] for r in train))
        res['n_train_negative'] = int(sum(1 - r['y'] for r in train))
        report['lodo'].append(res)
        print(held, json.dumps(res, ensure_ascii=False), flush=True)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 565: PairFlow-style adapted baseline', '',
             '| Held-out | n test | n pos | n neg | threshold | FPR | recall | macro-F1 | AUROC | AP |',
             '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in report['lodo']:
        lines.append(
            f"| IoT-23 {r['held_out']} | {r['n_test']} | {r['n_positive']} | "
            f"{r['n_negative']} | {r['threshold']} | {r['fpr']} | "
            f"{r['recall']} | {r['macro_f1']} | {r['auroc']} | {r['ap']} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
