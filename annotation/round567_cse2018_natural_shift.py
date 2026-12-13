"""Round 567: CIC-IDS2017 -> CSE-CIC-IDS2018 entity-window natural shift.

The review asks for the canonical next-year counterpart to CIC-IDS2017. The
Avalanche CICFlowMeter CSVs have no IP fields, but the CNS2022-revised CSE-CIC-
IDS2018 flow table used in Round 107 does: Src IP, Dst IP, Src Port, Dst Port,
Timestamp, byte counts, and Label. This script builds five-minute entity
windows from that table and runs a flooder natural-shift test.

Protocol:
  * reference and threshold: CIC-IDS2017 benign entity windows, 5% budget;
  * test: CSE-CIC-IDS2018 (2018-02-15), DoS GoldenEye/Slowloris as flooder
    positives, BENIGN as negatives;
  * compare with a local-calibration variant: first benign hour of 2018 as
    reference, remaining windows as test.

The 2018 table has no inbound-flow columns in the same form, so only the
flooder score is evaluated. The flooder score uses repeat_max and bytes_out;
the unavailable features are set to neutral values and do not enter that
score. This is a natural-shift test for one role, not a full replication of
all role claims.

Usage:
  python -I annotation/round567_cse2018_natural_shift.py
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

W = 300.0
BUDGET = 0.05
CSV18 = ROOT / 'results' / 'round107_cse2018_labels_v1' / 'Thursday-15-02-2018.csv'
ENTITY = ROOT / 'annotation' / 'entity_gt_windows.csv'
OUT = ROOT / 'results' / 'round567_cse2018_natural_shift'
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio', 'bytes_out',
         'bytes_per_flow', 'flows_out']


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def parse_2018(path):
    cells = {}
    n_flows = 0
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        rd = csv.reader(fh)
        next(rd)
        for r in rd:
            if len(r) < 90:
                continue
            try:
                ts = dt.datetime.fromisoformat(r[7].strip()).timestamp()
            except ValueError:
                continue
            src, dst = r[2], r[4]
            if not src or not dst:
                continue
            try:
                dport = int(float(r[5] or 0))
                fwd_b = float(r[11] or 0)
                bwd_b = float(r[12] or 0)
            except ValueError:
                continue
            label = r[89].strip()
            w = int(ts // W)
            key = (src, w)
            cell = cells.get(key)
            if cell is None:
                cell = {'flows': 0, 'peers': set(), 'ports': set(),
                        'bytes_out': 0.0, 'bytes_in': 0.0,
                        'repeat': Counter(), 'benign': 0, 'dos': 0,
                        'attempted': 0, 'other': 0, 'first_ts': ts,
                        'ge': 0, 'sl': 0}
                cells[key] = cell
            cell['flows'] += 1
            cell['peers'].add(dst)
            cell['ports'].add(dport)
            cell['bytes_out'] += fwd_b
            cell['bytes_in'] += bwd_b
            cell['repeat'][dst] += 1
            if 'BENIGN' in label:
                cell['benign'] += 1
            elif 'DoS' in label and 'Attempted' in label:
                cell['attempted'] += 1
            elif 'DoS' in label:
                cell['dos'] += 1
                if 'GoldenEye' in label:
                    cell['ge'] += 1
                if 'Slowloris' in label:
                    cell['sl'] += 1
            else:
                cell['other'] += 1
            n_flows += 1
    return cells, n_flows


def features(cell):
    fo = max(cell['flows'], 1)
    return {
        'ports_out': len(cell['ports']),
        'peers_out': len(cell['peers']),
        'peers_in': 0,
        'in_ports': 0,
        'ext_ratio': 1.0,
        'resp_ratio': cell['bytes_in'] / max(cell['bytes_out'], 1.0),
        'repeat_max': max(cell['repeat'].values(), default=0),
        'repeat_cv': 1.0,
        'dir_ratio': 0.0,
        'bytes_out': cell['bytes_out'],
        'bytes_per_flow': cell['bytes_out'] / fo,
        'flows_out': cell['flows'],
    }


def flooder_score(feat, ref):
    p = {k: ref.pct(k, feat[k]) for k in FEATS}
    return 0.6 * p['repeat_max'] + 0.4 * p['bytes_out']


def eval_scores(ben, pos, thr):
    b = np.asarray(ben, dtype=float)
    p = np.asarray(pos, dtype=float)
    hits = int((p > thr).sum())
    alerts = int((b > thr).sum())
    return {
        'threshold': round(float(thr), 6),
        'n_benign': int(len(b)),
        'n_positive': int(len(p)),
        'benign_alert': round(float(alerts / len(b)), 5) if len(b) else None,
        'benign_alert_wilson': wilson(alerts, len(b)),
        'recall': round(float(hits / len(p)), 4) if len(p) else None,
        'recall_wilson': wilson(hits, len(p)),
    }


def main():
    cells, n_flows = parse_2018(CSV18)
    rows = []
    for (src, w), cell in cells.items():
        if cell['dos']:
            kind = 'dos'
        elif cell['benign'] and not cell['attempted'] and not cell['other']:
            kind = 'benign'
        elif cell['attempted'] and not cell['dos'] and not cell['benign']:
            kind = 'attempted'
        else:
            kind = 'mixed'
        rows.append({'src': src, 'window': w, 'kind': kind,
                     't': cell['first_ts'], 'ge': cell['ge'],
                     'sl': cell['sl'], 'feat': features(cell)})

    ben17 = []
    with open(ENTITY, encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            if r.get('dataset') == 'CICIDS' and r.get('label') == 'benign':
                ben17.append(r)
    ref17 = st.BenignRef(ben17)
    ben17_scores = [flooder_score(st.features(r), ref17) for r in ben17]
    thr17 = st.budget_threshold(ben17_scores, BUDGET)

    test = [r for r in rows if r['kind'] in ('dos', 'benign', 'attempted')]
    scores = {id(r): flooder_score(r['feat'], ref17) for r in test}
    ben18 = [scores[id(r)] for r in test if r['kind'] == 'benign']
    pos18 = [scores[id(r)] for r in test if r['kind'] == 'dos']
    att18 = [scores[id(r)] for r in test if r['kind'] == 'attempted']
    cross = eval_scores(ben18, pos18, thr17)
    cross['attempted_alert'] = round(
        float((np.asarray(att18) > thr17).mean()), 4) if att18 else None

    # Local calibration: first benign hour of the day as the reference.
    start = min(r['t'] for r in rows)
    prefix = [r for r in test if r['kind'] == 'benign'
              and r['t'] < start + 3600]
    prefix_scores = [scores[id(r)] for r in prefix]
    thr_local = st.budget_threshold(prefix_scores, BUDGET)
    prefix_ids = {id(r) for r in prefix}
    ben_after = [scores[id(r)] for r in test
                 if r['kind'] == 'benign' and id(r) not in prefix_ids]
    local = eval_scores(ben_after, pos18, thr_local)
    local['prefix_windows'] = len(prefix)
    local['prefix_end'] = dt.datetime.fromtimestamp(
        start + 3600).isoformat()

    per_label = {}
    per_label_local = {}
    for key, name in (('ge', 'GoldenEye'), ('sl', 'Slowloris')):
        windows = [r for r in test if r['kind'] == 'dos' and r[key] > 0]
        vals = [scores[id(r)] for r in windows]
        hits = sum(1 for v in vals if v > thr17)
        hits_local = sum(1 for v in vals if v > thr_local)
        per_label[name] = {
            'n_windows': len(windows),
            'recall': round(hits / len(windows), 4) if windows else None,
            'recall_wilson': wilson(hits, len(windows)),
        }
        per_label_local[name] = {
            'n_windows': len(windows),
            'recall': round(hits_local / len(windows), 4) if windows else None,
            'recall_wilson': wilson(hits_local, len(windows)),
        }

    report = {
        'day': '2018-02-15',
        'n_flows': n_flows,
        'n_entity_windows': len(rows),
        'n_dos_windows': len(pos18),
        'n_benign_windows': len(ben18),
        'n_attempted_windows': len(att18),
        'n_mixed_windows': sum(1 for r in rows if r['kind'] == 'mixed'),
        'budget': BUDGET,
        'reference': 'CIC-IDS2017 benign entity windows',
        'cross_year_2017_ref': cross,
        'local_prefix_2018': local,
        'per_label_at_2017_threshold': per_label,
        'per_label_at_local_threshold': per_label_local,
        'note': ('Flooder-only natural-shift test. The 2018 table lacks the '
                 'inbound-flow fields used by scanner/exfil; those roles are '
                 'not evaluated here.'),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = [
        '# Round 567: CIC-IDS2017 -> CSE-CIC-IDS2018 natural shift', '',
        f"- day: {report['day']}; flows: {n_flows:,}; entity windows: {len(rows):,}",
        f"- DoS windows: {len(pos18):,}; BENIGN windows: {len(ben18):,}; "
        f"attempted-only: {len(att18):,}; mixed: {report['n_mixed_windows']:,}",
        '', '| calibration | threshold | recall | benign alert |',
        '|---|---:|---:|---:|',
        f"| 2017 reference, 5% | {cross['threshold']} | {cross['recall']} | "
        f"{cross['benign_alert']} |",
        f"| 2018 first benign hour, 5% | {local['threshold']} | "
        f"{local['recall']} | {local['benign_alert']} |",
        '',
        f"Cross-year recall Wilson: {cross['recall_wilson']}; "
        f"benign-alert Wilson: {cross['benign_alert_wilson']}.",
        f"Local recall Wilson: {local['recall_wilson']}; "
        f"benign-alert Wilson: {local['benign_alert_wilson']}.",
        '',
        'Per label at the 2017 threshold: ' + '; '.join(
            f"{k} n={v['n_windows']} recall={v['recall']} {v['recall_wilson']}"
            for k, v in per_label.items()) + '.',
        '', 'The 2018 table is the CNS2022-revised CSE-CIC-IDS2018 flow table',
        '(Round 107). It has IP fields; the Avalanche CICFlowMeter CSVs do not.',
    ]
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
