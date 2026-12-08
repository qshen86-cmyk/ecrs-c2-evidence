"""ECRS holdout on UWF 2025 (never used before).

Benign reference: 2025-05-18 (all-benign week) windows.
Evaluation: remaining windows of that week (FPR) + T1595/T1046 windows
(recall). Rules frozen at ECRS v2; q in {0.99, 0.95}.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _build_annotation_package import _min_cv, add_flow, new_stats
from calibration_policy import CalibrationPolicy

ROOT = Path('data/external_public/uwf_zeekdatasum25_2_round294')
WINDOW = 300.0
MIN_FLOWS = 3
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']


def fnum(r, k):
    try:
        return float(r[k] if r[k] != '' else 0)
    except (TypeError, ValueError):
        return 0.0


def windows_for(path):
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek', 'dest_port_zeek',
            'proto', 'orig_bytes', 'resp_bytes', 'ts', 'label_binary',
            'label_technique']
    t = pq.read_table(path, columns=cols)
    d = {c: t.column(c).to_pylist() for c in cols}
    buckets = defaultdict(lambda: defaultdict(new_stats))
    techs = defaultdict(set)
    all_benign = True
    for i in range(t.num_rows):
        b = str(d['label_binary'][i])
        if b == 'Duplicate':
            continue
        src, dst = d['src_ip_zeek'][i], d['dest_ip_zeek'][i]
        if not src or not dst:
            continue
        ts = float(d['ts'][i] or 0)
        w = int(ts // WINDOW)
        f = {'ts': ts, 'src': src,
             'sport': int(d['src_port_zeek'][i] or 0), 'dst': dst,
             'dport': int(d['dest_port_zeek'][i] or 0),
             'proto': str(d['proto'][i]),
             'ob': float(d['orig_bytes'][i] or 0),
             'rb': float(d['resp_bytes'][i] or 0)}
        add_flow(buckets[w], f)
        if b == 'True':
            all_benign = False
            techs[(w, src)].add(str(d['label_technique'][i]))
    rows = []
    for w, stats in buckets.items():
        for ip, s in stats.items():
            if s['flows_out'] + s['flows_in'] < MIN_FLOWS:
                continue
            fo = max(s['flows_out'], 1)
            r = {
                'window': w, 'ip': ip,
                'ports_out': len(s['ports_out']),
                'peers_out': len(s['peers_out']),
                'peers_in': len(s['peers_in']),
                'in_ports': len(s['ports_in']),
                'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
                'repeat_max': max(s['repeat'].values(), default=0),
                'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else 0.0,
                'dir_ratio': s['flows_in'] / fo,
                'bytes_out': s['bytes_out'],
                'bytes_per_flow': s['bytes_out'] / fo,
                'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
                'flows_out': s['flows_out'],
                'techniques': sorted(techs.get((w, ip), set())),
            }
            label = 'benign' if all_benign else (
                'scanner' if {'T1595', 'T1046'} & set(r['techniques'])
                else '')
            r['label'] = label
            rows.append(r)
    return rows


class Ref:
    def __init__(self, rows):
        self.v = {k: np.sort(np.asarray([fnum(r, k) for r in rows]))
                  for k in FEATS}

    def pct(self, k, x):
        a = self.v[k]
        return float(np.searchsorted(a, x, side='left')) / len(a) if len(a) else 0.5


def main():
    benign_ref_rows, eval_benign, scanner = [], [], []
    for path in sorted(ROOT.glob('*.parquet')):
        rows = windows_for(path)
        if '2025-05-18' in path.name:
            # first half of windows as reference, second half as benign eval
            ws = sorted({r['window'] for r in rows})
            cut = set(ws[:max(len(ws) // 2, 1)])
            for r in rows:
                if r['window'] in cut:
                    benign_ref_rows.append(r)
                elif r['label'] == 'benign':
                    eval_benign.append(r)
        else:
            scanner += [r for r in rows if r['label'] == 'scanner']
            eval_benign += [r for r in rows if r['label'] == 'benign']
    print('ref benign', len(benign_ref_rows), 'eval benign', len(eval_benign),
          'scanner', len(scanner), flush=True)
    ref = Ref(benign_ref_rows)
    report = {'n_ref': len(benign_ref_rows), 'n_eval_benign': len(eval_benign),
              'n_scanner': len(scanner), 'thresholds': {}}

    # Pre-calibration guard on the warmup (self-referential: 5%/1% by
    # construction; a purity test needs an external prior reference).
    guard_scores = {
        'scanner': [max(ref.pct('ports_out', fnum(r, 'ports_out')),
                        ref.pct('peers_out', fnum(r, 'peers_out')))
                    for r in benign_ref_rows],
        'exfil': [0.5 * ref.pct('bytes_out', fnum(r, 'bytes_out'))
                  + 0.3 * ref.pct('bytes_per_flow', fnum(r, 'bytes_per_flow'))
                  + 0.2 * (1 - ref.pct('resp_ratio', fnum(r, 'resp_ratio')))
                  for r in benign_ref_rows],
    }
    policy = CalibrationPolicy(guard_scores,
                               prior_thresholds={'scanner': 0.95,
                                                 'exfil': 0.95})
    report['warmup_guard'] = {role: policy.guard[role]
                              for role in policy.guard}
    report['warmup_calibratable'] = dict(policy.calibratable)

    for q in (0.99, 0.95):
        tp = sum(1 for r in scanner
                 if max(ref.pct('ports_out', fnum(r, 'ports_out')),
                        ref.pct('peers_out', fnum(r, 'peers_out'))) >= q)
        fp = sum(1 for r in eval_benign
                 if max(ref.pct('ports_out', fnum(r, 'ports_out')),
                        ref.pct('peers_out', fnum(r, 'peers_out'))) >= q)
        report['thresholds'][str(q)] = {
            'scanner_recall': round(tp / max(len(scanner), 1), 4),
            'scanner_benign_alert': round(fp / max(len(eval_benign), 1), 4),
            'tp': tp, 'fp': fp}
        print(f'q={q:.2f} scanner recall={tp/max(len(scanner),1):.3f} '
              f'({tp}/{len(scanner)}) benign_fpr={fp/max(len(eval_benign),1):.3f} '
              f'({fp}/{len(eval_benign)})', flush=True)
    print('scanner techniques', Counter(t for r in scanner for t in r['techniques']))

    out = Path('results/round488_uwf2025_holdout')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
