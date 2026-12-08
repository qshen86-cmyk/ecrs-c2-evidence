"""ECRS scanner evaluation on CICIDS with a 15-minute window.

Compares with the 5-minute result (recall 0.556): longer windows should merge
the split port-scan bursts.
"""
from __future__ import annotations

import csv
import io
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _build_annotation_package import _min_cv, add_flow, new_stats

ROOT = Path('data/external_public/cicids2017_cns2022_round105/CICIDS2017_improved.zip')
WINDOW = 900.0
MIN_FLOWS = 3
FEATS = ['ports_out', 'peers_out']


def main():
    ref_rows = []
    scanner = []
    for name in ('monday.csv', 'tuesday.csv', 'wednesday.csv',
                 'thursday.csv', 'friday.csv'):
        buckets = defaultdict(lambda: defaultdict(new_stats))
        is_scan = defaultdict(bool)
        any_scan = False
        any_benign = False
        with zipfile.ZipFile(ROOT) as z, z.open(name) as raw:
            text = io.TextIOWrapper(raw, encoding='utf-8', errors='replace')
            reader = csv.reader(text)
            header = next(reader)
            idx = {h: i for i, h in enumerate(header)}
            for row in reader:
                try:
                    ts = __import__('datetime').datetime.fromisoformat(
                        row[idx['Timestamp']]).timestamp()
                    lab = row[idx['Label']].upper()
                    src, dst = row[idx['Src IP']], row[idx['Dst IP']]
                    f = {'ts': ts, 'src': src, 'sport': 0, 'dst': dst,
                         'dport': int(float(row[idx['Dst Port']] or 0)),
                         'proto': row[idx['Protocol']],
                         'ob': float(row[idx['Total Length of Fwd Packet']] or 0),
                         'rb': float(row[idx['Total Length of Bwd Packet']] or 0)}
                except (ValueError, IndexError, KeyError):
                    continue
                w = int(ts // WINDOW)
                add_flow(buckets[w], f)
                if lab == 'PORTSCAN':
                    is_scan[(w, src)] = True
                    any_scan = True
                elif lab == 'BENIGN':
                    any_benign = True
        for w, stats in buckets.items():
            for ip, s in stats.items():
                if s['flows_out'] + s['flows_in'] < MIN_FLOWS:
                    continue
                r = {'ports_out': len(s['ports_out']),
                     'peers_out': len(s['peers_out'])}
                if is_scan.get((w, ip)):
                    scanner.append(r)
                elif any_benign:
                    ref_rows.append(r)
    print('ref benign', len(ref_rows), 'scanner', len(scanner), flush=True)
    ref = {k: np.sort(np.asarray([r[k] for r in ref_rows])) for k in FEATS}

    def pct(k, x):
        a = ref[k]
        return float(np.searchsorted(a, x, side='left')) / len(a)

    for q in (0.99, 0.95):
        tp = sum(1 for r in scanner
                 if max(pct('ports_out', r['ports_out']),
                        pct('peers_out', r['peers_out'])) >= q)
        fp = sum(1 for r in ref_rows
                 if max(pct('ports_out', r['ports_out']),
                        pct('peers_out', r['peers_out'])) >= q)
        print(f'15min q={q:.2f} recall={tp/max(len(scanner),1):.3f} '
              f'({tp}/{len(scanner)}) fpr={fp/max(len(ref_rows),1):.3f} '
              f'({fp}/{len(ref_rows)})', flush=True)


if __name__ == '__main__':
    main()
