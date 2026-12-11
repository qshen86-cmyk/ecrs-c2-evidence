"""Round 570: build RITA-compatible host-pair inputs for IoT-23 captures.

RITA scores source-destination host pairs. This script groups IoT-23
conn.log.labeled flows by (src,dst), keeps timestamps and source bytes
(RITA's src_ip_bytes_list), and marks a pair positive when any flow carries
a C&C label.

Usage:
  python -I annotation/round570_build_rita_iot23.py --captures 36-1 49-1 48-1
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IOT23 = ROOT / 'data' / 'external_public' / 'iot23_c2_blind_20261204' / 'extracted'
OUT = ROOT / 'results' / 'round570_rita_repro'


def num(x):
    s = str(x).strip()
    if s in ('', '-', '(empty)'):
        return 0.0
    try:
        return float(s)
    except ValueError:
        return 0.0


def build(cid):
    path = IOT23 / f'CTU-IoT-Malware-Capture-{cid}' / 'conn.log.labeled'
    pairs = {}
    tmin = tmax = None
    n = 0
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#'):
                continue
            if len(row) < 11:
                continue
            try:
                ts = int(float(row[0]))
            except ValueError:
                continue
            src, dst = row[2], row[4]
            if not src or not dst:
                continue
            key = f'{src}|{dst}'
            p = pairs.get(key)
            if p is None:
                p = {'key': key, 'pos': False, 'ts': [], 'bytes': [],
                     'resp': []}
                pairs[key] = p
            p['ts'].append(ts)
            p['bytes'].append(num(row[9]))
            p['resp'].append(num(row[10]))
            if 'C&C' in row[-1]:
                p['pos'] = True
            tmin = ts if tmin is None else min(tmin, ts)
            tmax = ts if tmax is None else max(tmax, ts)
            n += 1
    for p in pairs.values():
        p['ts'].sort()
    # RITA only scores pairs with at least 4 unique timestamps and fewer than
    # 86,400 connections. Keep all positives for coverage accounting; keep
    # only scoreable negatives to bound the JSON/Go runtime.
    pos_all = [p for p in pairs.values() if p['pos']]
    scoreable = [p for p in pairs.values()
                 if len(set(p['ts'])) >= 4 and len(p['ts']) < 86400]
    keep = {p['key']: p for p in scoreable}
    for p in pos_all:
        keep[p['key']] = p
    payload = {'capture': cid, 'n_flows': n,
               'dataset_min': tmin, 'dataset_max': tmax,
               'n_pairs_total': len(pairs),
               'n_pairs': len(keep),
               'n_pos': len(pos_all),
               'pairs': list(keep.values())}
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f'iot23_{cid}_host_pairs.json'
    out.write_text(json.dumps(payload), encoding='utf-8')
    print(cid, 'flows', n, 'pairs', payload['n_pairs'],
          'pos', payload['n_pos'], '->', out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--captures', nargs='*', default=['36-1', '49-1', '48-1'])
    args = ap.parse_args()
    for cid in args.captures:
        build(cid)


if __name__ == '__main__':
    main()
