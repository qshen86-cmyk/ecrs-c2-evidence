"""Round 570: build a RITA-compatible host-pair input for CTU-13.

RITA v5 scores source-destination host pairs. CTU-13's binetflow is
flow-level; this script aggregates it by (src,dst), keeps timestamps and
per-connection TotBytes, and marks a pair positive when any flow label
matches -CC<n>-.

Output:
  results/round570_rita_repro/ctu13_host_pairs.json
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = (ROOT / 'data' / 'external_public' / 'ctu13_scan_round506' /
        'extracted' / 'CTU-13-Dataset' / '1' / 'capture20110810.binetflow')
OUT = ROOT / 'results' / 'round570_rita_repro'
CC = re.compile(r'-CC\d+-')


def main():
    pairs = {}
    tmin = tmax = None
    with open(DATA, encoding='utf-8', errors='replace', newline='') as fh:
        rd = csv.reader(fh)
        next(rd)
        for row in rd:
            if len(row) < 15:
                continue
            try:
                ts = int(dt.datetime.strptime(
                    row[0], '%Y/%m/%d %H:%M:%S.%f').timestamp())
                tot = float(row[12] or 0)
                src_b = float(row[13] or 0)
            except ValueError:
                continue
            src, dst = row[3], row[6]
            key = f'{src}|{dst}'
            p = pairs.get(key)
            if p is None:
                p = {'key': key, 'pos': False, 'ts': [], 'bytes': [],
                     'resp': []}
                pairs[key] = p
            p['ts'].append(ts)
            # RITA's BytesList is the source-IP byte list (src_ip_bytes_list),
            # not the total connection bytes.
            p['bytes'].append(src_b)
            p['resp'].append(max(tot - src_b, 0.0))
            if CC.search(row[14]):
                p['pos'] = True
            tmin = ts if tmin is None else min(tmin, ts)
            tmax = ts if tmax is None else max(tmax, ts)
    out_pairs = []
    for p in pairs.values():
        p['ts'].sort()
        out_pairs.append(p)
    OUT.mkdir(parents=True, exist_ok=True)
    payload = {'dataset_min': tmin, 'dataset_max': tmax,
               'n_pairs': len(out_pairs),
               'n_pos': sum(1 for p in out_pairs if p['pos']),
               'pairs': out_pairs}
    (OUT / 'ctu13_host_pairs.json').write_text(
        json.dumps(payload), encoding='utf-8')
    print('pairs', len(out_pairs), 'pos', payload['n_pos'],
          'dataset', dt.datetime.fromtimestamp(tmin),
          dt.datetime.fromtimestamp(tmax))
    print('wrote', OUT / 'ctu13_host_pairs.json')


if __name__ == '__main__':
    main()
