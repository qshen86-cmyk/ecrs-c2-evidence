"""Round 544: CIC-DDoS2019 BENIGN C2 FPR.

The official CSV-03-11.zip contains attack captures with a `BENIGN`
background class.  We stream only BENIGN rows, build external pair
statistics (192.168.* source -> non-192.168 destination), and apply the
same simplified C2 v2 persistence score as Round542/543.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

NEED = {'Source IP', 'Destination IP', 'Source Port', 'Destination Port',
        'Protocol', 'Timestamp', 'Total Length of Fwd Packets',
        'Total Length of Bwd Packets', 'Label'}


def add_member(z, name, pairs):
    with z.open(name) as fh:
        for ch in pd.read_csv(
                fh, chunksize=200000, low_memory=False,
                usecols=lambda c: c.strip() in NEED):
            ch.columns = [c.strip() for c in ch.columns]
            ch = ch[ch['Label'].astype(str).str.strip() == 'BENIGN']
            src = ch['Source IP'].astype(str).str.strip()
            dst = ch['Destination IP'].astype(str).str.strip()
            mask = src.str.startswith('192.168.') & \
                ~dst.str.startswith('192.168.')
            ch = ch[mask]
            if len(ch) == 0:
                continue
            ch = ch.assign(
                src=src[mask], dst=dst[mask],
                dport=pd.to_numeric(ch['Destination Port'],
                                    errors='coerce').fillna(0).astype(int),
                proto=ch['Protocol'].astype(str).str.strip(),
                bytes_=(pd.to_numeric(ch['Total Length of Fwd Packets'],
                                      errors='coerce').fillna(0.0)
                        + pd.to_numeric(ch['Total Length of Bwd Packets'],
                                        errors='coerce').fillna(0.0)),
                ts=pd.to_datetime(ch['Timestamp']).astype('int64') / 1e9)
            g = ch.groupby(['src', 'dst', 'dport', 'proto']).agg(
                first=('ts', 'min'), last=('ts', 'max'), n=('ts', 'size'),
                total=('bytes_', 'sum'))
            for row in g.itertuples(index=True, name=None):
                key = row[0]
                a = pairs.setdefault(key, {'first': row[1], 'last': row[2],
                                           'n': 0, 'bytes': 0.0})
                a['first'] = min(a['first'], row[1])
                a['last'] = max(a['last'], row[2])
                a['n'] += int(row[3])
                a['bytes'] += float(row[4])


def stats(pairs, thresholds=(0.5, 0.7, 0.9)):
    rows = []
    for key, a in pairs.items():
        hours = max((a['last'] - a['first']) / 3600.0, 1.0 / 12.0)
        fph = a['n'] / hours
        bpf = a['bytes'] / max(a['n'], 1)
        score = min(hours / 1.667, 1.0) * min(fph / 120.0, 1.0)
        rows.append({'src': key[0], 'score': score, 'gate': bpf < 200.0})
    gated = [r for r in rows if r['gate']]
    out = {'pairs': len(rows), 'gated_pairs': len(gated),
           'entities': len({r['src'] for r in rows}),
           'gated_entities': len({r['src'] for r in gated}),
           'thresholds': {}}
    for th in thresholds:
        hit = [r for r in gated if r['score'] >= th]
        out['thresholds'][str(th)] = {
            'pairs': len(hit),
            'pair_rate': len(hit) / len(gated) if gated else None,
            'entities': len({r['src'] for r in hit}),
            'entity_rate': (len({r['src'] for r in hit})
                            / out['gated_entities']
                            if out['gated_entities'] else None)}
    out['_gated'] = gated
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--zip', required=True)
    ap.add_argument('--members', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    pairs = {}
    with zipfile.ZipFile(args.zip) as z:
        for name in args.members.split(','):
            add_member(z, name, pairs)
    s = stats(pairs)
    scores = np.sort([r['score'] for r in s['_gated']])
    tau = float(np.quantile(scores, 0.95)) if len(scores) else 1.0
    report = {k: v for k, v in s.items() if not k.startswith('_')}
    report['tau_5pct'] = tau
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 544: CIC-DDoS2019 BENIGN C2 FPR', '',
             f'Members: {args.members}', '',
             '| pairs | gated | entities | gated entities | pair@0.5 | '
             'pair@0.7 | pair@0.9 |', '|---:|---:|---:|---:|---:|---:|---:|',
             f'| {s["pairs"]} | {s["gated_pairs"]} | {s["entities"]} | '
             f'{s["gated_entities"]} | {s["thresholds"]["0.5"]["pair_rate"]:.4f} | '
             f'{s["thresholds"]["0.7"]["pair_rate"]:.4f} | '
             f'{s["thresholds"]["0.9"]["pair_rate"]:.4f} |', '',
             '| entity@0.5 | entity@0.7 | entity@0.9 | tau (5% pairs) |',
             '|---:|---:|---:|---:|',
             f'| {s["thresholds"]["0.5"]["entity_rate"]:.3f} | '
             f'{s["thresholds"]["0.7"]["entity_rate"]:.3f} | '
             f'{s["thresholds"]["0.9"]["entity_rate"]:.3f} | {tau:.4f} |']
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
