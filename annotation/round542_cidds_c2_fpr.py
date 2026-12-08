"""Round 542: independent benign C2 FPR on CIDDS-001 weeks 3-4.

CIDDS-001 internal weeks 3 and 4 contain only `normal` flows (12.5M
records).  We build external (internal src -> external dst) pair
statistics and apply a simplified C2 v2 persistence score:

    score = min(hours / 1.667, 1) * min(flows_per_hour / 120, 1)
    gate  = bytes_per_flow < 200

The response-byte gate is unavailable in CIDDS (only total bytes), so this
is a lower bound on the full C2 v2 false-positive rate.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

W = 300.0
COLS = ['Date first seen', 'Proto', 'Src IP Addr', 'Src Pt',
        'Dst IP Addr', 'Dst Pt', 'Packets', 'Bytes', 'class']


def add_week(path, pairs, label_col='class'):
    cols = [c for c in COLS if c != 'class'] + [label_col]
    for ch in pd.read_csv(path, usecols=cols, chunksize=500000):
        ch = ch[ch[label_col].astype(str).str.strip() == 'normal']
        src = ch['Src IP Addr'].astype(str).str.strip()
        dst = ch['Dst IP Addr'].astype(str).str.strip()
        mask = src.str.startswith('192.168.') & ~dst.str.startswith('192.168.')
        ch = ch[mask]
        if len(ch) == 0:
            continue
        ch = ch.assign(
            src=src[mask], dst=dst[mask],
            dport=pd.to_numeric(ch['Dst Pt'].astype(str).str.strip(),
                                errors='coerce').fillna(0).astype(int),
            proto=ch['Proto'].astype(str).str.strip(),
            bytes_=pd.to_numeric(ch['Bytes'].astype(str).str.strip(),
                                 errors='coerce').fillna(0.0),
            ts=pd.to_datetime(ch['Date first seen']).astype('int64') / 1e9)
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
        rows.append({'src': key[0], 'dst': key[1], 'dport': key[2],
                     'proto': key[3], 'n': a['n'], 'hours': hours,
                     'bpf': bpf, 'score': score,
                     'gate': bpf < 200.0})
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
                            if out['gated_entities'] else None),
        }
    out['_rows'] = rows
    out['_gated_rows'] = gated
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--week3', required=True)
    ap.add_argument('--week4', required=True)
    ap.add_argument('--label-col', default='class')
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    p3, p4 = {}, {}
    add_week(args.week3, p3, args.label_col)
    add_week(args.week4, p4, args.label_col)
    s3 = stats(p3)
    s4 = stats(p4)
    # Local calibration: 5% of week3 gated pairs set tau; apply to week4.
    scores3 = np.sort([r['score'] for r in s3['_gated_rows']])
    tau = float(np.quantile(scores3, 0.95)) if len(scores3) else 1.0
    hits4 = [r for r in s4['_gated_rows'] if r['score'] >= tau]
    cal = {'tau_5pct_week3': tau,
           'week4_pair_rate': (len(hits4) / len(s4['_gated_rows'])
                               if s4['_gated_rows'] else None),
           'week4_entities': len({r['src'] for r in hits4}),
           'week4_entity_rate': (len({r['src'] for r in hits4})
                                 / s4['gated_entities']
                                 if s4['gated_entities'] else None)}
    report = {'week3': {k: v for k, v in s3.items() if not k.startswith('_')},
              'week4': {k: v for k, v in s4.items() if not k.startswith('_')},
              'calibration': cal}
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 542: CIDDS-001 benign C2 FPR', '',
             'CIDDS-001 internal weeks 3-4, all `normal`; external pairs '
             'from 192.168.* to non-private destinations.', '',
             '| week | pairs | gated | entities | alert@0.5 | alert@0.7 | '
             'alert@0.9 |', '|---|---:|---:|---:|---:|---:|---:|']
    for name, s in (('week3', s3), ('week4', s4)):
        t = s['thresholds']
        lines.append(
            f'| {name} | {s["pairs"]} | {s["gated_pairs"]} | '
            f'{s["entities"]} | {t["0.5"]["pair_rate"]:.3f} | '
            f'{t["0.7"]["pair_rate"]:.3f} | {t["0.9"]["pair_rate"]:.3f} |')
    lines += ['', f'Local calibration: tau={cal["tau_5pct_week3"]:.4f} '
              f'(5% of week3 gated pairs); week4 pair alert rate '
              f'{cal["week4_pair_rate"]:.3f}, entity rate '
              f'{cal["week4_entity_rate"]:.3f}.']
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps({k: v for k, v in report.items() if k != 'week3' and k != 'week4'},
                     ensure_ascii=False, indent=2))
    print('week3', report['week3'])
    print('week4', report['week4'])


if __name__ == '__main__':
    main()
