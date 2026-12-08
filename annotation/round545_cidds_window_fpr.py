"""Round 545: entity-window C2 FPR on CIDDS-001/002 benign flows.

The earlier CIDDS rounds reported pair-level and entity-level rates.  The
project's operational unit is the 5-minute entity window, so this script
computes a causal per-window FPR: for each external pair, accumulate flows
window by window and score with only the past; an entity-window alerts if
any gated pair is above threshold in that window.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

import pandas as pd

W = 300.0
NEED = {'Date first seen', 'Proto', 'Src IP Addr', 'Src Pt',
        'Dst IP Addr', 'Dst Pt', 'Bytes', 'Packets'}


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]


def add_week(path, label_col, pairs):
    cols = [c for c in NEED] + [label_col]
    for ch in pd.read_csv(path, usecols=cols, chunksize=500000,
                          low_memory=False):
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
        ch = ch.assign(win=(ch['ts'] // W).astype('int64'))
        g = ch.groupby(['src', 'dst', 'dport', 'proto', 'win']).agg(
            n=('ts', 'size'), total=('bytes_', 'sum'))
        for row in g.itertuples(index=True, name=None):
            key = row[0][:4]
            w = row[0][4]
            a = pairs.setdefault(key, defaultdict(lambda: [0, 0.0]))
            a[w][0] += int(row[1])
            a[w][1] += float(row[2])


def window_rates(pairs, thresholds=(0.5, 0.7, 0.9)):
    active = set()
    alerts = {th: set() for th in thresholds}
    for (src, dst, dport, proto), wins in pairs.items():
        ws = sorted(wins)
        n = 0
        total = 0.0
        first = None
        for w in ws:
            n += wins[w][0]
            total += wins[w][1]
            if first is None:
                first = w
            hours = max((w - first + 1) * W / 3600.0, 1.0 / 12.0)
            fph = n / hours
            bpf = total / max(n, 1)
            score = min(hours / 1.667, 1.0) * min(fph / 120.0, 1.0)
            active.add((src, w))
            if bpf < 200.0:
                for th in thresholds:
                    if score >= th:
                        alerts[th].add((src, w))
    out = {'entity_windows': len(active),
           'pairs': len(pairs), 'thresholds': {}}
    for th in thresholds:
        out['thresholds'][str(th)] = {
            'alerts': len(alerts[th]),
            'fpr': len(alerts[th]) / len(active) if active else None,
            'wilson': wilson(len(alerts[th]), len(active))}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--weeks', required=True,
                    help='comma-separated CSV paths')
    ap.add_argument('--label-col', default='class')
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()
    files = args.weeks.split(',')
    pairs = {}
    for p in files:
        add_week(p, args.label_col, pairs)
    report = window_rates(pairs)
    report['files'] = [Path(p).name for p in files]
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 545: CIDDS entity-window C2 FPR', '',
             f'Files: {", ".join(report["files"])}', '',
             f'Entity windows: {report["entity_windows"]}, pairs: '
             f'{report["pairs"]}', '',
             '| threshold | alerts | FPR | Wilson 95% |',
             '|---:|---:|---:|---|']
    for th in ('0.5', '0.7', '0.9'):
        m = report['thresholds'][th]
        lines.append(f'| {th} | {m["alerts"]} | {m["fpr"]:.4f} | '
                     f'{m["wilson"]} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
