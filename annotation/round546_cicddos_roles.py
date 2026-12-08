"""Round 546: ECRS scanner/flooder on CIC-DDoS2019 attack captures.

Portmap (scanner) and Syn/UDP/UDPLag (flooder) are evaluated on 5-minute
entity windows.  BENIGN windows from the same CSVs are the local benign
reference.  This is a new environment for the role scores, not a new C2
test.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

NEED = {'Source IP', 'Destination IP', 'Destination Port', 'Timestamp',
        'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
        'Label'}
SCANNER = {'Portmap'}
FLOODER = {'Syn', 'UDP', 'UDPLag', 'LDAP', 'MSSQL', 'NetBIOS'}
W = 300.0


def add_member(z, name, wins):
    with z.open(name) as fh:
        for ch in pd.read_csv(
                fh, chunksize=200000, low_memory=False,
                usecols=lambda c: c.strip() in NEED):
            ch.columns = [c.strip() for c in ch.columns]
            lab = ch['Label'].astype(str).str.strip()
            keep = lab.isin(SCANNER | FLOODER | {'BENIGN'})
            ch = ch[keep]
            if len(ch) == 0:
                continue
            lab = lab[keep]
            src = ch['Source IP'].astype(str).str.strip()
            dst = ch['Destination IP'].astype(str).str.strip()
            mask = src.str.startswith('192.168.')
            ch = ch[mask]
            if len(ch) == 0:
                continue
            lab = lab[mask]
            src = src[mask]
            dst = dst[mask]
            ch = ch.assign(
                src=src, dst=dst,
                dport=pd.to_numeric(ch['Destination Port'],
                                    errors='coerce').fillna(0).astype(int),
                fwd=pd.to_numeric(ch['Total Length of Fwd Packets'],
                                  errors='coerce').fillna(0.0),
                bwd=pd.to_numeric(ch['Total Length of Bwd Packets'],
                                  errors='coerce').fillna(0.0),
                ts=pd.to_datetime(ch['Timestamp']).astype('int64') / 1e9,
                label=lab)
            ch = ch.assign(win=(ch['ts'] // W).astype('int64'))
            for row in ch.itertuples(index=False):
                key = (name, row.win, row.src)
                a = wins.setdefault(key, {
                    'peers': set(), 'ports': set(), 'repeat': defaultdict(int),
                    'flows': 0, 'fwd': 0.0, 'bwd': 0.0, 'ext': 0.0,
                    'labels': set()})
                a['peers'].add(row.dst)
                a['ports'].add(row.dport)
                a['repeat'][(row.dst, row.dport)] += 1
                a['flows'] += 1
                a['fwd'] += row.fwd
                a['bwd'] += row.bwd
                if not row.dst.startswith('192.168.'):
                    a['ext'] += row.fwd
                a['labels'].add(row.label)


def feats(a):
    fo = max(a['flows'], 1)
    return {
        'ports_out': len(a['ports']), 'peers_out': len(a['peers']),
        'bytes_out': a['fwd'], 'bytes_per_flow': a['fwd'] / fo,
        'resp_ratio': a['bwd'] / max(a['fwd'], 1.0),
        'ext_ratio': a['ext'] / max(a['fwd'], 1.0),
        'repeat_max': max(a['repeat'].values(), default=0),
        'flows_out': a['flows'],
    }


def pct(x, ref):
    return float(np.searchsorted(ref, x, side='left')) / len(ref)


def evaluate(wins):
    rows = []
    for key, a in wins.items():
        labels = a['labels']
        if labels == {'BENIGN'}:
            role = 'benign'
        elif labels & SCANNER:
            role = 'scanner'
        elif labels & FLOODER:
            role = 'flooder'
        else:
            continue
        rows.append((role, feats(a)))
    benign = [f for r, f in rows if r == 'benign']
    if not benign:
        return {'error': 'no benign windows', 'n_windows': len(rows)}
    ref = {k: np.sort(np.asarray([f[k] for f in benign]))
           for k in benign[0]}

    def score(f):
        return {
            'scanner': max(pct(f['ports_out'], ref['ports_out']),
                           pct(f['peers_out'], ref['peers_out'])),
            'flooder': 0.6 * pct(f['repeat_max'], ref['repeat_max'])
            + 0.4 * pct(f['bytes_out'], ref['bytes_out']),
        }

    out = {'n_windows': len(rows), 'n_benign': len(benign), 'roles': {}}
    for role in ('scanner', 'flooder'):
        pos = [f for r, f in rows if r == role]
        if not pos:
            out['roles'][role] = {'n_pos': 0}
            continue
        ben_scores = [score(f)[role] for f in benign]
        pos_scores = [score(f)[role] for f in pos]
        out['roles'][role] = {'n_pos': len(pos)}
        for q in (0.95, 0.99):
            out['roles'][role][f'recall@{q}'] = float(
                np.mean(np.asarray(pos_scores) >= q))
            out['roles'][role][f'benign@{q}'] = float(
                np.mean(np.asarray(ben_scores) >= q))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--zip', required=True)
    ap.add_argument('--members', required=True)
    ap.add_argument('--output', default=None)
    args = ap.parse_args()
    wins = {}
    with zipfile.ZipFile(args.zip) as z:
        for name in args.members.split(','):
            add_member(z, name, wins)
    rep = evaluate(wins)
    if args.output:
        Path(args.output).write_text(
            json.dumps(rep, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(rep, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
