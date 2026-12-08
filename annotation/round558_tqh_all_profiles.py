"""Round 558: TQH-C2 all four encryption profiles.

Round 556 ran profile C (Mythic HTTP/AES).  This run applies the same
pair-level audit to profiles A (Sliver TLS), B (Merlin QUIC), C (Mythic
HTTP/AES), and D (Merlin HTTP/2), using the published feature Parquet files.
The pcap archives are not needed for this audit.

Usage:
  python -I annotation/round558_tqh_all_profiles.py
"""
from __future__ import annotations

import glob
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'r556', ROOT / 'annotation' / 'round556_tqh_c2.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
OUT = ROOT / 'results' / 'round558_tqh_all_profiles'
DIRS = [ROOT / 'data' / 'external_public' / 'tqh_c2_round556' / 'features' /
        'features',
        ROOT / 'data' / 'external_public' / 'tqh_c2_round556' / 'features_D' /
        'features_D']


def main():
    files = []
    for d in DIRS:
        files.extend(sorted(glob.glob(str(d / '*.parquet'))))
    report = {'profiles': {}, 'cells': {}}
    for path in files:
        name = Path(path).stem
        profile = name.split('_')[0]
        rows = R.build(path)
        pos = [r for r in rows if r['pos']]
        neg = [r for r in rows if r['neg']]
        block = {
            'n_pairs': len(rows), 'pos': len(pos), 'neg': len(neg),
            'rule': {str(t): R.eval_rule(rows, t) for t in R.TH},
            'raw_rule': {str(t): R.eval_rule(rows, t, 'rule_score_raw')
                         for t in R.TH},
            'pos_raw_median': round(
                float(np.median([r['rule_score_raw'] for r in pos]))
                if pos else 0.0, 3),
            'flow_rate_median': round(
                float(np.median([r['flows_per_hour'] for r in pos]))
                if pos else 0.0, 3),
            'gap_median': round(
                float(np.median([r['gap_median'] for r in pos]))
                if pos else 0.0, 3),
            'bytes_per_flow_median': round(
                float(np.median([r['bytes_per_flow'] for r in pos]))
                if pos else 0.0, 1),
            'resp_per_flow_median': round(
                float(np.median([r['resp_per_flow'] for r in pos]))
                if pos else 0.0, 1),
        }
        report['cells'][name] = block
        report['profiles'].setdefault(profile, {'pos': 0, 'neg': 0,
                                                'rule_tp': defaultdict(int),
                                                'raw_tp': defaultdict(int)})
        p = report['profiles'][profile]
        p['pos'] += len(pos)
        p['neg'] += len(neg)
        for t in R.TH:
            p['rule_tp'][str(t)] += block['rule'][str(t)]['tp']
            p['raw_tp'][str(t)] += block['raw_rule'][str(t)]['tp']
        print(name, json.dumps(block), flush=True)

    for prof, p in report['profiles'].items():
        p['rule_tp'] = dict(p['rule_tp'])
        p['raw_tp'] = dict(p['raw_tp'])
        p['rule_recall'] = {t: round(v / max(p['pos'], 1), 4)
                            for t, v in p['rule_tp'].items()}
        p['raw_recall'] = {t: round(v / max(p['pos'], 1), 4)
                           for t, v in p['raw_tp'].items()}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 558: TQH-C2 all profiles', '',
             '| profile | C&C pairs | benign pairs | rule @0.7 | raw @0.3 | '
             'raw score | bytes/flow |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for prof, p in sorted(report['profiles'].items()):
        cells = [v for k, v in report['cells'].items()
                 if k.startswith(prof + '_') and v['pos']]
        raw = float(np.median([c['pos_raw_median'] for c in cells])) if cells else 0
        bpf = float(np.median([c['bytes_per_flow_median'] for c in cells])) if cells else 0
        lines.append(f"| {prof} | {p['pos']} | {p['neg']} | "
                     f"{p['rule_recall']['0.7']} | {p['raw_recall']['0.3']} | "
                     f"{raw:.3f} | {bpf:.0f} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
