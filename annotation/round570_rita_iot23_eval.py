"""Round 570: summarize official RITA scores on IoT-23 host pairs.

Each capture has one C&C host pair, so recall is 0/1 or 1/1. The useful
comparison is the operating point: RITA Base 50 vs the threshold calibrated
at 0.74% benign FPR on CTU-13.

Usage:
  python -I annotation/round570_rita_iot23_eval.py
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IN = ROOT / 'results' / 'round570_rita_repro'


def main():
    ctu = json.load(open(IN / 'comparison.json', encoding='utf-8'))
    ctu_thr = {k: v['threshold'] for k, v in
               ctu['rita']['thresholds'].items()}
    report = {'ctu13_thresholds': ctu_thr, 'captures': {}}
    for cid in ('36-1', '49-1', '48-1'):
        pairs = json.load(open(IN / f'iot23_{cid}_host_pairs.json',
                               encoding='utf-8'))
        scores = {r['key']: r for r in json.load(
            open(IN / f'iot23_{cid}_rita_scores.json', encoding='utf-8'))}
        pos = [p for p in pairs['pairs'] if p['pos']]
        rows = []
        for p in pos:
            r = scores.get(p['key'])
            if r is None:
                continue
            rows.append({
                'key': p['key'],
                'rita': r['rita_score'],
                'ts': r['ts_score'], 'ds': r['ds_score'],
                'dur': r['dur_score'], 'hist': r['hist_score'],
                'unique_ts': r['unique_ts'], 'n': r['n'],
                'above': {
                    'base_0.5': r['rita_score'] > 0.5,
                    '0.7': r['rita_score'] > 0.7,
                    '0.75': r['rita_score'] > 0.75,
                    '0.9': r['rita_score'] > 0.9,
                    'ctu13_0.5pct': r['rita_score'] > ctu_thr['0.005'],
                    'ctu13_0.74pct': r['rita_score'] > ctu_thr['0.0074'],
                    'ctu13_1pct': r['rita_score'] > ctu_thr['0.01'],
                },
            })
        report['captures'][cid] = {'n_pos': len(rows), 'rows': rows}
    lines = ['# RITA v5 official scores on IoT-23 host pairs', '',
             f"CTU-13 calibrated thresholds: {ctu_thr}", '',
             '| capture | pair | RITA | ts | ds | dur | hist | >0.5 | >0.7 | >0.9 | >CTU13 0.74% |',
             '|---|---|---:|---:|---:|---:|---:|:---:|:---:|:---:|:---:|']
    for cid, m in report['captures'].items():
        for r in m['rows']:
            lines.append(
                f"| {cid} | {r['key']} | {r['rita']:.3f} | {r['ts']:.3f} | "
                f"{r['ds']:.3f} | {r['dur']:.3f} | {r['hist']:.3f} | "
                f"{'Y' if r['above']['base_0.5'] else 'N'} | "
                f"{'Y' if r['above']['0.7'] else 'N'} | "
                f"{'Y' if r['above']['0.9'] else 'N'} | "
                f"{'Y' if r['above']['ctu13_0.74pct'] else 'N'} |")
    (IN / 'iot23_summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    (IN / 'iot23_summary.md').write_text('\n'.join(lines) + '\n',
                                         encoding='utf-8')
    print('\n'.join(lines))
    print('wrote', IN / 'iot23_summary.json')


if __name__ == '__main__':
    main()
