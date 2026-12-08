"""Diagnose why IoT-23 C2 windows are suppressed as scanner (Round 500).

Read-only diagnostic. Does not modify the frozen C2 v2 rule.

For each capture, dump per entity-window features for windows that contain a
C&C-labelled flow, plus the same features for the top-scoring non-C&C
entity-windows. Then report candidate window-level arbitration rules.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


cr = load('cr', 'annotation/ctu34_chain_roles.py')
c2 = load('c2', 'annotation/c2_persistence_rule.py')

ROOT = Path('data/external_public/iot23_c2_blind_20261204/extracted')
CAPS = [x.strip() for x in os.environ.get(
    'ONLY',
    'CTU-IoT-Malware-Capture-1-1,CTU-IoT-Malware-Capture-3-1,'
    'CTU-IoT-Malware-Capture-42-1,CTU-IoT-Malware-Capture-44-1,'
    'CTU-IoT-Malware-Capture-8-1').split(',') if x.strip()]


def window_features(flows):
    """Per (window, src): fanout, flow share of best pair, totals."""
    W = c2.W
    win = defaultdict(lambda: {'peers': set(), 'flows': 0,
                               'pair_flows': defaultdict(int)})
    for f in flows:
        w = int(f['ts'] // W)
        k = (w, f['src'])
        win[k]['peers'].add(f['dst'])
        win[k]['flows'] += 1
        win[k]['pair_flows'][(f['dst'], f['dport'])] += 1
    return win


def analyze(path):
    flows = cr.parse_detail(path)
    rows = c2.score_windows(flows)
    wf = window_features(flows)

    gt = {(int(f['ts'] // c2.W), f['src']) for f in flows
          if 'C&C' in (f['detail'] or '')}
    mal = {(int(f['ts'] // c2.W), f['src']) for f in flows
           if str(f['label']).lower().startswith('malicious')}

    peers_all = defaultdict(set)
    for f in flows:
        peers_all[f['src']].add(f['dst'])
    ent_peers = {s: len(p) for s, p in peers_all.items()}

    out = []
    for r in rows:
        k = (r['w'], r['src'])
        feat = wf.get(k, {'peers': set(), 'flows': 0, 'pair_flows': {}})
        pair = r['pair']
        pair_flows = 0
        if pair:
            pair_flows = feat['pair_flows'].get((pair[0], pair[1]), 0)
        out.append({
            'w': r['w'], 'src': r['src'], 'score': r['score'],
            'pair': None if not pair else f'{pair[0]}:{pair[1]}',
            'pair_wins': None if not pair else pair[2],
            'pair_flows_per_h': None if not pair else pair[3],
            'c2_gt': k in gt, 'mal': k in mal,
            'window_peers': len(feat['peers']),
            'window_flows': feat['flows'],
            'pair_share': round(pair_flows / max(feat['flows'], 1), 4),
            'capture_peers': ent_peers.get(r['src'], 0),
        })
    return {'flows': len(flows), 'rows': out}


def variants(report):
    """Compare suppression rules on the same scored rows."""
    rows = report['rows']
    res = {}
    rules = {
        'V0_entity_peers_ge_1000': lambda r: r['capture_peers'] < 1000,
        'V1_no_suppression': lambda r: True,
        'V2_window_peers_le_50': lambda r: r['window_peers'] <= 50,
        'V2_window_peers_le_100': lambda r: r['window_peers'] <= 100,
        'V3_pair_share_ge_0.2': lambda r: r['pair_share'] >= 0.2,
        'V4_persist_ge_5_and_peers_le_100': lambda r: (
            (r['pair_wins'] or 0) >= 5 and r['window_peers'] <= 100),
        'V5_persist_ge_3_and_share_ge_0.1': lambda r: (
            (r['pair_wins'] or 0) >= 3 and r['pair_share'] >= 0.1),
    }
    for name, keep in rules.items():
        pos = [r for r in rows if r['c2_gt'] and keep(r)]
        neg = [r for r in rows if not r['mal'] and keep(r)]
        mal = [r for r in rows if r['mal'] and keep(r)]
        for th in (0.5, 0.7, 0.9):
            rec = (sum(r['score'] >= th for r in pos) / len(pos)) if pos else None
            fpr = (sum(r['score'] >= th for r in neg) / len(neg)) if neg else None
            res.setdefault(name, {})[str(th)] = {
                'n_pos': len(pos), 'n_neg': len(neg), 'n_mal': len(mal),
                'recall': None if rec is None else round(rec, 4),
                'benign_alert': None if fpr is None else round(fpr, 5),
            }
    return res


def main():
    out = {}
    for name in CAPS:
        path = ROOT / name / 'conn.log.labeled'
        if not path.exists():
            continue
        rep = analyze(path)
        rep['variants'] = variants(rep)
        c2rows = [r for r in rep['rows'] if r['c2_gt']]
        rep['c2_window_table'] = c2rows
        out[name] = rep
        print(f'### {name} flows={rep["flows"]} c2_windows={len(c2rows)}',
              flush=True)
        for r in c2rows:
            print(json.dumps(r, ensure_ascii=False), flush=True)
        for v, block in rep['variants'].items():
            print(v, block['0.7'], flush=True)

    dst = Path('results/round502_c2_arbitration_diag')
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'diagnostic.json').write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', dst / 'diagnostic.json')


if __name__ == '__main__':
    main()
