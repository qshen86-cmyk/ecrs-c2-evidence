"""C2 external blind test on IoT-23 captures (C&C detailed labels).

Each capture's conn.log.labeled carries `detailed-label` values such as C&C,
C&C-Torii, DDoS, PartOfAHorizontalPortScan. The frozen C2 v2 rule
(persistent external low-payload pair) is evaluated per capture:
  recall  = C&C entity-windows with pair_score >= threshold
  benign  = entity-windows without any C&C label
Also reports the top-scoring entity->pair and its C&C flow share.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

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
THRESHOLDS = (0.5, 0.7, 0.9)
ONLY = {x.strip() for x in os.environ.get('ONLY', '').split(',') if x.strip()}


def main():
    out = {'captures': []}
    for cap_dir in sorted(p for p in ROOT.iterdir() if p.is_dir()):
        path = cap_dir / 'conn.log.labeled'
        if not path.exists():
            continue
        if ONLY and cap_dir.name not in ONLY:
            continue
        flows = cr.parse_detail(path)
        rows = c2.score_windows(flows)
        gt = {(int(f['ts'] // c2.W), f['src']) for f in flows
              if 'C&C' in (f['detail'] or '')}
        mal = {(int(f['ts'] // c2.W), f['src']) for f in flows
               if str(f['label']).lower().startswith('malicious')}
        peers = defaultdict(set)
        for f in flows:
            peers[f['src']].add(f['dst'])
        scanner_ent = {s for s, p in peers.items() if len(p) >= 1000}
        pos_all = [r for r in rows if (r['w'], r['src']) in gt]
        pos_supp = [r for r in pos_all if r['src'] in scanner_ent]
        pos = [r for r in pos_all if r['src'] not in scanner_ent]
        mal_rows = [r for r in rows if (r['w'], r['src']) in mal
                    and r['src'] not in scanner_ent]
        neg = [r for r in rows if (r['w'], r['src']) not in mal
               and r['src'] not in scanner_ent]
        top = max(rows, key=lambda r: r['score']) if rows else None
        block = {'capture': cap_dir.name, 'n_flows': len(flows),
                 'n_c2_windows': len(gt), 'n_mal_windows': len(mal),
                 'n_pos_rows': len(pos), 'n_pos_suppressed_as_scan': len(pos_supp),
                 'top_score': top['score'] if top else None,
                 'top_pair': (f"{top['pair'][0]}:{top['pair'][1]}"
                              if top and top['pair'] else None)}
        for th in THRESHOLDS:
            rec = (float(np.mean([r['score'] >= th for r in pos]))
                   if pos else None)
            fpr = (float(np.mean([r['score'] >= th for r in neg]))
                   if neg else None)
            mal_a = (float(np.mean([r['score'] >= th for r in mal_rows]))
                     if mal_rows else None)
            block[str(th)] = {
                'recall': None if rec is None else round(rec, 4),
                'benign_alert': None if fpr is None else round(fpr, 5),
                'malicious_alert': None if mal_a is None else round(mal_a, 5)}
        if top and top['pair']:
            dst, dport = top['pair'][0], top['pair'][1]
            pf = [f for f in flows if f['src'] == top['src']
                  and f['dst'] == dst and f['dport'] == dport]
            block['top_pair_flows'] = len(pf)
            block['top_pair_c2_fraction'] = round(
                sum(1 for f in pf if 'C&C' in (f['detail'] or ''))
                / max(len(pf), 1), 4)
        out['captures'].append(block)
        print(json.dumps(block, ensure_ascii=False), flush=True)

    dst = Path('results/round500_iot23_c2_blind')
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(json.dumps(out, indent=2),
                                      encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
