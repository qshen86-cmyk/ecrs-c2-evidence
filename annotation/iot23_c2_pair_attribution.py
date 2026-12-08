"""Pair-level attribution audit for the C2 v2 rule on IoT-23 (Round 502).

Round 500 counted an entity-window as a C2 hit when the window contained a
C&C-labelled flow and the entity's *best* pair score crossed the threshold.
That conflates two different questions:

  (a) did the entity-window alarm?          (window-level recall)
  (b) did the alarmed pair itself carry C&C? (pair-level attribution)

A scanner's best pair can alarm inside a window that happens to contain one
C&C flow, which inflates (a) without any real C2 attribution. This audit
reports both, with and without the entity-level scanner suppression.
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
CAPS = [x.strip() for x in os.environ.get(
    'ONLY',
    'CTU-IoT-Malware-Capture-1-1,CTU-IoT-Malware-Capture-3-1,'
    'CTU-IoT-Malware-Capture-42-1,CTU-IoT-Malware-Capture-44-1,'
    'CTU-IoT-Malware-Capture-8-1').split(',') if x.strip()]
TH = (0.5, 0.7, 0.9)


def c2_pair_set(flows, w):
    """Set of (src, dst, dport) that carry a C&C flow in window w."""
    return {(f['src'], f['dst'], f['dport']) for f in flows
            if int(f['ts'] // c2.W) == w and 'C&C' in (f['detail'] or '')}


def pair_attribution(rows, pair_c2, th):
    """For each alarmed row, did its selected pair carry a C&C flow?"""
    hits = []
    for r in rows:
        if r['score'] < th or not r['pair']:
            continue
        k = (r['w'], r['src'], r['pair'][0], r['pair'][1])
        hits.append(pair_c2[k] > 0)
    return hits


def main():
    out = {'captures': []}
    for name in CAPS:
        path = ROOT / name / 'conn.log.labeled'
        if not path.exists():
            continue
        flows = cr.parse_detail(path)
        rows = c2.score_windows(flows)

        gt_win = {(int(f['ts'] // c2.W), f['src']) for f in flows
                  if 'C&C' in (f['detail'] or '')}
        mal_win = {(int(f['ts'] // c2.W), f['src']) for f in flows
                   if str(f['label']).lower().startswith('malicious')}
        peers = defaultdict(set)
        for f in flows:
            peers[f['src']].add(f['dst'])
        scanner_ent = {s for s, p in peers.items() if len(p) >= 1000}

        # pair-level C&C share per (window, src, pair)
        pair_c2 = defaultdict(int)
        pair_tot = defaultdict(int)
        for f in flows:
            w = int(f['ts'] // c2.W)
            k = (w, f['src'], f['dst'], f['dport'])
            pair_tot[k] += 1
            if 'C&C' in (f['detail'] or ''):
                pair_c2[k] += 1

        block = {'capture': name, 'n_flows': len(flows),
                 'n_c2_windows': len(gt_win),
                 'model': {}}
        for mode, keep in (
                ('suppress_entity_ge1000', lambda r: r['src'] not in scanner_ent),
                ('no_suppression', lambda r: True)):
            pos = [r for r in rows if (r['w'], r['src']) in gt_win and keep(r)]
            neg = [r for r in rows if (r['w'], r['src']) not in mal_win and keep(r)]
            block['model'][mode] = {}
            for th in TH:
                # window-level recall (Round 500 definition)
                win_rec = (float(np.mean([r['score'] >= th for r in pos]))
                           if pos else None)
                # pair-level: alarmed AND selected pair carries a C&C flow
                pair_hits = pair_attribution(pos, pair_c2, th)
                pair_rec = (float(np.mean(pair_hits)) if pos else None)
                # attribution precision among alarmed positive windows
                alerted = [r for r in pos if r['score'] >= th and r['pair']]
                attrib = ([pair_c2[(r['w'], r['src'], r['pair'][0], r['pair'][1])] > 0
                           for r in alerted] if alerted else [])
                pair_prec = (float(np.mean(attrib)) if attrib else None)
                neg_alert = [r for r in neg if r['score'] >= th]
                block['model'][mode][str(th)] = {
                    'n_pos': len(pos), 'n_neg': len(neg),
                    'window_recall': None if win_rec is None else round(win_rec, 4),
                    'pair_recall': None if pair_rec is None else round(pair_rec, 4),
                    'alerted_pos_windows': len(alerted),
                    'pair_attribution_precision':
                        None if pair_prec is None else round(pair_prec, 4),
                    'benign_alert': (round(len(neg_alert) / len(neg), 5)
                                     if neg else None),
                }

        # detail: every C2 window's selected pair and its C&C share
        det = []
        for r in rows:
            if (r['w'], r['src']) not in gt_win:
                continue
            if not r['pair']:
                continue
            k = (r['w'], r['src'], r['pair'][0], r['pair'][1])
            det.append({'w': r['w'], 'src': r['src'], 'score': r['score'],
                        'pair': f'{r["pair"][0]}:{r["pair"][1]}',
                        'pair_c2_flows': pair_c2[k],
                        'pair_flows': pair_tot[k],
                        'pair_c2_share': round(pair_c2[k] / max(pair_tot[k], 1), 4),
                        'suppressed': r['src'] in scanner_ent})
        block['c2_window_pairs'] = det
        out['captures'].append(block)
        print(json.dumps({k: v for k, v in block.items()
                          if k != 'c2_window_pairs'}, ensure_ascii=False), flush=True)

    dst = Path('results/round502_c2_pair_attribution')
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(json.dumps(out, indent=2),
                                      encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
