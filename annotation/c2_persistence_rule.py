"""C2/infected rule v2: persistent high-rate external pair.

The old infected score (low CV + repeat + ext percentile) failed on CTU-34:
C2 traffic is bursty (CV ~32), and ext_ratio ties cap the score below q=0.99.

v2 uses cross-window memory, which the old per-window score lacked:
  for each entity and each external (dst, dport) pair,
      wins  = number of windows the pair has been active so far
      rate  = flows to the pair / active windows
      score = min(wins/20, 1) * min(rate/10, 1)
  entity-window score = max over pairs active in the current window.
A pair must be active in the window itself, so the score reports current
C2 activity, not just historical exposure.

Validation:
  * CTU-IoT-Malware-34 det_label 'C&C' windows -> recall
  * CTU-IDSEVAL-6 benign capture -> benign entity-window alert rate
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _tpt_net_round452 import is_external, parse_conn

spec = importlib.util.spec_from_file_location(
    'cr', 'annotation/ctu34_chain_roles.py')
cr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cr)

CAP = Path('results/round122_target_materialization_audit_20261119_v3/raw/'
           'CTU-IoT-Malware-Capture-34-1/conn.log.labeled')
BEN = Path('data/external_public/ctu_idseval6_round73/extracted_zeek/zeek/'
           'ctu-idseval-6-benign-user-traffic-1.conn-labeled.log')
W = 300.0
GRID = [0.3, 0.5, 0.7, 0.9]


def score_windows(flows):
    """Causal per-window score for every entity active in each window."""
    mem = defaultdict(lambda: defaultdict(lambda: {'wins': set(), 'flows': 0,
                                                   'ob': 0.0, 'rb': 0.0}))
    wc = defaultdict(int)
    cur_pairs = defaultdict(set)
    rows = []
    cur_w, active = None, set()

    def flush(w):
        for src in active:
            best, best_pair = 0.0, None
            for (dst, dport) in cur_pairs.get(src, ()):
                if not is_external(dst):
                    continue
                if dst.startswith(('224.', '239.', '255.', 'ff')):
                    continue
                v = mem[src][(dst, dport)]
                wins = len(v['wins'])
                bpf = v['ob'] / max(v['flows'], 1)
                rpf = v['rb'] / max(v['flows'], 1)
                # control-like payload gate: video/CDN pairs have ~900 B/flow;
                # benign P2P/streams have high responses (rb/flow > 100), C2 stays lower.
                if bpf >= 200.0 or rpf >= 100.0:
                    continue
                hours = wins * W / 3600.0
                per_h = v['flows'] / hours if hours > 0 else 0.0
                rate = per_h / 120.0
                sc = (min(hours / (20 * 300 / 3600.0), 1.0)
                      * min(rate, 1.0))
                if sc > best:
                    best, best_pair = sc, (dst, dport, wins, round(per_h, 2))
            rows.append({'w': w, 'src': src, 'score': round(best, 4),
                         'pair': best_pair})

    for f in flows:
        w = int(f['ts'] // W)
        if cur_w is None:
            cur_w = w
        if w != cur_w:
            flush(cur_w)
            cur_w, active = w, set()
            cur_pairs.clear()
        active.add(f['src'])
        p = mem[f['src']][(f['dst'], f['dport'])]
        cur_pairs[f['src']].add((f['dst'], f['dport']))
        p['wins'].add(w)
        p['flows'] += 1
        p['ob'] += f['ob']
        p['rb'] += f['rb']
        wc[(w, f['src'], f['dst'], f['dport'])] += 1
    flush(cur_w)
    return rows


def main():
    out = Path('results/round488_c2_persistence')
    out.mkdir(parents=True, exist_ok=True)

    cap = cr.parse_detail(CAP)
    gt = defaultdict(set)
    for f in cap:
        if f['detail'] == 'C&C':
            gt[(int(f['ts'] // W), f['src'])].add('c2')
    pos_rows = score_windows(cap)
    pos = [r for r in pos_rows if 'c2' in gt.get((r['w'], r['src']), set())]
    neg = [r for r in pos_rows if not gt.get((r['w'], r['src']))]

    ben_rows = score_windows(parse_conn(BEN))
    ben_scores = [r['score'] for r in ben_rows]
    pos_scores = [r['score'] for r in pos]

    rep = {'rule': 'persistent external pair: min(hours/1.667,1)*min(flows_per_hour/120,1), bytes/flow<200, resp/flow<100',
           'window_s': W, 'ctu34': {'n_pos_windows': len(pos),
                                    'n_neg_windows': len(neg)},
           'idseval_benign': {'n_entity_windows': len(ben_rows)},
           'thresholds': {}}
    for th in GRID:
        rec = float(np.mean(np.asarray(pos_scores) >= th)) if pos_scores else None
        fpr = float(np.mean(np.asarray(ben_scores) >= th)) if ben_scores else None
        rep['thresholds'][str(th)] = {
            'recall': None if rec is None else round(rec, 4),
            'benign_alert': None if fpr is None else round(fpr, 5)}
        print(th, rep['thresholds'][str(th)], flush=True)
    best = rep['thresholds']['0.7']
    rep['selected'] = {'threshold': 0.7, **best}

    # Pair-level chain: top-scoring entity->external pair on the two IDSEVAL
    # malware captures, with flow purity from the per-flow labels.
    chains = []
    for name in ('malware-1', 'malware-2'):
        p = Path('data/external_public/ctu_idseval6_round73/extracted_zeek/'
                 f'zeek/ctu-idseval-6-malicious-{name}.conn-labeled.log')
        flows = cr.parse_detail(p)
        rows = score_windows(flows)
        top = max(rows, key=lambda r: r['score'])
        dst, dport = top['pair'][0], top['pair'][1]
        pf = [f for f in flows if f['src'] == top['src']
              and f['dst'] == dst and f['dport'] == dport]
        mal = sum(1 for f in pf if f['label'] == 'Malicious')
        chains.append({'capture': name, 'entity': top['src'],
                       'pair': f'{dst}:{dport}',
                       'entity_pair_score': top['score'],
                       'pair_flows': len(pf),
                       'pair_precision': round(mal / max(len(pf), 1), 4)})
        print('chain', chains[-1], flush=True)
    rep['pair_chains'] = chains
    (out / 'summary.json').write_text(
        json.dumps(rep, indent=2), encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
