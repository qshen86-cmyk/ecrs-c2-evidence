"""Continual threshold tracking with EWMA + drift detection (IoT-SFC).

Fixed q=0.95 drifts between 1.7% and 15.7% FPR across 14 days. This compares
causal schemes that use only past scores:

  fixed   : 0.95
  ewma    : thr_d = a*thr_{d-1} + (1-a)*q95(scores_{d-1})
  drift   : same, but a drops to 0.3 when the KS distance between consecutive
            daily score samples exceeds 0.2 (fast re-adaptation)
  oracle  : q95 of the current day's scores (not deployable)

Recall on attacker windows, benign alert on background entity rows.
"""
from __future__ import annotations

import json
import os
import sys
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path('data/external_public/iot_sfc_v8_round288')
ATK = ROOT / 'iot_sfc_attacker_windows.parquet'
BEN = ROOT / 'iot_sfc_background_entities.parquet'
TYPES = ROOT / 'iot_sfc_attack_types.parquet'
ROLE = {'scanning': 'scanner', 'HydraBruteForce': 'brute',
        'mqtt_brute_force': 'brute', 'HttpFlood': 'flooder',
        'synFlood': 'flooder', 'udpFlood': 'flooder',
        'slowloris': 'flooder', 'mqtt_dos': 'flooder',
        'botnetSim': 'flooder'}
ROLES = ('scanner', 'flooder')
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow', 'flows_out']
TARGET = 0.05


def feats(r):
    flows_out = r.get('flows_out') or 0
    flows_in = r.get('flows_in') or 0
    bytes_out = r.get('bytes_out') or 0.0
    bytes_in = r.get('bytes_in') or 0.0
    ext = r.get('ext_bytes_out') or 0.0
    fo = max(flows_out, 1)
    bo = max(bytes_out, 1.0)
    return {
        'ports_out': r.get('ports_out') or 0, 'peers_out': r.get('peers_out') or 0,
        'peers_in': r.get('peers_in') or 0, 'in_ports': r.get('in_ports') or 0,
        'ext_ratio': ext / bo, 'resp_ratio': bytes_in / bo,
        'repeat_max': r.get('repeat_max') or 0, 'repeat_cv': 1.0,
        'dir_ratio': flows_in / fo, 'bytes_out': bytes_out,
        'bytes_per_flow': bytes_out / fo,
        'flows_out': flows_out,
    }


PCT_MODE = os.environ.get('PCT_MODE', 'left')


def score(r, ref):
    if PCT_MODE == 'midrank':
        p = {k: float(np.searchsorted(ref[k], r[k], side='left')
                      + np.searchsorted(ref[k], r[k], side='right'))
             / (2.0 * len(ref[k])) for k in FEATS}
    elif PCT_MODE == 'tiebreak':
        p = {k: (np.searchsorted(ref[k], r[k], side='left') / len(ref[k])
                 + 1e-3 * (r[k] / (1.0 + abs(r[k])))) for k in FEATS}
    else:
        p = {k: float(np.searchsorted(ref[k], r[k], side='left'))
             / len(ref[k]) for k in FEATS}
    if PCT_MODE == 'composite':
        scanner = (0.8 * max(p['ports_out'], p['peers_out'])
                   + 0.2 * p['flows_out'])
    elif PCT_MODE == 'tie003':
        scanner = (max(p['ports_out'], p['peers_out'])
                   + 0.03 * p['flows_out'])
    else:
        scanner = max(p['ports_out'], p['peers_out'])
    return {'scanner': scanner,
            'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out']}


def ks(a, b):
    a = np.sort(a)
    b = np.sort(b)
    grid = np.sort(np.concatenate([a, b]))
    return float(np.max(np.abs(
        np.searchsorted(a, grid, side='right') / len(a)
        - np.searchsorted(b, grid, side='right') / len(b))))


def main():
    ben = pq.read_table(BEN).to_pylist()
    ref = {k: np.sort(np.asarray([feats(r)[k] for r in ben]))
           for k in FEATS}
    atk = pq.read_table(ATK).to_pylist()
    types = {r['wi']: r for r in pq.read_table(TYPES).to_pylist()}

    day_scores = defaultdict(list)
    day_benign = defaultdict(list)
    day_pos = defaultdict(list)
    for r in ben:
        d = datetime.utcfromtimestamp((r['w'] or 0) * 300.0
                                      ).strftime('%Y-%m-%d')
        sc = score(feats(r), ref)
        day_scores[d].append(sc)
        day_benign[d].append(sc)
    for r in atk:
        meta = types.get(r['wi'])
        if not meta or not r.get('start_ts'):
            continue
        d = datetime.utcfromtimestamp(r['start_ts']).strftime('%Y-%m-%d')
        roles = {ROLE[a] for a in (meta['atype'] or '').split(',') if a in ROLE}
        s = score(feats(r), ref)
        day_scores[d].append(s)
        day_pos[d].append({'gt': roles, 'scores': s})

    days = sorted(day_scores)
    rep = {'days': {}, 'summary': {}}
    for role in ROLES:
        thr = {'ewma': 0.95, 'drift': 0.95, 'prev': 0.95, 'roll3': 0.95}
        hist = []
        roll = deque(maxlen=3)
        prev_scores = None
        errs = {'fixed': [], 'ewma': [], 'drift': [], 'oracle': [],
                'prev': [], 'roll3': []}
        recalls = {k: [] for k in errs}
        prev = None
        for d in days:
            s = np.asarray([x[role] for x in day_scores[d]])
            q95 = float(np.quantile(s, 0.95)) if len(s) else 0.95
            ksd = ks(hist, s) if hist and len(hist) > 50 else 0.0
            a = 0.3 if ksd > 0.2 else 0.8
            thr['ewma'] = 0.5 * thr['ewma'] + 0.5 * (
                float(np.quantile(hist, 0.95)) if len(hist) > 100 else 0.95)
            thr['drift'] = a * thr['drift'] + (1 - a) * (
                float(np.quantile(hist, 0.95)) if len(hist) > 100 else 0.95)
            thr['prev'] = (float(np.quantile(prev_scores, 0.95))
                           if prev_scores is not None
                           and len(prev_scores) > 100 else 0.95)
            if roll:
                thr['roll3'] = float(np.quantile(
                    np.concatenate(list(roll)), 0.95))
            thresholds = {'fixed': 0.95, 'ewma': thr['ewma'],
                          'drift': thr['drift'], 'oracle': q95,
                          'prev': thr['prev'], 'roll3': thr['roll3']}
            b = np.asarray([x[role] for x in day_benign.get(d, [])])
            pos = [x for x in day_pos.get(d, []) if role in x['gt']]
            block = {'thr': {k: round(v, 4) for k, v in thresholds.items()},
                     'ks': round(ksd, 3), 'n_pos': len(pos),
                     'benign_alert': {}, 'recall': {}}
            for k, t in thresholds.items():
                # benign alert uses the day's benign rows only
                nb = len(s) - len(pos)
                block['benign_alert'][k] = round(float(np.mean(s >= t)), 4) \
                    if nb else None
                block['recall'][k] = (round(float(np.mean(
                    [x['scores'][role] >= t for x in pos])), 4)
                    if pos else None)
                if block['benign_alert'][k] is not None:
                    errs[k].append(abs(block['benign_alert'][k] - TARGET))
                if block['recall'][k] is not None:
                    recalls[k].append(block['recall'][k])
            rep['days'].setdefault(d, {})[role] = block
            hist.extend(s.tolist())
            roll.append(s)
            prev_scores = s
            prev = d
            print(d, role, json.dumps(block), flush=True)
        rep['summary'][role] = {
            'mean_abs_fpr_error': {k: round(float(np.mean(v)), 4)
                                   for k, v in errs.items() if v},
            'mean_recall': {k: round(float(np.mean(v)), 4)
                            for k, v in recalls.items() if v},
        }
        print('SUMMARY', role, rep['summary'][role], flush=True)

    out = Path(f'results/round495_ewma_drift_{PCT_MODE}')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(rep, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
