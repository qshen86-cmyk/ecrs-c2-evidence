"""Continual learning without pseudo-labels: adaptive score quantiles.

The naive reference update failed because "no alert -> benign" censors the
benign upper tail. A different continual mechanism avoids that: keep the
feature reference fixed, but set the alert threshold from the streaming score
distribution (all scores are observed, including alerts).

Compares, per day on IoT-SFC:
  fixed      : score >= 0.95
  expanding  : score >= 0.95-quantile of all previous days' scores
  daily      : score >= 0.95-quantile of the current day's scores (oracle-ish)
Recall on attacker windows, benign alert on background entity rows.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path('data/external_public/iot_sfc_v8_round288')
ATK = ROOT / 'iot_sfc_attacker_windows.parquet'
BEN = ROOT / 'iot_sfc_background_entities.parquet'
TYPES = ROOT / 'iot_sfc_attack_types.parquet'
ROLE = {
    'scanning': 'scanner',
    'HydraBruteForce': 'brute',
    'mqtt_brute_force': 'brute',
    'HttpFlood': 'flooder', 'synFlood': 'flooder', 'udpFlood': 'flooder',
    'slowloris': 'flooder', 'mqtt_dos': 'flooder',
    'botnetSim': 'c2',
}
ROLES = ('scanner', 'flooder')
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']


def feats(r, inbound=False):
    flows_out = r.get('flows_out') or 0
    flows_in = r.get('flows_in') or 0
    bytes_out = r.get('bytes_out') or 0.0
    bytes_in = r.get('bytes_in') or 0.0
    ext = r.get('ext_bytes_out') or 0.0
    fo = max(flows_out, 1)
    bo = max(bytes_out, 1.0)
    return {
        'ports_out': r.get('ports_out') or 0,
        'peers_out': r.get('peers_out') or 0,
        'peers_in': r.get('peers_in') or 0,
        'in_ports': r.get('in_ports') or 0,
        'ext_ratio': ext / bo,
        'resp_ratio': bytes_in / bo,
        'repeat_max': r.get('repeat_max') or 0,
        'repeat_cv': 1.0,
        'dir_ratio': flows_in / fo,
        'bytes_out': bytes_out,
        'bytes_per_flow': bytes_out / fo,
    }


def score(r, ref):
    p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
         for k in FEATS}
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
    }


def main():
    ben = pq.read_table(BEN).to_pylist()
    ref = {k: np.sort(np.asarray([feats(r)[k] for r in ben]))
           for k in FEATS}
    atk = pq.read_table(ATK).to_pylist()
    types = {r['wi']: r for r in pq.read_table(TYPES).to_pylist()}

    ben_day = defaultdict(list)
    for r in ben:
        d = datetime.utcfromtimestamp((r['w'] or 0) * 300.0
                                      ).strftime('%Y-%m-%d')
        ben_day[d].append(score(feats(r), ref))
    atk_day = defaultdict(list)
    for r in atk:
        meta = types.get(r['wi'])
        if not meta or not r.get('start_ts'):
            continue
        d = datetime.utcfromtimestamp(r['start_ts']).strftime('%Y-%m-%d')
        roles = {ROLE[a] for a in (meta['atype'] or '').split(',')
                 if a in ROLE}
        atk_day[d].append({'gt': roles, 'scores': score(feats(r), ref)})

    days = sorted(set(ben_day) | set(atk_day))
    hist = {r: [] for r in ROLES}
    rep = {'days': {}}
    for d in days:
        b = ben_day.get(d, [])
        a = atk_day.get(d, [])
        block = {}
        for role in ROLES:
            fixed = 0.95
            exp_thr = float(np.quantile(hist[role], 0.95)) if len(
                hist[role]) > 100 else fixed
            cur = [x[role] for x in b] + [x['scores'][role] for x in a]
            daily_thr = float(np.quantile(cur, 0.95)) if cur else fixed
            pos = [x for x in a if role in x['gt']]
            def rec(th):
                return (round(float(np.mean([x['scores'][role] >= th
                                             for x in pos])), 4)
                        if pos else None)
            def fpr(th):
                return (round(float(np.mean([x[role] >= th for x in b])), 5)
                        if b else None)
            block[role] = {
                'n_pos': len(pos),
                'fixed': {'thr': 0.95, 'recall': rec(0.95),
                          'benign_alert': fpr(0.95)},
                'expanding': {'thr': round(exp_thr, 4),
                              'recall': rec(exp_thr),
                              'benign_alert': fpr(exp_thr)},
                'daily': {'thr': round(daily_thr, 4),
                          'recall': rec(daily_thr),
                          'benign_alert': fpr(daily_thr)},
            }
            hist[role].extend([x['scores'][role] for x in a]
                              + [x[role] for x in b])
        rep['days'][d] = block
        print(d, json.dumps(block, ensure_ascii=False), flush=True)

    out = Path('results/round494_adaptive_threshold')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(rep, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
