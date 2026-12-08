"""IoT-SFC: role recall and attack-chain order over 14 days.

Reads DuckDB tables aligned to the dataset's own attack window_id:
  * attacker windows -> scanner / flooder / c2 scores
  * background entity windows -> benign reference
  * attack_types -> window_id -> type_of_attack, start_ts

Frozen ECRS rules are evaluated per day; the first-detection order is compared
with the labelled window order over the roles both sides can express
(scanner, flooder, c2).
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
sys.path.insert(0, str(Path(__file__).resolve().parent))

from warmup_admissibility import admissibility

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
ORDER_ROLES = ('scanner', 'flooder', 'c2')
Q = {r: 0.95 for r in ORDER_ROLES}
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
        'c2': 0.4 * (1 - p['repeat_cv']) + 0.3 * p['repeat_max']
        + 0.3 * p['ext_ratio'],
    }


def main():
    ben = [feats(r, True) for r in pq.read_table(BEN).to_pylist()]
    ref = {k: np.sort(np.asarray([r[k] for r in ben])) for k in FEATS}
    print('benign entity windows', len(ben), flush=True)

    atk = pq.read_table(ATK).to_pylist()
    types = {r['wi']: r for r in pq.read_table(TYPES).to_pylist()}
    print('attacker windows', len(atk), 'typed windows', len(types),
          flush=True)

    by_day = defaultdict(list)
    for r in atk:
        meta = types.get(r['wi'])
        if not meta or not r.get('start_ts'):
            continue
        atypes = [a for a in (meta['atype'] or '').split(',') if a]
        roles = {ROLE[a] for a in atypes if a in ROLE}
        f = feats(r)
        by_day[datetime.utcfromtimestamp(
            r['start_ts']).strftime('%Y-%m-%d')].append({
                'wi': r['wi'], 't': r['start_ts'], 'gt': roles,
                'types': atypes, 'scores': score(f, ref)})

    ben_day = defaultdict(list)
    for r in pq.read_table(BEN).to_pylist():
        d = datetime.utcfromtimestamp((r['w'] or 0) * 300.0
                                      ).strftime('%Y-%m-%d')
        ben_day[d].append(score(feats(r, True), ref))

    # Pre-calibration guard on the background warmup. Scores are computed
    # against the warmup itself, so this is a self-consistency record.
    rep = {'n_benign': len(ben), 'n_attack_windows': len(atk), 'days': {},
           'warmup_guard': {
               role: admissibility([score(f, ref)[role] for f in ben],
                                   0.95, 0.05)
               for role in ORDER_ROLES}}
    for day, ws in sorted(by_day.items()):
        ws.sort(key=lambda x: x['t'])
        block = {'n_windows': len(ws), 'roles': {}}
        for role in ORDER_ROLES:
            pos = [x for x in ws if role in x['gt']]
            hit = sum(1 for x in pos if x['scores'][role] >= Q[role])
            block['roles'][role] = {
                'n_pos': len(pos),
                'recall': round(hit / len(pos), 4) if pos else None}
        first_gt, first_pred = {}, {}
        for x in ws:
            for role in x['gt']:
                if role in ORDER_ROLES:
                    first_gt.setdefault(role, x['wi'])
            for role in ORDER_ROLES:
                if x['scores'][role] >= Q[role]:
                    first_pred.setdefault(role, x['wi'])
        block['gt_order'] = sorted(first_gt, key=lambda r: first_gt[r])
        block['pred_order'] = sorted(first_pred, key=lambda r: first_pred[r])
        block['order_match'] = block['gt_order'] == block['pred_order']
        obs = [r for r in block['gt_order'] if r in first_pred]
        block['gt_order_observed'] = obs
        block['order_match_observed'] = (bool(first_pred)
                                         and obs == block['pred_order'])
        pair = [r for r in block['gt_order'] if r in ('scanner', 'flooder')]
        block['gt_pair_order'] = pair
        block['pred_pair_order'] = [r for r in block['pred_order']
                                    if r in ('scanner', 'flooder')]
        block['pair_order_match'] = (len(pair) < 2
                                     or block['pred_pair_order'] == pair)
        ben_d = ben_day.get(day, [])
        block['n_benign_rows'] = len(ben_d)
        block['benign_alert'] = {
            role: round(float(np.mean([b[role] >= Q[role] for b in ben_d])), 5)
            if ben_d else None for role in ORDER_ROLES}
        rep['days'][day] = block
        print(day, json.dumps(block, ensure_ascii=False), flush=True)

    out = Path('results/round493_iot_sfc_chain')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(rep, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
