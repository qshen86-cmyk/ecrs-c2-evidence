"""Brute-force role: a dedicated rule for credential guessing.

Two independent positives:
  * UWF 2024 T1110  (4,868 entity-windows)
  * AIT-NDS shaw `online_cracking` (20 windows)

The role must be separable from scanner (few ports/peers), flooder (small
payload, not bulk volume) and benign background. Candidate evidence is the
conjunction of high repetition, low bytes per flow and low fan-out.

Variants are compared by recall at q=0.95/0.99 and benign entity-window alert.
This is an exploratory design on the two labelled sources; thresholds are then
frozen for the dual-channel.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _build_annotation_package import _min_cv, add_flow, new_stats

FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']


def feats(s):
    fo = max(s['flows_out'], 1)
    return {
        'ports_out': len(s['ports_out']), 'peers_out': len(s['peers_out']),
        'peers_in': len(s['peers_in']), 'in_ports': len(s['ports_in']),
        'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
        'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
        'repeat_max': max(s['repeat'].values(), default=0),
        'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else 1.0,
        'dir_ratio': s['flows_in'] / fo,
        'bytes_out': s['bytes_out'], 'bytes_per_flow': s['bytes_out'] / fo,
    }


def pct_scores(r, ref):
    p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
         for k in FEATS}
    return {
        'brute_v1': 0.5 * p['repeat_max'] + 0.3 * (1 - p['bytes_per_flow'])
        + 0.2 * (1 - p['peers_out']),
        'brute_v2': min(p['repeat_max'], 1 - p['bytes_per_flow']),
        'brute_v3': p['repeat_max'] * (1 - p['bytes_per_flow']),
        'brute_v4': p['repeat_max'] * (1 - p['peers_out']),
        'scanner': max(p['ports_out'], p['peers_out']),
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
    }


def uwf_data():
    spec = importlib.util.spec_from_file_location(
        'uwf', 'annotation/uwf_exfil_temporal_holdout.py')
    uwf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(uwf)
    ben, pos = [], []
    import glob
    for p in sorted(glob.glob(str(uwf.ROOT / '*.parquet'))):
        b, q = uwf.week_entities(p)
        ben += b
        pos += q.get('flooder', [])
    return ben, pos


def ait_data():
    spec = importlib.util.spec_from_file_location(
        'ait', 'annotation/ait_nds_exfil_scanner.py')
    ait = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ait)
    flows = ait.read_tcp()
    ben = ait.window(flows, lambda lab: lab in ait.BENIGN_TCP)
    allw = ait.window(flows, lambda lab: True)
    pos = [allw[k] for k in {(int(f['ts'] // ait.W), f['src']) for f in flows
                             if f['label'] in ait.CRACK} if k in allw]
    return list(ben.values()), pos


def evaluate(name, ben, pos):
    ref = {k: np.sort(np.asarray([r[k] for r in ben])) for k in FEATS}
    ben_s = {v: [] for v in ('brute_v1', 'brute_v2', 'brute_v3', 'brute_v4',
                             'scanner', 'flooder')}
    for r in ben:
        for k, v in pct_scores(r, ref).items():
            ben_s[k].append(v)
    pos_s = {v: [] for v in ben_s}
    for r in pos:
        for k, v in pct_scores(r, ref).items():
            pos_s[k].append(v)
    out = {'n_benign': len(ben), 'n_pos': len(pos), 'variants': {}}
    for k in ben_s:
        b = np.asarray(ben_s[k]); q = np.asarray(pos_s[k])
        out['variants'][k] = {
            str(t): {'recall': round(float((q >= t).mean()), 3),
                     'benign_alert': round(float((b >= t).mean()), 4)}
            for t in (0.95, 0.99)}
    print(name, json.dumps(out, ensure_ascii=False), flush=True)
    return out


def main():
    rep = {}
    ben, pos = uwf_data()
    rep['uwf_T1110'] = evaluate('UWF T1110', ben, pos)
    ben2, pos2 = ait_data()
    rep['ait_online_cracking'] = evaluate('AIT online_cracking', ben2, pos2)
    out = Path('results/round491_bruteforce_role')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(rep, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
