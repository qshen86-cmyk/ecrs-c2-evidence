"""Feature diagnostics for the brute-force positives.

The first rule family failed (0 recall on both UWF T1110 and AIT
online_cracking). This prints percentile-space quantiles for every feature so
the next rule is based on what actually separates the positives.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


br = load('br', 'annotation/bruteforce_role.py')
uwf = load('uwf', 'annotation/uwf_exfil_temporal_holdout.py')
ait = load('ait', 'annotation/ait_nds_exfil_scanner.py')


def pcts(rows, ref, keys):
    out = {k: [] for k in keys}
    for r in rows:
        for k in keys:
            out[k].append(float(np.searchsorted(ref[k], r[k], side='left'))
                          / len(ref[k]))
    return out


def main():
    rep = {}
    # UWF
    ben, pos = [], []
    import glob
    for p in sorted(glob.glob(str(uwf.ROOT / '*.parquet'))):
        b, q = uwf.week_entities(p)
        ben += b
        pos += q.get('flooder', [])
    ref = {k: np.sort(np.asarray([r[k] for r in ben])) for k in br.FEATS}
    keys = ['repeat_max', 'bytes_per_flow', 'bytes_out', 'peers_out',
            'ports_out', 'ext_ratio', 'dir_ratio']
    pb = pcts(pos, ref, keys)
    rep['uwf_T1110'] = {'n_pos': len(pos), 'quantiles': {
        k: {q: round(float(np.quantile(v, q)), 3)
            for q in (0.1, 0.5, 0.9, 0.99)} for k, v in pb.items()}}

    # AIT
    flows = ait.read_tcp()
    benw = ait.window(flows, lambda lab: lab in ait.BENIGN_TCP)
    allw = ait.window(flows, lambda lab: True)
    keyset = {(int(f['ts'] // ait.W), f['src']) for f in flows
              if f['label'] in ait.CRACK}
    pos2 = [allw[k] for k in keyset if k in allw]
    ref2 = {k: np.sort(np.asarray([r[k] for r in benw.values()]))
            for k in br.FEATS}
    p2 = pcts(pos2, ref2, keys)
    rep['ait_online_cracking'] = {'n_pos': len(pos2), 'quantiles': {
        k: {q: round(float(np.quantile(v, q)), 3)
            for q in (0.1, 0.5, 0.9, 0.99)} for k, v in p2.items()}}

    Path('results/round491_bruteforce_role/diagnose.json').write_text(
        json.dumps(rep, indent=2), encoding='utf-8')
    print(json.dumps(rep, indent=2))


if __name__ == '__main__':
    main()
