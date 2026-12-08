"""Any-role coverage of C&C entity-windows on IoT-23 captures.

C2-specific recall is low for short interactions, but the entity may still be
flagged by scanner or flooder. For each capture:
  * benign reference from benign-labelled flows,
  * scanner = max(pct ports, pct peers) + 0.03*pct flows,
  * flooder = 0.6*pct repeat + 0.4*pct bytes,
  * C2 = persistent-pair score (frozen rule),
  * any-role = max(scanner, flooder, c2) >= 0.95.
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
from _build_annotation_package import _min_cv, add_flow, new_stats

spec = importlib.util.spec_from_file_location(
    'cr', 'annotation/ctu34_chain_roles.py')
cr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cr)
spec = importlib.util.spec_from_file_location(
    'c2', 'annotation/c2_persistence_rule.py')
c2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c2)

ROOT = Path('data/external_public/iot23_c2_blind_20261204/extracted')
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow', 'flows_out']
DEFAULT = ['CTU-IoT-Malware-Capture-8-1', 'CTU-IoT-Malware-Capture-3-1',
           'CTU-IoT-Malware-Capture-1-1', 'CTU-IoT-Malware-Capture-42-1',
           'CTU-IoT-Malware-Capture-44-1']


def feat(s):
    fo = max(s['flows_out'], 1)
    bo = max(s['bytes_out'], 1)
    return {
        'ports_out': len(s['ports_out']), 'peers_out': len(s['peers_out']),
        'peers_in': len(s['peers_in']), 'in_ports': len(s['ports_in']),
        'ext_ratio': s['ext_bytes_out'] / bo,
        'resp_ratio': s['bytes_in'] / bo,
        'repeat_max': max(s['repeat'].values(), default=0),
        'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else 1.0,
        'dir_ratio': s['flows_in'] / fo, 'bytes_out': s['bytes_out'],
        'bytes_per_flow': s['bytes_out'] / fo, 'flows_out': s['flows_out'],
    }


def main():
    caps = (os.environ.get('ONLY', '') or ','.join(DEFAULT)).split(',')
    out = {'captures': []}
    for cap in caps:
        path = ROOT / cap / 'conn.log.labeled'
        if not path.exists():
            continue
        flows = cr.parse_detail(path)
        ben_b = defaultdict(lambda: defaultdict(new_stats))
        all_b = defaultdict(lambda: defaultdict(new_stats))
        gt = set()
        for f in flows:
            w = int(f['ts'] // c2.W)
            add_flow(all_b[w], f)
            if str(f['label']).lower().startswith('benign'):
                add_flow(ben_b[w], f)
            if 'C&C' in (f['detail'] or ''):
                gt.add((w, f['src']))
        ben = [feat(s) for w in ben_b for s in ben_b[w].values()]
        if not ben:
            continue
        ref = {k: np.sort(np.asarray([r[k] for r in ben])) for k in FEATS}
        rows = c2.score_windows(flows)
        c2_by = {(r['w'], r['src']): r['score'] for r in rows}
        hits = {'scanner': 0, 'flooder': 0, 'c2': 0, 'any': 0}
        for w, ip in gt:
            if ip not in all_b[w]:
                continue
            r = feat(all_b[w][ip])
            p = {k: float(np.searchsorted(ref[k], r[k], side='left'))
                 / len(ref[k]) for k in FEATS}
            scan = max(p['ports_out'], p['peers_out']) + 0.03 * p['flows_out']
            flood = 0.6 * p['repeat_max'] + 0.4 * p['bytes_out']
            c2s = float(c2_by.get((w, ip), 0.0))
            if scan >= 0.95:
                hits['scanner'] += 1
            if flood >= 0.95:
                hits['flooder'] += 1
            if c2s >= 0.95:
                hits['c2'] += 1
            if max(scan, flood, c2s) >= 0.95:
                hits['any'] += 1
        block = {'capture': cap, 'n_c2_windows': len(gt), **hits}
        block['any_role_recall'] = round(hits['any'] / max(len(gt), 1), 4)
        out['captures'].append(block)
        print(json.dumps(block), flush=True)
    dst = Path('results/round501_iot23_any_role')
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(json.dumps(out, indent=2),
                                      encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
