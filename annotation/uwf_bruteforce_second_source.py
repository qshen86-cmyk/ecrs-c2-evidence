"""Second-source test for the flooder rule: UWF T1110 (credential brute force).

The flooder formula was tuned on CICIDS DDoS (volumetric, high bytes). UWF has
T1110, a high-rate repeated request pattern to few targets with small payloads.
If the rule is really "high-rate repetition" it should fire; if it is really
"volumetric", T1110 recall will be low. Reporting either outcome bounds the
claim.

Also reports scanner T1595/T1046 and exfil T1048 on the same benign reference
so the three roles are compared under one calibration.
"""
from __future__ import annotations

import glob
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _build_annotation_package import _min_cv, add_flow, new_stats

ROOT = Path('data/external_public/uwf_zeekdata24_round294')
WINDOW = 300.0
MIN_FLOWS = 3
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']
ROLE_TECH = {'T1595': 'scanner', 'T1046': 'scanner', 'T1048': 'exfil',
             'T1110': 'flooder'}
GRID = [0.90, 0.95, 0.98, 0.99, 0.995]


def entity_row(s):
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


def scores(r, ref):
    p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
         for k in FEATS}
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
        'flooder_rate': p['repeat_max'],
        'flooder_rate_dom': 0.8 * p['repeat_max'] + 0.2 * p['bytes_out'],
        'flooder_vol': p['bytes_out'],
        'flooder_max': max(p['repeat_max'], p['bytes_out']),
        'flooder_gate75': p['bytes_out'] if p['repeat_max'] >= 0.75 else 0.0,
        'flooder_gate80': p['bytes_out'] if p['repeat_max'] >= 0.80 else 0.0,
        'flooder_gate50': p['bytes_out'] if p['repeat_max'] >= 0.50 else 0.0,
    }


def main():
    benign, positive = [], defaultdict(list)
    for path in sorted(glob.glob(str(ROOT / '*.parquet'))):
        cols = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek',
                'dest_port_zeek', 'proto', 'orig_bytes', 'resp_bytes', 'ts',
                'label_binary', 'label_technique']
        t = pq.read_table(path, columns=cols)
        d = {c: t.column(c).to_pylist() for c in cols}
        buckets = defaultdict(lambda: defaultdict(new_stats))
        labels = defaultdict(set)
        tainted = set()
        for i in range(t.num_rows):
            b = str(d['label_binary'][i])
            if b == 'Duplicate':
                continue
            src, dst = d['src_ip_zeek'][i], d['dest_ip_zeek'][i]
            if not src or not dst:
                continue
            ts = float(d['ts'][i] or 0)
            w = int(ts // WINDOW)
            f = {'ts': ts, 'src': src, 'sport': int(d['src_port_zeek'][i] or 0),
                 'dst': dst, 'dport': int(d['dest_port_zeek'][i] or 0),
                 'proto': str(d['proto'][i]),
                 'ob': float(d['orig_bytes'][i] or 0),
                 'rb': float(d['resp_bytes'][i] or 0)}
            add_flow(buckets[w], f)
            if b == 'True':
                tainted.add(w)
                role = ROLE_TECH.get(str(d['label_technique'][i]))
                if role:
                    labels[(w, src)].add(role)
        for w, stats in buckets.items():
            for ip, s in stats.items():
                if s['flows_out'] + s['flows_in'] < MIN_FLOWS:
                    continue
                row = entity_row(s)
                labs = labels.get((w, ip), set())
                # same exclusive priority as entity_gt_windows.flush: an
                # entity that scans and uploads in one window is a scanner.
                if 'scanner' in labs:
                    positive['scanner'].append(row)
                elif 'exfil' in labs:
                    positive['exfil'].append(row)
                elif 'flooder' in labs:
                    positive['flooder'].append(row)
                elif w not in tainted:
                    benign.append(row)
        print(Path(path).name, 'entities so far', len(benign), flush=True)

    ref = {k: np.sort(np.asarray([b[k] for b in benign])) for k in FEATS}
    print('benign entities', len(benign), flush=True)
    report = {'n_benign': len(benign), 'window_s': WINDOW,
              'positives': {}, 'roles': {}}
    ben_s = {r: [scores(b, ref)[r] for b in benign]
             for r in ('scanner', 'exfil', 'flooder')}
    for role in ('scanner', 'exfil', 'flooder'):
        pos = positive.get(role, [])
        pos_s = [scores(r, ref)[role] for r in pos]
        block = {'n_pos': len(pos),
                 'benign_q': {str(q): round(float(np.quantile(ben_s[role], q)), 4)
                              for q in (0.9, 0.99, 0.999, 1.0)},
                 'pos_q': ({str(q): round(float(np.quantile(pos_s, q)), 4)
                            for q in (0.1, 0.5, 0.9)} if pos_s else None),
                 'thresholds': {}}
        for q in GRID:
            block['thresholds'][str(q)] = {
                'benign_alert': round(float(np.mean(np.asarray(ben_s[role]) >= q)), 5),
                'recall': round(float(np.mean(np.asarray(pos_s) >= q)), 4)
                if pos_s else None,
            }
        report['roles'][role] = block
        print(role, json.dumps(block), flush=True)

    variants = {}
    pos_f = positive.get('flooder', [])
    for v in ('flooder', 'flooder_rate', 'flooder_rate_dom', 'flooder_vol',
              'flooder_max', 'flooder_gate75', 'flooder_gate80', 'flooder_gate50'):
        bs = [scores(b, ref)[v] for b in benign]
        ps = [scores(r, ref)[v] for r in pos_f]
        variants[v] = {}
        for q in GRID:
            variants[v][str(q)] = {
                'benign_alert': round(float(np.mean(np.asarray(bs) >= q)), 5),
                'recall': round(float(np.mean(np.asarray(ps) >= q)), 4)
                if ps else None,
            }
        print('variant', v, json.dumps(variants[v]), flush=True)
    report['flooder_variants'] = variants
    Path('annotation/uwf_bruteforce_second_source.json').write_text(
        json.dumps(report, indent=2), encoding='utf-8')
    print('wrote annotation/uwf_bruteforce_second_source.json')


if __name__ == '__main__':
    main()
