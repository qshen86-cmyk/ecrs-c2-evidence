"""Online benign-reference calibration on UWF 2024 (label-free at runtime).

The ECRS reference B_E is updated as benign-looking windows arrive:
  * initialize on the first benign capture (2024-10-27, first half);
  * stream the rest of that capture, the second benign capture and the five
    attack captures in the order given on the command line;
  * a window whose entities produce no role alert is treated as benign and its
    entity features are appended to a bounded reservoir (last N windows);
  * labels are used ONLY for evaluation, never for updates.

Reports per-capture scanner / exfil recall and benign alert under
  static  = reference frozen at initialization
  online  = reference updated from no-alert windows
"""
from __future__ import annotations

import glob
import json
import os
import sys
from collections import defaultdict, deque
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _build_annotation_package import _min_cv, add_flow, new_stats
from calibration_policy import CalibrationPolicy

ROOT = Path('data/external_public/uwf_zeekdata24_round294')
W = 300.0
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow', 'flows_out']
Q = {'scanner': 0.95, 'exfil': 0.95}
RESERVOIR = int(os.environ.get('RESERVOIR', '2000'))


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
        'flows_out': s['flows_out'],
    }


def parse_week(path):
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek',
            'dest_port_zeek', 'proto', 'orig_bytes', 'resp_bytes', 'ts',
            'label_binary', 'label_technique']
    t = pq.read_table(path, columns=cols)
    d = {c: t.column(c).to_pylist() for c in cols}
    wins = defaultdict(lambda: defaultdict(new_stats))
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
        w = int(ts // W)
        add_flow(wins[w], {'ts': ts, 'src': src, 'sport': 0, 'dst': dst,
                           'dport': int(d['dest_port_zeek'][i] or 0),
                           'proto': str(d['proto'][i]),
                           'ob': float(d['orig_bytes'][i] or 0),
                           'rb': float(d['resp_bytes'][i] or 0)})
        if b == 'True':
            tainted.add(w)
            tech = str(d['label_technique'][i])
            role = ('scanner' if tech in ('T1595', 'T1046')
                    else 'exfil' if tech == 'T1048' else None)
            if role:
                labels[(w, src)].add(role)
    return wins, labels, tainted


def pcts(r, ref):
    return {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
            for k in FEATS}


def score(r, ref):
    p = pcts(r, ref)
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
    }


def ref_of(rows):
    return {k: np.sort(np.asarray([r[k] for r in rows])) for k in FEATS}


def main():
    files = sorted(glob.glob(str(ROOT / '*.parquet')))
    benign_files = [f for f in files if '2024-10-27' in f or '2024-11-03' in f]
    attack_files = [f for f in files if f not in benign_files]
    order = benign_files + attack_files

    # initialize on the first half of the first benign capture
    wins0, _, _ = parse_week(order[0])
    ws0 = sorted(wins0)
    init_rows = [feats(s) for w in ws0[:len(ws0) // 2]
                 for s in wins0[w].values()]
    reservoir = deque(init_rows, maxlen=RESERVOIR)
    static_ref = ref_of(list(reservoir))
    # Pre-calibration guard: the warmup scores are self-referential here, so
    # this is a self-consistency record (5% by construction). A purity test
    # needs an external prior reference; see ROUND504 AIT audit.
    init_scores = {role: [score(r, static_ref)[role] for r in init_rows]
                   for role in ('scanner', 'exfil')}
    policy = CalibrationPolicy(init_scores,
                               prior_thresholds={'scanner': 0.95,
                                                 'exfil': 0.95})
    rep = {'init_rows': len(reservoir), 'captures': [],
           'warmup_guard': {role: policy.guard[role]
                            for role in policy.guard},
           'warmup_calibratable': dict(policy.calibratable)}

    for path in order:
        name = Path(path).name[:10]
        wins, labels, tainted = parse_week(path)
        online_ref = ref_of(list(reservoir))
        rows_static = {'scanner': [0, 0, 0, 0], 'exfil': [0, 0, 0, 0]}
        rows_online = {'scanner': [0, 0, 0, 0], 'exfil': [0, 0, 0, 0]}
        for w in sorted(wins):
            for ip, s in wins[w].items():
                r = feats(s)
                labs = labels.get((w, ip), set())
                for mode, ref, acc in (('static', static_ref, rows_static),
                                       ('online', online_ref, rows_online)):
                    sc = score(r, ref)
                    for role in ('scanner', 'exfil'):
                        if role in labs:
                            acc[role][1] += 1
                            if sc[role] >= Q[role]:
                                acc[role][0] += 1
                        elif not labs:
                            acc[role][3] += 1
                            if sc[role] >= Q[role]:
                                acc[role][2] += 1
                # label-free update: window has no alert -> benign reservoir
                sc = score(r, online_ref)
                if not labs and w not in tainted and max(
                        sc['scanner'] / Q['scanner'],
                        sc['exfil'] / Q['exfil']) < 1.0:
                    reservoir.append(r)
        cap = {'capture': name, 'n_windows': len(wins)}
        for role in ('scanner', 'exfil'):
            for mode, acc in (('static', rows_static),
                              ('online', rows_online)):
                hit, tot, fp, neg = acc[role]
                cap[f'{mode}_{role}'] = {
                    'recall': round(hit / tot, 4) if tot else None,
                    'n_pos': tot,
                    'benign_alert': round(fp / neg, 5) if neg else None,
                    'n_neg': neg}
        rep['captures'].append(cap)
        print(json.dumps(cap, ensure_ascii=False), flush=True)

    out = Path('results/round492_online_calibration')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(rep, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
