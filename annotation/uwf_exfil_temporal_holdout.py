"""Temporal holdout for the exfil rule inside UWF 2024.

exfil (T1048) has only one environment. A cross-environment second source is
not available locally, so this measures the weaker property: leave-one-week-out
stability. For each capture-week with T1048 positives, the benign reference is
built from the other weeks, then recall/FPR are measured on the held-out week.

This is NOT cross-dataset validation; it only shows the rule is not tuned to a
single capture.
"""
from __future__ import annotations

import glob
import importlib.util
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _build_annotation_package import _min_cv, add_flow, new_stats

spec = importlib.util.spec_from_file_location(
    'uwf_ss', 'annotation/uwf_bruteforce_second_source.py')
uwf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uwf)
FEATS, entity_row, scores = uwf.FEATS, uwf.entity_row, uwf.scores

ROOT = Path('data/external_public/uwf_zeekdata24_round294')
GRID = [0.95, 0.99]
ROLE_TECH = {'T1595': 'scanner', 'T1046': 'scanner', 'T1048': 'exfil',
             'T1110': 'flooder'}


def week_entities(path):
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
        w = int(ts // 300.0)
        add_flow(buckets[w], {
            'ts': ts, 'src': src,
            'sport': int(d['src_port_zeek'][i] or 0), 'dst': dst,
            'dport': int(d['dest_port_zeek'][i] or 0),
            'proto': str(d['proto'][i]),
            'ob': float(d['orig_bytes'][i] or 0),
            'rb': float(d['resp_bytes'][i] or 0)})
        if b == 'True':
            tainted.add(w)
            role = ROLE_TECH.get(str(d['label_technique'][i]))
            if role:
                labels[(w, src)].add(role)
    ben, pos = [], defaultdict(list)
    for w, stats in buckets.items():
        for ip, s in stats.items():
            if s['flows_out'] + s['flows_in'] < 3:
                continue
            row = entity_row(s)
            labs = labels.get((w, ip), set())
            if 'scanner' in labs:
                pos['scanner'].append(row)
            elif 'exfil' in labs:
                pos['exfil'].append(row)
            elif 'flooder' in labs:
                pos['flooder'].append(row)
            elif w not in tainted:
                ben.append(row)
    return ben, pos


def main():
    files = sorted(glob.glob(str(ROOT / '*.parquet')))
    data = {}
    for p in files:
        ben, pos = week_entities(p)
        name = os.path.basename(p)[:10]
        data[name] = (ben, pos)
        print(name, 'ben', len(ben), 'exfil', len(pos.get('exfil', [])),
              flush=True)
    rows = []
    for name, (ben, pos) in data.items():
        if not pos.get('exfil'):
            continue
        ref_ben = [r for n, (b, _) in data.items() if n != name for r in b]
        ref = {k: np.sort(np.asarray([r[k] for r in ref_ben])) for k in FEATS}
        ben_s = [scores(r, ref)['exfil'] for r in ben]
        pos_s = [scores(r, ref)['exfil'] for r in pos['exfil']]
        row = {'week': name, 'n_benign': len(ben), 'n_exfil': len(pos_s)}
        for q in GRID:
            row[str(q)] = {
                'recall': round(float(np.mean(np.asarray(pos_s) >= q)), 4),
                'benign_alert': round(float(np.mean(
                    np.asarray(ben_s) >= q)), 5),
            }
        rows.append(row)
        print(json.dumps(row), flush=True)
    # FPR side: each benign week scored against the other weeks' benign ref.
    fpr_rows = []
    ben_weeks = [n for n, (b, p) in data.items() if b and not p.get('exfil')]
    for name in ben_weeks:
        ref_ben = [r for n, (b, _) in data.items() if n != name for r in b]
        if not ref_ben:
            continue
        ref = {k: np.sort(np.asarray([r[k] for r in ref_ben])) for k in FEATS}
        ben_s = [scores(r, ref)['exfil'] for r in data[name][0]]
        fpr_rows.append({'week': name, 'n_benign': len(ben_s), **{
            str(q): {'benign_alert': round(float(np.mean(
                np.asarray(ben_s) >= q)), 5)} for q in GRID}})
    out = {'note': 'leave-one-week-out inside UWF 2024, not cross-dataset',
           'weeks': rows, 'benign_weeks': fpr_rows}
    Path('annotation/uwf_exfil_temporal_holdout.json').write_text(
        json.dumps(out, indent=2))
    print('mean recall@0.99', round(float(np.mean(
        [r['0.99']['recall'] for r in rows])), 4))
    print('mean recall@0.95', round(float(np.mean(
        [r['0.95']['recall'] for r in rows])), 4))


if __name__ == '__main__':
    main()
