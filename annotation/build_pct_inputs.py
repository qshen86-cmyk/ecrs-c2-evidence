"""Build LLM v3p inputs with percentiles against the local benign reference.

Reads annotation/entity_gt_windows.csv for benign references per dataset,
then emits JSONL rows with raw features plus pct_* features for:
    the 40-sample objective set and the 16-sample human set.
"""
from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from pathlib import Path

import numpy as np

WIN = Path('annotation/entity_gt_windows.csv')
SAMPLES = Path('annotation/samples.csv')
HUMAN = Path('annotation/labels_user.jsonl')
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']


def num(r, k):
    try:
        return float(r[k] if r[k] != '' else 0)
    except (TypeError, ValueError):
        return 0.0


def base_features(r):
    d = {k: num(r, k) for k in ('flows_out', 'flows_in', 'bytes_out',
                                'bytes_in', 'ext_bytes_out')}
    d = {k: num(r, k) if k in r else 0.0 for k in FEATS}
    bo = max(num(r, 'bytes_out'), 1.0)
    fo = max(num(r, 'flows_out'), 1.0)
    d['ext_ratio'] = num(r, 'ext_bytes_out') / bo
    d['resp_ratio'] = num(r, 'bytes_in') / bo
    d['bytes_per_flow'] = num(r, 'bytes_out') / fo
    d['dir_ratio'] = num(r, 'flows_in') / fo
    top = (r.get('top_ports') or '').split(';')
    d['has_445'] = 1.0 if any(p in ('445', '139') for p in top) else 0.0
    d['has_53'] = 1.0 if '53' in top else 0.0
    d['has_80'] = 1.0 if any(p in ('80', '443') for p in top) else 0.0
    ip = r.get('ip', '')
    try:
        internal = ip.startswith(('10.', '192.168.', '127.')) or (
            ip.startswith('172.') and 16 <= int(ip.split('.')[1]) <= 31)
    except (ValueError, IndexError):
        internal = False
    d['is_internal'] = 1.0 if internal else 0.0
    return d


def main():
    wrows = list(csv.DictReader(open(WIN, encoding='utf-8')))
    refs = {}
    for ds in {r['dataset'] for r in wrows}:
        ben = [base_features(r) for r in wrows
               if r['dataset'] == ds and r['label'] == 'benign']
        refs[ds] = {k: np.sort(np.asarray([b[k] for b in ben]))
                    for k in FEATS}
        print(ds, 'benign ref', len(ben))
    ds_map = {'CTU-IDSEVAL-6': 'CTU', 'CICIDS2017': 'CICIDS',
              'UWF-ZeekData24': 'UWF'}

    def pct(ds, k, v):
        a = refs[ds_map.get(ds, ds)][k]
        return round(float(np.searchsorted(a, v, side='left')) / len(a), 4)
    def add_pcts(ds, feats):
        for k in FEATS:
            feats['pct_' + k] = pct(ds, k, feats[k])
        return feats

    # 40 objective windows
    def pick(ds, label, n=10):
        c = [r for r in wrows if r['dataset'] == ds and r['label'] == label]
        random.Random(0).shuffle(c)
        return c[:n]
    sel = (pick('UWF', 'scanner') + pick('UWF', 'exfil')
           + pick('CICIDS', 'flooder') + pick('UWF', 'benign'))
    with open('annotation/llm_v3p_windows40.jsonl', 'w', encoding='utf-8') as fh:
        for r in sel:
            f = add_pcts(r['dataset'], base_features(r))
            fh.write(json.dumps({'id': r['ip'] + '|' + str(r['window']),
                                 'features': f,
                                 'true_label': r['label']}, ensure_ascii=False) + '\n')
    print('windows40', len(sel))

    # 16 human samples
    human = {json.loads(l)['sample_id']: json.loads(l)['role']
             for l in open(HUMAN, encoding='utf-8') if l.strip()}
    rows = [r for r in csv.DictReader(open(SAMPLES, encoding='utf-8'))
            if r['sample_id'] in human]
    with open('annotation/llm_v3p_human16.jsonl', 'w', encoding='utf-8') as fh:
        for r in rows:
            ds = r['sample_id'].split('|')[0]
            f = add_pcts(ds, base_features(r))
            fh.write(json.dumps({'id': r['sample_id'], 'features': f,
                                 'true_label': human[r['sample_id']]},
                                ensure_ascii=False) + '\n')
    print('human16', len(rows))


if __name__ == '__main__':
    main()
