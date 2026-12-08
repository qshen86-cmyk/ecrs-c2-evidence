"""Windowed entity-level GT: one entity per (IP, 5-minute window).

Multiplying entities over time gives more scanner/exfil positives than
whole-capture aggregation. Labels come from dataset-native labels only.

Outputs annotation/entity_gt_windows.csv and balanced cross-dataset metrics.
"""
from __future__ import annotations

import csv
import io
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _build_annotation_package import _min_cv, add_flow, new_stats
from _tpt_net_round452 import parse_conn

ROOT = Path('data/external_public')
OUT = Path('annotation')
WINDOW = 300.0
MIN_FLOWS = 3


def features(stats, dataset, source, window, ip):
    s = stats[ip]
    fo = max(s['flows_out'], 1)
    ports = s['ports']
    return {
        'dataset': dataset, 'source': source, 'window': window, 'ip': ip,
        'flows_out': s['flows_out'], 'flows_in': s['flows_in'],
        'peers_out': len(s['peers_out']), 'peers_in': len(s['peers_in']),
        'ports_out': len(s['ports_out']), 'in_ports': len(s['ports_in']),
        'bytes_out': s['bytes_out'], 'bytes_in': s['bytes_in'],
        'ext_bytes_out': s['ext_bytes_out'],
        'repeat_max': max(s['repeat'].values(), default=0),
        'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else '',
        'dir_ratio': s['flows_in'] / fo,
        'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
        'bytes_per_flow': s['bytes_out'] / fo,
        'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
        'has_445': 1 if (445 in ports or 139 in ports) else 0,
        'has_53': 1 if 53 in ports else 0,
        'has_80': 1 if (80 in ports or 443 in ports) else 0,
        'is_internal': 0,
    }


def flush(stats, labels, dataset, source, window, rows, benign_default=False):
    for ip, s in stats.items():
        if s['flows_out'] + s['flows_in'] < MIN_FLOWS:
            continue
        labs = labels.get(ip, set())
        if 'scanner' in labs:
            label = 'scanner'
        elif 'exfil' in labs:
            label = 'exfil'
        elif 'flooder' in labs:
            label = 'flooder'
        elif benign_default and (not labs or labs == {'benign'}):
            label = 'benign'
        else:
            continue
        r = features(stats, dataset, source, window, ip)
        r['label'] = label
        rows.append(r)


def ctu(rows):
    for path in sorted((ROOT / 'ctu_idseval6_round73/extracted_zeek/zeek').glob('*.conn-labeled.log')):
        buckets = defaultdict(lambda: defaultdict(new_stats))
        labels = defaultdict(set)
        for f in parse_conn(path):
            w = int(f['ts'] // WINDOW)
            add_flow(buckets[w], f)
            if f['label'] == 'Malicious' and 'portscan' in path.name:
                labels[f['src']].add('scanner')
        benign_default = 'benign' in path.name
        if benign_default:
            for b in buckets.values():
                for ip in b:
                    labels[ip].add('benign')
        for w, stats in buckets.items():
            flush(stats, labels, 'CTU', path.stem, w, rows, benign_default)


def cicids(rows):
    z = zipfile.ZipFile(ROOT / 'cicids2017_cns2022_round105/CICIDS2017_improved.zip')
    for name in ('monday.csv', 'tuesday.csv', 'wednesday.csv',
                 'thursday.csv', 'friday.csv'):
        buckets = defaultdict(lambda: defaultdict(new_stats))
        labels = defaultdict(set)
        with z.open(name) as raw:
            text = io.TextIOWrapper(raw, encoding='utf-8', errors='replace')
            reader = csv.reader(text)
            header = next(reader)
            idx = {h: i for i, h in enumerate(header)}
            for row in reader:
                try:
                    ts = __import__('datetime').datetime.fromisoformat(
                        row[idx['Timestamp']]).timestamp()
                    lab = row[idx['Label']].upper()
                    src, dst = row[idx['Src IP']], row[idx['Dst IP']]
                    f = {'ts': ts, 'src': src, 'sport': 0, 'dst': dst,
                         'dport': int(float(row[idx['Dst Port']] or 0)),
                         'proto': row[idx['Protocol']],
                         'ob': float(row[idx['Total Length of Fwd Packet']] or 0),
                         'rb': float(row[idx['Total Length of Bwd Packet']] or 0)}
                except (ValueError, IndexError, KeyError):
                    continue
                w = int(ts // WINDOW)
                add_flow(buckets[w], f)
                if lab == 'PORTSCAN':
                    labels[(w, src)].add('scanner')
                elif 'DDOS' in lab or lab.startswith('DOS'):
                    labels[(w, src)].add('flooder')
                elif lab == 'BENIGN':
                    labels[(w, src)].add('benign')
                    labels[(w, dst)].add('benign')
        for w, stats in buckets.items():
            local = {ip: labels.get((w, ip), set()) for ip in stats}
            flush(stats, local, 'CICIDS', name, w, rows, True)


def uwf(rows):
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek', 'dest_port_zeek',
            'proto', 'orig_bytes', 'resp_bytes', 'ts', 'label_binary',
            'label_technique']
    for path in sorted((ROOT / 'uwf_zeekdata24_round294').glob('*.parquet')):
        t = pq.read_table(path, columns=cols)
        d = {c: t.column(c).to_pylist() for c in cols}
        buckets = defaultdict(lambda: defaultdict(new_stats))
        labels = defaultdict(set)
        all_benign = True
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
            tech = d['label_technique'][i]
            if b == 'True':
                all_benign = False
                if tech in ('T1595', 'T1046'):
                    labels[(w, src)].add('scanner')
                elif tech == 'T1048':
                    labels[(w, src)].add('exfil')
        for w, stats in buckets.items():
            local = {ip: labels.get((w, ip), set()) for ip in stats}
            flush(stats, local, 'UWF', path.stem[:20], w, rows, all_benign)


NUM = ['flows_out', 'flows_in', 'peers_out', 'peers_in', 'ports_out',
       'in_ports', 'bytes_out', 'bytes_in', 'ext_bytes_out', 'repeat_max',
       'repeat_cv', 'dir_ratio', 'resp_ratio', 'bytes_per_flow',
       'ext_ratio', 'has_445', 'has_53', 'has_80', 'is_internal']


def vec(r):
    return [float(r[k] if r[k] != '' else 0) for k in NUM]


def balanced(rows, label, ratio=10, seed=0):
    import random
    pos = [r for r in rows if r['label'] == label]
    neg = [r for r in rows if r['label'] == 'benign']
    random.Random(seed).shuffle(neg)
    return pos + neg[:max(len(pos) * ratio, 50)], len(pos), len(neg)


def main():
    rows = []
    print('CTU', flush=True); ctu(rows); print('rows', len(rows), flush=True)
    print('CICIDS', flush=True); cicids(rows); print('rows', len(rows), flush=True)
    print('UWF', flush=True); uwf(rows); print('rows', len(rows), flush=True)
    OUT.mkdir(exist_ok=True)
    with (OUT / 'entity_gt_windows.csv').open('w', encoding='utf-8', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print('labels', Counter(r['label'] for r in rows), flush=True)
    print('by ds', Counter((r['dataset'], r['label']) for r in rows
                           if r['label'] != 'benign'), flush=True)

    for label in ('scanner', 'flooder', 'exfil'):
        sub, npos, nneg = balanced(rows, label)
        if npos < 5:
            print(label, 'too few positives', npos, flush=True)
            continue
        X = np.asarray([vec(r) for r in sub])
        y = np.asarray([1 if r['label'] == label else 0 for r in sub])
        clf = GradientBoostingClassifier(random_state=0).fit(X, y)
        print(label, 'train pos', npos, 'neg', len(sub) - npos, flush=True)

    # cross-dataset scanner
    for train_ds, test_ds in (('CTU+CICIDS', 'UWF'), ('UWF', 'CTU+CICIDS')):
        tr = [r for r in rows if r['label'] in ('scanner', 'benign')
              and ((r['dataset'] != 'UWF') if train_ds == 'CTU+CICIDS'
                   else (r['dataset'] == 'UWF'))]
        te = [r for r in rows if r['label'] in ('scanner', 'benign')
              and ((r['dataset'] == 'UWF') if test_ds == 'UWF'
                   else (r['dataset'] != 'UWF'))]
        trb, npos, nneg = balanced(tr, 'scanner')
        Xtr = np.asarray([vec(r) for r in trb])
        ytr = np.asarray([1 if r['label'] == 'scanner' else 0 for r in trb])
        Xte = np.asarray([vec(r) for r in te])
        yte = np.asarray([1 if r['label'] == 'scanner' else 0 for r in te])
        if len(set(ytr)) < 2 or len(set(yte)) < 2:
            print('cross', train_ds, 'single class', flush=True); continue
        clf = GradientBoostingClassifier(random_state=0).fit(Xtr, ytr)
        p = clf.predict_proba(Xte)[:, 1]
        auc = roc_auc_score(yte, p)
        benign = p[yte == 0]
        thr = np.quantile(benign, 0.95) if len(benign) else 1
        rec = float(np.mean(p[yte == 1] >= thr)) if (yte == 1).any() else None
        print('cross', train_ds, '->', test_ds, 'train_pos', npos,
              'test_pos', int(yte.sum()), 'auc', round(auc, 3),
              'recall95', round(rec, 3) if rec is not None else None, flush=True)


if __name__ == '__main__':
    main()
