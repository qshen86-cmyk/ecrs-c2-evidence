"""Entity-level GT from dataset-native labels + supervised calibration.

Aggregates every IP (not the 374 sample) from CTU, CICIDS2017 and UWF 2024,
labels scanner/flooder/benign from dataset labels, trains a GBDT and reports
cross-dataset AUC / recall at 95% specificity.

No human labels are used.
"""
from __future__ import annotations

import csv
import io
import json
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import roc_auc_score, average_precision_score

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _build_annotation_package import _min_cv, add_flow, new_stats
from _tpt_net_round452 import is_external, parse_conn

ROOT = Path('data/external_public')
OUT = Path('annotation')


def feature_row(stats, dataset, source, ip):
    s = stats[ip]
    flows_out = max(s['flows_out'], 1)
    bpflow = s['bytes_out'] / flows_out
    ext_ratio = s['ext_bytes_out'] / max(s['bytes_out'], 1)
    resp = s['bytes_in'] / max(s['bytes_out'], 1)
    ports = s['ports']
    return {
        'dataset': dataset, 'source': source, 'ip': ip,
        'flows_out': s['flows_out'], 'flows_in': s['flows_in'],
        'peers_out': len(s['peers_out']), 'peers_in': len(s['peers_in']),
        'ports_out': len(s['ports_out']), 'in_ports': len(s['ports_in']),
        'bytes_out': s['bytes_out'], 'bytes_in': s['bytes_in'],
        'ext_bytes_out': s['ext_bytes_out'],
        'repeat_max': max(s['repeat'].values(), default=0),
        'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else '',
        'dir_ratio': s['flows_in'] / flows_out,
        'resp_ratio': resp, 'bytes_per_flow': bpflow, 'ext_ratio': ext_ratio,
        'has_445': 1 if (445 in ports or 139 in ports) else 0,
        'has_53': 1 if 53 in ports else 0,
        'has_80': 1 if (80 in ports or 443 in ports) else 0,
        'is_internal': 1 if _internal(ip) else 0,
    }


def _internal(ip):
    if not ip or ':' in ip:
        return False
    if ip.startswith(('10.', '192.168.', '127.')):
        return True
    if ip.startswith('172.'):
        try:
            return 16 <= int(ip.split('.')[1]) <= 31
        except ValueError:
            return False
    return False


def aggregate_ctu(rows):
    for path in sorted((ROOT / 'ctu_idseval6_round73/extracted_zeek/zeek').glob('*.conn-labeled.log')):
        stats = defaultdict(new_stats)
        scanner, benign = set(), set()
        for f in parse_conn(path):
            add_flow(stats, f)
            if f['label'] == 'Malicious' and 'portscan' in path.name:
                scanner.add(f['src'])
        if 'benign' in path.name:
            benign = set(stats)
        for ip, s in stats.items():
            if s['flows_out'] + s['flows_in'] == 0:
                continue
            label = 'scanner' if ip in scanner else ('benign' if ip in benign else '')
            if not label:
                continue
            r = feature_row(stats, 'CTU', path.stem, ip)
            r['label'] = label
            rows.append(r)


def aggregate_cicids(rows):
    z = zipfile.ZipFile(ROOT / 'cicids2017_cns2022_round105/CICIDS2017_improved.zip')
    for name in ('monday.csv', 'tuesday.csv', 'wednesday.csv',
                 'thursday.csv', 'friday.csv'):
        stats = defaultdict(new_stats)
        labels = defaultdict(set)
        with z.open(name) as raw:
            text = io.TextIOWrapper(raw, encoding='utf-8', errors='replace')
            reader = csv.reader(text)
            header = next(reader)
            idx = {h: i for i, h in enumerate(header)}
            for row in reader:
                try:
                    lab = row[idx['Label']].upper()
                    src = row[idx['Src IP']]
                    dst = row[idx['Dst IP']]
                    dport = int(float(row[idx['Dst Port']] or 0))
                    f = {'ts': 0, 'src': src, 'sport': 0, 'dst': dst,
                         'dport': dport, 'proto': row[idx['Protocol']],
                         'ob': float(row[idx['Total Length of Fwd Packet']] or 0),
                         'rb': float(row[idx['Total Length of Bwd Packet']] or 0)}
                except (ValueError, IndexError):
                    continue
                add_flow(stats, f)
                if lab == 'PORTSCAN':
                    labels[src].add('scanner')
                elif 'DDOS' in lab or lab.startswith('DOS'):
                    labels[src].add('flooder')
                elif 'BOTNET' in lab:
                    labels[src].add('infected')
                elif lab == 'BENIGN':
                    labels[src].add('benign')
                    labels[dst].add('benign')
        for ip, s in stats.items():
            if s['flows_out'] + s['flows_in'] == 0:
                continue
            labs = labels.get(ip, set())
            if 'scanner' in labs:
                label = 'scanner'
            elif 'flooder' in labs:
                label = 'flooder'
            elif 'infected' in labs:
                label = 'infected'
            elif labs == {'benign'}:
                label = 'benign'
            else:
                continue
            r = feature_row(stats, 'CICIDS', name, ip)
            r['label'] = label
            rows.append(r)


def aggregate_uwf(rows):
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek',
            'dest_port_zeek', 'proto', 'orig_bytes', 'resp_bytes', 'ts',
            'label_binary', 'label_technique']
    for path in sorted((ROOT / 'uwf_zeekdata24_round294').glob('*.parquet')):
        t = pq.read_table(path, columns=cols)
        data = {c: t.column(c).to_pylist() for c in cols}
        stats = defaultdict(new_stats)
        labels = defaultdict(set)
        all_benign = True
        for i in range(t.num_rows):
            b = str(data['label_binary'][i])
            if b == 'Duplicate':
                continue
            src, dst = data['src_ip_zeek'][i], data['dest_ip_zeek'][i]
            if not src or not dst:
                continue
            f = {'ts': float(data['ts'][i] or 0), 'src': src,
                 'sport': int(data['src_port_zeek'][i] or 0), 'dst': dst,
                 'dport': int(data['dest_port_zeek'][i] or 0),
                 'proto': str(data['proto'][i]),
                 'ob': float(data['orig_bytes'][i] or 0),
                 'rb': float(data['resp_bytes'][i] or 0)}
            add_flow(stats, f)
            tech = data['label_technique'][i]
            if b == 'True':
                all_benign = False
                if tech in ('T1595', 'T1046'):
                    labels[src].add('scanner')
                elif tech == 'T1048':
                    labels[src].add('exfil')
        if all_benign:
            for ip in stats:
                labels[ip].add('benign')
        for ip, s in stats.items():
            if s['flows_out'] + s['flows_in'] == 0:
                continue
            labs = labels.get(ip, set())
            if 'scanner' in labs:
                label = 'scanner'
            elif 'exfil' in labs:
                label = 'exfil'
            elif labs == {'benign'}:
                label = 'benign'
            else:
                continue
            r = feature_row(stats, 'UWF', path.stem[:20], ip)
            r['label'] = label
            rows.append(r)


NUM = ['flows_out', 'flows_in', 'peers_out', 'peers_in', 'ports_out',
       'in_ports', 'bytes_out', 'bytes_in', 'ext_bytes_out', 'repeat_max',
       'repeat_cv', 'dir_ratio', 'resp_ratio', 'bytes_per_flow',
       'ext_ratio', 'has_445', 'has_53', 'has_80', 'is_internal']


def matrix(rows, label):
    sub = [r for r in rows if r['label'] in (label, 'benign')]
    X, y = [], []
    for r in sub:
        X.append([float(r[k] if r[k] != '' else 0) for k in NUM])
        y.append(1 if r['label'] == label else 0)
    return np.asarray(X, dtype=float), np.asarray(y), sub


def eval_model(X, y, groups, tag):
    from sklearn.model_selection import StratifiedKFold
    aucs, recs = [], []
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=0)
    for tr, te in skf.split(X, y):
        if len(set(y[tr])) < 2 or len(set(y[te])) < 2:
            continue
        clf = GradientBoostingClassifier(random_state=0)
        clf.fit(X[tr], y[tr])
        p = clf.predict_proba(X[te])[:, 1]
        aucs.append(roc_auc_score(y[te], p))
        benign = p[y[te] == 0]
        thr = np.quantile(benign, 0.95) if len(benign) else 1
        recs.append(float(np.mean(p[y[te] == 1] >= thr)) if (y[te] == 1).any() else 0)
    print(tag, 'n', len(y), 'pos', int(y.sum()),
          'cv_auc', round(float(np.mean(aucs)), 3) if aucs else None,
          'cv_recall95', round(float(np.mean(recs)), 3) if recs else None,
          flush=True)


def main():
    rows = []
    print('aggregating CTU', flush=True)
    aggregate_ctu(rows)
    print('CTU rows', len(rows), flush=True)
    print('aggregating CICIDS', flush=True)
    aggregate_cicids(rows)
    print('CICIDS rows', len(rows), flush=True)
    print('aggregating UWF', flush=True)
    aggregate_uwf(rows)
    print('UWF rows', len(rows), flush=True)

    OUT.mkdir(exist_ok=True)
    keys = list(rows[0].keys())
    with (OUT / 'entity_gt_features.csv').open('w', encoding='utf-8', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print('label dist', Counter(r['label'] for r in rows), flush=True)

    for label in ('scanner', 'flooder', 'exfil'):
        X, y, sub = matrix(rows, label)
        if len(y) == 0:
            continue
        groups = [s['dataset'] + '|' + s['source'] for s in sub]
        eval_model(X, y, groups, label)

    # cross-dataset scanner: train CTU+CICIDS, test UWF and reverse
    for train_ds, test_ds in (('CTU+CICIDS', 'UWF'), ('UWF', 'CTU+CICIDS')):
        tr = [r for r in rows if r['label'] in ('scanner', 'benign')
              and ((r['dataset'] != 'UWF') if train_ds == 'CTU+CICIDS'
                   else (r['dataset'] == 'UWF'))]
        te = [r for r in rows if r['label'] in ('scanner', 'benign')
              and ((r['dataset'] == 'UWF') if test_ds == 'UWF'
                   else (r['dataset'] != 'UWF'))]
        if not tr or not te:
            continue
        def m(sub):
            X = np.asarray([[float(r[k] if r[k] != '' else 0) for k in NUM]
                            for r in sub], dtype=float)
            y = np.asarray([1 if r['label'] == 'scanner' else 0 for r in sub])
            return X, y
        Xtr, ytr = m(tr)
        Xte, yte = m(te)
        if len(set(ytr)) < 2 or len(set(yte)) < 2:
            print('cross', train_ds, '->', test_ds, 'single-class', flush=True)
            continue
        clf = GradientBoostingClassifier(random_state=0)
        clf.fit(Xtr, ytr)
        p = clf.predict_proba(Xte)[:, 1]
        auc = roc_auc_score(yte, p)
        benign = p[yte == 0]
        thr = np.quantile(benign, 0.95) if len(benign) else 1
        rec = float(np.mean(p[yte == 1] >= thr)) if (yte == 1).any() else 0
        print('cross', train_ds, '->', test_ds, 'auc', round(auc, 3),
              'recall95', round(rec, 3), flush=True)


if __name__ == '__main__':
    main()
