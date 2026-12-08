"""Validate ECRS roles and the attack-chain phase order on CTU-IoT-Malware-34.

Capture 34 is a Mirai-like run with dataset-native detailed labels:
    C&C (6706), PartOfAHorizontalPortScan (122), DDoS (14394)
on one internal host, in the order C&C -> scan -> DDoS.

This is the first capture in the project that carries both a multi-phase
attack chain and per-flow role labels, so it can test:
  * scanner / flooder / infected / c2 role recall at a fixed benign budget;
  * whether the predicted role timeline recovers the labeled phase order.

Benign reference: CTU-IDSEVAL-6 benign capture, 5-min entity windows.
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
from _build_annotation_package import add_flow, new_stats
from _tpt_net_round452 import parse_conn

spec = importlib.util.spec_from_file_location(
    'dc', '_tpt_net_round485_dual_chain.py')
dc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dc)

CAP = Path('results/round122_target_materialization_audit_20261119_v3/raw/'
           'CTU-IoT-Malware-Capture-34-1/conn.log.labeled')
BEN = Path('data/external_public/ctu_idseval6_round73/extracted_zeek/zeek/'
           'ctu-idseval-6-benign-user-traffic-1.conn-labeled.log')
W = float(os.environ.get('W_SEC', '300'))
Q = {'scanner': 0.95, 'exfil': 0.99, 'flooder': 0.95, 'victim': 0.99,
     'infected': 0.99, 'c2': 0.99}


def fnum(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def parse_detail(path):
    fields, rows = None, []
    for line in open(path, encoding='utf-8', errors='replace'):
        if line.startswith('#fields'):
            fields = line.rstrip('\n').split('\t')[1:]
            continue
        if line.startswith('#') or not fields:
            continue
        v = line.rstrip('\n').split('\t')
        if len(v) != len(fields):
            continue
        rec = dict(zip(fields, v))
        src, dst = rec.get('id.orig_h', ''), rec.get('id.resp_h', '')
        ts = fnum(rec.get('ts'))
        if not ts:
            continue
        if not src or not dst:
            continue
        label = rec.get('label', '').strip()
        if not label:
            tail = v[-1].split()
            label = tail[1] if len(tail) >= 2 else ''
        det = rec.get('det_label', '').strip()
        if not det:
            tail = v[-1].split()
            det = tail[2] if len(tail) >= 3 else ''
        rows.append({
            'ts': ts, 'src': src, 'sport': int(fnum(rec.get('id.orig_p'))),
            'dst': dst, 'dport': int(fnum(rec.get('id.resp_p'))),
            'proto': rec.get('proto', ''), 'service': rec.get('service', ''),
            'duration': 0.0,
            'ob': fnum(rec.get('orig_bytes')),
            'rb': fnum(rec.get('resp_bytes')),
            'label': label, 'detail': det,
        })
    rows.sort(key=lambda r: r['ts'])
    return rows


def window_aggs(flows):
    buckets = defaultdict(list)
    for f in flows:
        buckets[int(f['ts'] // W)].append(f)
    out = {}
    for w, fs in buckets.items():
        out[w] = dc.aggregate(fs)
    return out


def role_of(detail):
    if detail == 'PartOfAHorizontalPortScan':
        return 'scanner'
    if detail == 'DDoS':
        return 'flooder'
    if detail == 'C&C':
        return 'infected'
    return None


def main():
    ben_flows = parse_conn(BEN)
    ben_aggs = window_aggs(ben_flows)
    ben_rows = {(w, ip): r for w, aggs in ben_aggs.items()
                for ip, r in aggs.items()}
    ref = dc.Ref(ben_rows)
    print('benign reference IPs', len(ben_rows), flush=True)

    flows = parse_detail(CAP)
    aggs = window_aggs(flows)

    # GT role sets per (window, ip)
    gt = defaultdict(set)
    for f in flows:
        r = role_of(f['detail'])
        if not r:
            continue
        gt[(int(f['ts'] // W), f['src'])].add(r)
        if r == 'infected':
            gt[(int(f['ts'] // W), f['dst'])].add('c2')

    # Score every entity-window with the frozen ECRS formulas.
    rows = []
    for w, per_ip in aggs.items():
        for ip, agg in per_ip.items():
            sc = dc.ecrs_scores(agg, ref)
            # c2 is the external peer in our taxonomy
            external = not (ip.startswith('10.') or ip.startswith('192.168.')
                            or ip.startswith('127.') or ip.startswith('172.'))
            sc['c2'] = sc['infected'] if external else 0.0
            labs = gt.get((w, ip), set())
            rows.append({'w': w, 'ip': ip, 'scores': sc, 'gt': labs})
    print('entity-windows', len(rows), flush=True)

    report = {'n_entity_windows': len(rows), 'roles': {}}
    for role in ('scanner', 'flooder', 'infected', 'c2'):
        pos = [r for r in rows if role in r['gt']]
        ben = [r for r in rows if not r['gt']]
        q = Q.get('flooder' if role == 'flooder' else
                  'infected' if role in ('infected', 'c2') else role, 0.99)
        rec = (round(float(np.mean([r['scores'][role] >= q for r in pos])), 4)
               if pos else None)
        fpr = (round(float(np.mean([r['scores'][role] >= q for r in ben])), 5)
               if ben else None)
        report['roles'][role] = {
            'q': q, 'n_pos_windows': len(pos), 'recall': rec,
            'n_benign_windows': len(ben), 'benign_alert': fpr,
        }
        print(role, report['roles'][role], flush=True)

    # Predicted role timeline for the attacking host, compared with GT phases.
    host = max({r['ip'] for r in rows if r['gt']},
               key=lambda ip: sum(1 for r in rows if r['ip'] == ip and r['gt']))
    tl = sorted([r for r in rows if r['ip'] == host], key=lambda r: r['w'])
    gt_phase, pred_phase = {}, {}
    for r in tl:
        for role in r['gt']:
            gt_phase.setdefault(role, []).append(r['w'])
        for role in ('scanner', 'flooder', 'infected', 'c2'):
            if r['scores'][role] >= Q.get(role, 0.99):
                pred_phase.setdefault(role, []).append(r['w'])
    def span(d):
        return {k: {'first': min(v), 'last': max(v), 'n': len(v)}
                for k, v in d.items()}
    host_ben = [r for r in tl if not r['gt']]
    report['host'] = host
    report['host_benign_windows'] = len(host_ben)
    report['host_alert'] = {
        role: round(float(np.mean([r['scores'][role] >= Q.get(role, 0.99)
                                   for r in host_ben])), 4)
        for role in ('scanner', 'flooder', 'infected', 'c2')}
    report['gt_phase_windows'] = span(gt_phase)
    report['pred_phase_windows'] = span(pred_phase)
    print('host', host, json.dumps(
        {'gt': report['gt_phase_windows'],
         'pred': report['pred_phase_windows']}, ensure_ascii=False), flush=True)

    out = Path(f'results/round487_ctu34_chain_roles_w{int(W)}')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
