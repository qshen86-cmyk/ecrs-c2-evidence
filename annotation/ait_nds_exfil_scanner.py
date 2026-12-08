"""AIT-NDS shaw: external blind test for exfil and scanner.

AIT-NDS (Zenodo 6610489, CC-BY-4.0) is a tstat netflow export of the AIT-LDS
v2.0 testbed. Each flow carries a dataset-native label, including
'data exfiltration' (DNSteal over DNS) and scan labels (dirb_scan, wpscan,
host_discover_local, online_cracking).

This script tests two frozen ECRS rules on this never-used dataset:
  * exfil   = 0.5*pct(bytes_out)+0.3*pct(bytes_per_flow)+0.2*(1-pct(resp_ratio))
  * scanner = max(pct(ports_out), pct(peers_out))
  * C2 v2   = persistent external low-payload pair (cross-window memory)
The benign reference is built only from flows with benign dataset labels.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _build_annotation_package import _min_cv, add_flow, new_stats

ROOT = Path('data/external_public/ait_nds_6610489/shaw')
W = 300.0
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']
EXFIL = {'data exfiltration'}
SCAN = {'dirb_scan', 'wpscan', 'host_discover_local'}
CRACK = {'online_cracking'}
BENIGN_UDP = {'benign DNS', 'NTP', 'NetBIOS', 'mDNS', 'mDNSv6', 'QUIC',
              'bootp', 'DHCP', 'SSDP', 'LLMNR'}
BENIGN_TCP = {'browsing/update', 'HTTPS', 'HTTP', '', 'other', 'SSH',
              'FTP', 'SMTP', 'IMAP', 'POP3', 'DNS'}


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def read_udp():
    p = ROOT / 'udp_complete.csv'
    flows = []
    with open(p, encoding='utf-8', errors='replace') as fh:
        fh.readline()
        for line in fh:
            v = line.rstrip('\n').split(',')
            if len(v) < 28:
                continue
            ts = num(v[2]) / 1000.0
            if not ts or not v[0] or not v[9]:
                continue
            flows.append({'ts': ts, 'src': v[0], 'sport': int(num(v[1])),
                          'dst': v[9], 'dport': int(num(v[10])), 'proto': 'udp',
                          'ob': num(v[4]), 'rb': num(v[13]),
                          'label': v[27]})
    flows.sort(key=lambda f: f['ts'])
    return flows


def read_tcp():
    p = ROOT / 'tcp_complete.csv'
    flows = []
    with open(p, encoding='utf-8', errors='replace') as fh:
        fh.readline()
        for line in fh:
            v = line.rstrip('\n').split(',')
            if len(v) < 138:
                continue
            ts = num(v[28]) / 1000.0
            if not ts or not v[0] or not v[14]:
                continue
            flows.append({'ts': ts, 'src': v[0], 'sport': int(num(v[1])),
                          'dst': v[14], 'dport': int(num(v[15])), 'proto': 'tcp',
                          'ob': num(v[8]), 'rb': num(v[22]),
                          'label': v[137]})
    flows.sort(key=lambda f: f['ts'])
    return flows


def row_of(s, fo):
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


def window(flows, keep):
    buckets = defaultdict(lambda: defaultdict(new_stats))
    for f in flows:
        if not keep(f['label']):
            continue
        add_flow(buckets[int(f['ts'] // W)], f)
    out = {}
    for w, stats in buckets.items():
        for ip, s in stats.items():
            out[(w, ip)] = row_of(s, max(s['flows_out'], 1))
    return out


def scores(r, ref):
    p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
         for k in FEATS}
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
    }


def main():
    rep = {'dataset': 'AIT-NDS shaw', 'window_s': W}
    for proto, reader, benign in (('udp', read_udp, BENIGN_UDP),
                                  ('tcp', read_tcp, BENIGN_TCP)):
        print('reading', proto, flush=True)
        flows = reader()
        print(proto, 'flows', len(flows), flush=True)
        ben = window(flows, lambda lab: lab in benign)
        ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
               for k in FEATS}
        allw = window(flows, lambda lab: True)
        gt_exfil, gt_scan, gt_crack = set(), set(), set()
        for f in flows:
            w = int(f['ts'] // W)
            if f['label'] in EXFIL:
                gt_exfil.add((w, f['src']))
            elif f['label'] in SCAN:
                gt_scan.add((w, f['src']))
            elif f['label'] in CRACK:
                gt_crack.add((w, f['src']))
        block = {'flows': len(flows), 'benign_ref_windows': len(ben),
                 'entity_windows': len(allw),
                 'n_exfil_windows': len(gt_exfil),
                 'n_scan_windows': len(gt_scan),
                 'n_crack_windows': len(gt_crack)}
        if proto == 'udp':
            pos = [allw[k] for k in gt_exfil if k in allw]
            neg = [allw[k] for k in allw if k not in gt_exfil]
            ps = [scores(r, ref)['exfil'] for r in pos]
            ns = [scores(r, ref)['exfil'] for r in neg]
            block['exfil'] = {
                str(q): {'recall': round(float(np.mean(np.asarray(ps) >= q)), 4),
                         'benign_alert': round(float(np.mean(
                             np.asarray(ns) >= q)), 5)}
                for q in (0.95, 0.99)}
            # C2 persistence on the top exfil pair
            spec = importlib.util.spec_from_file_location(
                'c2', 'annotation/c2_persistence_rule.py')
            c2 = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(c2)
            rows = c2.score_windows(flows)
            top = max(rows, key=lambda r: r['score'])
            pair = [f for f in flows if f['src'] == top['src']
                    and f['dst'] == top['pair'][0]
                    and f['dport'] == top['pair'][1]]
            ex = sum(1 for f in pair if f['label'] in EXFIL)
            block['c2_pair'] = {
                'score': top['score'], 'entity': top['src'],
                'pair': f"{top['pair'][0]}:{top['pair'][1]}",
                'pair_flows': len(pair),
                'exfil_fraction': round(ex / max(len(pair), 1), 4)}
        else:
            pos = [allw[k] for k in gt_scan if k in allw]
            neg = [allw[k] for k in allw if k not in gt_scan]
            ps = [scores(r, ref)['scanner'] for r in pos]
            ns = [scores(r, ref)['scanner'] for r in neg]
            block['scanner'] = {
                str(q): {'recall': round(float(np.mean(np.asarray(ps) >= q)), 4),
                         'benign_alert': round(float(np.mean(
                             np.asarray(ns) >= q)), 5)}
                for q in (0.95, 0.99)}
            cp = [allw[k] for k in gt_crack if k in allw]
            cn = [allw[k] for k in allw if k not in gt_crack and k not in gt_scan]
            cps = [scores(r, ref)['flooder'] for r in cp]
            cns = [scores(r, ref)['flooder'] for r in cn]
            block['crack_flooder'] = {
                str(q): {'recall': round(float(np.mean(np.asarray(cps) >= q)), 4),
                         'benign_alert': round(float(np.mean(
                             np.asarray(cns) >= q)), 5)}
                for q in (0.95, 0.99)}
        rep[proto] = block
        print(proto, json.dumps(block, ensure_ascii=False), flush=True)

    out = Path('results/round490_ait_nds_blind')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(json.dumps(rep, indent=2),
                                      encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
