"""Blind OT test: ECRS scanner on Data4Cyber S1 (never used before).

Data4Cyber S1 has a labeled nmap reconnaissance phase against a solar-power
PLC. The attacker IP is 192.168.1.20. Benign reference comes from the S0
benign baseline capture of the same testbed, so the calibration transfers
across captures but not across environments.

This tests the scanner rule on an OT/Modbus network, a fourth environment
after UWF, CTU and CICIDS.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
from scapy.all import IP, TCP, UDP, PcapReader

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _build_annotation_package import add_flow, new_stats

ROOT = Path('data/external_public/data4cyber_round307')
S0 = ROOT / 'extracted_S0/network_tap.pcapng'
S1 = ROOT / 'extracted_S1/network_tap.pcapng'
PHASES = ROOT / 'extracted_S1/attack-phases.json'
W = 300.0
FLOW_IDLE = 60.0
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']


def pcap_flows(path):
    """Aggregate packets into 5-tuple flows with a 60 s idle timeout."""
    live, out = {}, []
    with PcapReader(str(path)) as pr:
        for pkt in pr:
            if IP not in pkt:
                continue
            ip = pkt[IP]
            src, dst = ip.src, ip.dst
            if TCP in pkt:
                sport, dport, proto = pkt[TCP].sport, pkt[TCP].dport, 'tcp'
            elif UDP in pkt:
                sport, dport, proto = pkt[UDP].sport, pkt[UDP].dport, 'udp'
            else:
                continue
            ts = float(pkt.time)
            key = (src, sport, dst, dport, proto)
            st = live.get(key)
            if st is None or ts - st['last'] > FLOW_IDLE:
                if st is not None:
                    out.append(st['flow'])
                live[key] = {'last': ts, 'ob': 0.0, 'rb': 0.0,
                             'flow': {'ts': ts, 'src': src, 'sport': sport,
                                      'dst': dst, 'dport': dport,
                                      'proto': proto}}
                st = live[key]
            st['last'] = ts
            n = len(pkt)
            if (src, sport) == (key[0], key[1]):
                st['ob'] += n
            st['flow']['ob'] = st['ob']
            st['flow']['rb'] = st['rb']
    for st in live.values():
        out.append(st['flow'])
    out.sort(key=lambda f: f['ts'])
    return out


def entity_rows(flows):
    buckets = defaultdict(lambda: defaultdict(new_stats))
    for f in flows:
        add_flow(buckets[int(f['ts'] // W)], f)
    rows = {}
    for w, stats in buckets.items():
        for ip, s in stats.items():
            fo = max(s['flows_out'], 1)
            rows[(w, ip)] = {
                'ports_out': len(s['ports_out']),
                'peers_out': len(s['peers_out']),
                'peers_in': len(s['peers_in']),
                'in_ports': len(s['ports_in']),
                'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
                'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
                'repeat_max': max(s['repeat'].values(), default=0),
                'repeat_cv': 0.0,
                'dir_ratio': s['flows_in'] / fo,
                'bytes_out': s['bytes_out'],
                'bytes_per_flow': s['bytes_out'] / fo,
            }
    return rows


def main():
    print('parsing S0', flush=True)
    ben = entity_rows(pcap_flows(S0))
    ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
           for k in FEATS}
    print('S0 entity-windows', len(ben), flush=True)

    print('parsing S1', flush=True)
    test = entity_rows(pcap_flows(S1))
    print('S1 entity-windows', len(test), flush=True)

    phases = json.loads(PHASES.read_text(encoding='utf-8'))
    recon = [p for p in phases if p.get('type') == 'reconnaissance']
    def ts(s):
        return datetime.fromisoformat(s).timestamp()
    recon_w = {int(ts(p['start']) // W) + i
               for p in recon
               for i in range(int(ts(p['end']) // W) - int(ts(p['start']) // W) + 1)}
    attacker = '192.168.1.20'

    def score(r):
        p = {k: float(np.searchsorted(ref[k], r[k], side='left')) / len(ref[k])
             for k in FEATS}
        return max(p['ports_out'], p['peers_out'])

    rows = [{'w': w, 'ip': ip, 's': score(r)} for (w, ip), r in test.items()]
    att = [r for r in rows if r['ip'] == attacker and r['w'] in recon_w]
    att_all = [r for r in rows if r['ip'] == attacker]
    ben_s = [score(r) for r in ben.values()]
    oth = [r['s'] for r in rows if r['ip'] != attacker]

    top = sorted(rows, key=lambda r: -r['s'])[:5]
    rep = {
        'attacker': attacker, 'recon_windows': sorted(recon_w),
        'attacker_recon_values': [round(r['s'], 4) for r in att],
        'attacker_all_windows': len(att_all),
        'attacker_recon_recall@0.95': (round(float(np.mean(
            [r['s'] >= 0.95 for r in att])), 4) if att else None),
        'S0_benign_alert@0.95': round(float(np.mean(
            np.asarray(ben_s) >= 0.95)), 5),
        'S1_non_attacker_alert@0.95': round(float(np.mean(
            np.asarray(oth) >= 0.95)), 5),
        'top5_S1': [{'ip': r['ip'], 'w': r['w'], 'score': round(r['s'], 3)}
                    for r in top],
    }
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    out = Path('results/round489_data4cyber_blind')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(rep, indent=2), encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
