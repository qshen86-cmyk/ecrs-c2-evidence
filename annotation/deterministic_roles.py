"""Deterministic role rules v3 over the annotation features.

Evidence and decision are separated: this script applies explicit, versioned
thresholds to measurable features. It is prompt-independent and reproducible.

Usage:
    python annotation/deterministic_roles.py --output annotation/labels_rules_v3.jsonl
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / 'samples.csv'
RULE_VERSION = 'rules-v3-20261203'


def fnum(row, key):
    try:
        return float(row.get(key) or 0)
    except (TypeError, ValueError):
        return 0.0


def is_internal(ip):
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


def routable(ip):
    if not ip or ':' in ip:
        return False
    try:
        last = int(ip.split('.')[-1])
    except ValueError:
        return False
    if last in (0, 255):
        return False
    return not ip.startswith(('224.', '239.', '169.254.'))


def classify(row):
    flows_out = max(fnum(row, 'flows_out'), 1)
    bytes_out = fnum(row, 'bytes_out')
    bytes_in = fnum(row, 'bytes_in')
    ext = fnum(row, 'ext_bytes_out')
    peers_out = fnum(row, 'peers_out')
    peers_in = fnum(row, 'peers_in')
    ports_out = fnum(row, 'ports_out')
    in_ports = fnum(row, 'in_ports')
    repeat = fnum(row, 'repeat_max')
    cv = fnum(row, 'repeat_cv')
    dir_ratio = fnum(row, 'dir_ratio')
    resp_ratio = fnum(row, 'resp_ratio')
    ext_ratio = ext / max(bytes_out, 1)
    bpflow = bytes_out / flows_out
    top_ports = (row.get('top_ports') or '').split(';')
    has_445 = any(p in ('445', '139') for p in top_ports)

    ev = []
    # 1. victim: many inbound sources, few inbound ports, low response ratio
    if peers_in >= 5 and in_ports <= 3 and dir_ratio > 5 and resp_ratio < 0.5:
        ev += [f'peers_in={int(peers_in)}>=5', f'in_ports={int(in_ports)}<=3',
               f'dir_ratio={dir_ratio:.1f}>5', f'resp_ratio={resp_ratio:.2f}<0.5']
        return 'victim', 'high', ev
    # 2. scanner: many ports/peers, tiny payloads, little response
    if (ports_out >= 100 or peers_out >= 100) and bpflow < 200 and resp_ratio < 0.2:
        ev += [f'ports_out={int(ports_out)}', f'peers_out={int(peers_out)}',
               f'bytes_per_flow={bpflow:.0f}<200', f'resp_ratio={resp_ratio:.2f}<0.2']
        return 'scanner', 'high', ev
    # 3. lateral: SMB/RPC to multiple peers
    if has_445 and peers_out >= 5 and bytes_out >= 1e6:
        ev += ['top_ports contains 445/139', f'peers_out={int(peers_out)}>=5',
               f'bytes_out={bytes_out:.0f}>=1e6']
        return 'lateral', 'high', ev
    # 4. exfil: dominant external outbound, almost no response, few peers
    if ext_ratio >= 0.9 and resp_ratio < 0.1 and peers_out <= 2 and bytes_out >= 1e6:
        ev += [f'ext_ratio={ext_ratio:.2f}>=0.9', f'resp_ratio={resp_ratio:.2f}<0.1',
               f'peers_out={int(peers_out)}<=2', f'bytes_out={bytes_out:.0f}>=1e6']
        return 'exfil', 'high', ev
    # 5. flooder: high repetition, little response, large total
    if repeat >= 1000 and resp_ratio < 0.1 and peers_out <= 3 and bytes_out >= 1e6:
        ev += [f'repeat_max={int(repeat)}>=1000', f'resp_ratio={resp_ratio:.2f}<0.1',
               f'peers_out={int(peers_out)}<=3']
        return 'flooder', 'high', ev
    # 6. infected / c2: regular repetition to external, small payloads
    if cv != '' and cv >= 0 and cv < 0.5 and repeat >= 50 and ext_ratio >= 0.5 \
            and peers_out <= 20 and bpflow < 500:
        role = 'infected' if is_internal(row.get('ip', '')) else 'c2'
        ev += [f'repeat_cv={cv:.2f}<0.5', f'repeat_max={int(repeat)}>=50',
               f'ext_ratio={ext_ratio:.2f}>=0.5', f'bytes_per_flow={bpflow:.0f}<500']
        return role, 'medium', ev
    # 7. benign server / normal client
    if resp_ratio >= 0.5 or (ports_out <= 10 and peers_out <= 20):
        ev += [f'resp_ratio={resp_ratio:.2f}', f'ports_out={int(ports_out)}<=10',
               f'peers_out={int(peers_out)}<=20']
        return 'benign', 'medium', ev
    return 'unknown', 'low', ['no rule matched']


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', default=str(ROOT / 'labels_rules_v3.jsonl'))
    ap.add_argument('--routable-only', action='store_true')
    args = ap.parse_args()
    rows = list(csv.DictReader(open(SAMPLES, encoding='utf-8')))
    out = Path(args.output)
    n = 0
    with out.open('w', encoding='utf-8') as fh:
        for row in rows:
            if args.routable_only and not routable(row.get('ip', '')):
                continue
            role, conf, ev = classify(row)
            rec = {
                'sample_id': row['sample_id'], 'ip': row['ip'],
                'role': role, 'confidence': conf, 'evidence': ev,
                'rule_version': RULE_VERSION,
                'annotator': 'deterministic_rules',
            }
            fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
            n += 1
    digest = hashlib.sha256(out.read_bytes()).hexdigest()[:16]
    print('wrote', n, 'to', out, 'sha256', digest)
    from collections import Counter
    print(Counter(json.loads(l)['role'] for l in out.read_text(encoding='utf-8').splitlines()))
    print(Counter(json.loads(l)['confidence'] for l in out.read_text(encoding='utf-8').splitlines()))


if __name__ == '__main__':
    main()
