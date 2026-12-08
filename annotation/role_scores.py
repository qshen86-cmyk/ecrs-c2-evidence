"""Continuous role scores (score-v1) over annotation features.

Each role gets a [0,1] score built from saturating feature terms. The output
keeps every score, the argmax role and the margin; hard labels are only a view.
This avoids prompt/threshold sensitivity: scores are reproducible and can be
evaluated by ranking.

Usage:
    python annotation/role_scores.py --output annotation/role_scores_v1.jsonl
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / 'samples.csv'
SCORE_VERSION = 'score-v1-20261203'

ROLES = ['scanner', 'victim', 'exfil', 'lateral', 'flooder',
         'infected', 'c2', 'benign']


def fnum(row, key):
    try:
        return float(row.get(key) or 0)
    except (TypeError, ValueError):
        return 0.0


def cap(x, hi):
    return max(0.0, min(1.0, x / hi if hi else 0.0))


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


def scores_for(row):
    flows_out = max(fnum(row, 'flows_out'), 1)
    bytes_out = fnum(row, 'bytes_out')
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
    has_445 = 1.0 if any(p in ('445', '139') for p in top_ports) else 0.0
    internal = 1.0 if is_internal(row.get('ip', '')) else 0.0

    scanner = (0.40 * max(cap(ports_out, 200), cap(peers_out, 200))
               + 0.25 * (1 - cap(bpflow, 500))
               + 0.20 * (1 - cap(resp_ratio, 0.5))
               + 0.15 * cap(repeat, 200))
    victim = (0.35 * cap(peers_in, 20)
              + 0.25 * (1 - cap(in_ports, 10))
              + 0.20 * cap(dir_ratio, 10)
              + 0.20 * (1 - cap(resp_ratio, 1.0)))
    exfil = (0.40 * cap(ext_ratio, 1.0)
             + 0.30 * (1 - cap(resp_ratio, 0.5))
             + 0.20 * (1 - cap(peers_out, 10))
             + 0.10 * cap(bytes_out, 1e7))
    lateral = (0.40 * has_445
               + 0.30 * cap(peers_out, 20)
               + 0.20 * cap(bytes_out, 1e7)
               + 0.10 * (1 - cap(resp_ratio, 1.0)))
    flooder = (0.40 * cap(repeat, 5000)
               + 0.30 * (1 - cap(resp_ratio, 0.5))
               + 0.20 * (1 - cap(peers_out, 5))
               + 0.10 * cap(bytes_out, 1e7))
    infected = (0.40 * (1 - cap(cv, 1.0))
                + 0.30 * cap(repeat, 200)
                + 0.20 * cap(ext_ratio, 1.0)
                + 0.10 * internal)
    c2 = (0.40 * (1 - cap(cv, 1.0))
          + 0.30 * cap(repeat, 200)
          + 0.20 * cap(ext_ratio, 1.0)
          + 0.10 * (1 - internal))
    benign = (0.40 * cap(resp_ratio, 1.0)
              + 0.25 * (1 - cap(ports_out, 20))
              + 0.20 * (1 - cap(peers_out, 50))
              + 0.15 * (1 - cap(repeat, 100)))
    return {
        'scanner': scanner, 'victim': victim, 'exfil': exfil,
        'lateral': lateral, 'flooder': flooder, 'infected': infected,
        'c2': c2, 'benign': benign,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', default=str(ROOT / 'role_scores_v1.jsonl'))
    ap.add_argument('--routable-only', action='store_true')
    ap.add_argument('--min-score', type=float, default=0.55)
    ap.add_argument('--min-margin', type=float, default=0.08)
    args = ap.parse_args()
    rows = list(csv.DictReader(open(SAMPLES, encoding='utf-8')))
    out = Path(args.output)
    n = 0
    with out.open('w', encoding='utf-8') as fh:
        for row in rows:
            if args.routable_only and not routable(row.get('ip', '')):
                continue
            sc = scores_for(row)
            order = sorted(sc.items(), key=lambda kv: -kv[1])
            top_role, top_score = order[0]
            second = order[1][1]
            margin = top_score - second
            if top_score < args.min_score or margin < args.min_margin:
                role = 'unknown'
            else:
                role = top_role
            rec = {
                'sample_id': row['sample_id'], 'ip': row['ip'],
                'role': role,
                'top_role': top_role,
                'top_score': round(top_score, 4),
                'margin': round(margin, 4),
                'scores': {k: round(v, 4) for k, v in sc.items()},
                'score_version': SCORE_VERSION,
            }
            fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
            n += 1
    digest = hashlib.sha256(out.read_bytes()).hexdigest()[:16]
    print('wrote', n, 'to', out, 'sha256', digest)
    from collections import Counter
    recs = [json.loads(l) for l in out.read_text(encoding='utf-8').splitlines()]
    print('roles', Counter(r['role'] for r in recs))
    print('top roles', Counter(r['top_role'] for r in recs))
    print('high margin>=0.08', sum(1 for r in recs if r['margin'] >= args.min_margin and r['top_score'] >= args.min_score))


if __name__ == '__main__':
    main()
