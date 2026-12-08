"""Round 526: chain-truth builder for controlled testbed data.

Inputs (CSV/TSV):
  steps.csv   : step_id,start,end,pid,technique
  auditd.csv  : time,pid,syscall,src,dst,sport,dport,proto
  zeek.tsv    : ts,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto

For each Caldera step, join:
  step --(pid, time window)--> auditd socket event
       --(5-tuple, +/- tol)--> Zeek conn row
and classify:
  identified     : auditd + Zeek (two independent sources)
  candidate      : one source only
  unidentifiable : no socket/flow

This is the executable part of the A-level data protocol; it does not create
data by itself.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path


def load_steps(path):
    out = []
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.DictReader(fh):
            out.append({'step_id': row['step_id'],
                        'start': float(row['start']),
                        'end': float(row['end']),
                        'pid': int(float(row['pid'])),
                        'technique': row.get('technique', '')})
    return out


def load_auditd(path):
    out = defaultdict(list)
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.DictReader(fh):
            if row.get('syscall', '') not in ('connect', 'sendto', ''):
                continue
            if not row.get('pid') or not row.get('dst'):
                continue
            try:
                out[int(float(row['pid']))].append({
                    'time': float(row['time']),
                    'src': row.get('src', ''), 'dst': row['dst'],
                    'sport': int(float(row.get('sport') or 0)),
                    'dport': int(float(row['dport'])),
                    'proto': row.get('proto', '')})
            except (ValueError, TypeError):
                continue
    return out


def load_zeek(path):
    rows = []
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        reader = csv.reader(fh, delimiter='\t')
        fields = None
        for row in reader:
            if not row:
                continue
            if row[0].startswith('#fields'):
                fields = row[1:]
                continue
            if row[0].startswith('#') or fields is None:
                continue
            if len(row) == len(fields) + 1 and row[0] == '':
                row = row[1:]
            if len(row) != len(fields):
                continue
            rec = dict(zip(fields, row))
            try:
                out = {
                    'ts': float(rec['ts']),
                    'src': rec.get('id.orig_h', ''),
                    'sport': int(float(rec.get('id.orig_p') or 0)),
                    'dst': rec.get('id.resp_h', ''),
                    'dport': int(float(rec.get('id.resp_p') or 0)),
                    'proto': rec.get('proto', '')}
                for key in ('duration', 'orig_bytes', 'resp_bytes',
                            'orig_pkts', 'resp_pkts'):
                    if rec.get(key) not in (None, '', '-'):
                        out[key] = float(rec[key])
                for key in ('conn_state', 'service', 'history', 'uid'):
                    if rec.get(key):
                        out[key] = rec[key]
                rows.append(out)
            except (ValueError, TypeError, KeyError):
                continue
    return rows


def build(steps, auditd, zeek, tol=1.0):
    edges = []
    for step in steps:
        sock = [s for s in auditd.get(step['pid'], [])
                if step['start'] - tol <= s['time'] <= step['end'] + tol]
        if not sock:
            edges.append({'step_id': step['step_id'], 'status': 'unidentifiable',
                          'sources': 0, 'flow': None, 'technique': step['technique']})
            continue
        for s in sock:
            matches = [z for z in zeek
                       if abs(z['ts'] - s['time']) <= tol
                       and z['src'] == s['src'] and z['dst'] == s['dst']
                       and (s['sport'] == 0 or z['sport'] == s['sport'])
                       and z['dport'] == s['dport']
                       and z['proto'] == s['proto']]
            sources = 1 + (1 if matches else 0)
            z = matches[0] if matches else {}
            flow = {'src': s['src'], 'sport': s['sport'],
                    'dst': s['dst'], 'dport': s['dport'],
                    'proto': s['proto'], 'time': s['time'],
                    'auditd_pid': step['pid'],
                    'zeek_uid': z.get('uid'),
                    'time_delta': round(z['ts'] - s['time'], 4)
                    if z else None}
            for key in ('duration', 'orig_bytes', 'resp_bytes',
                        'orig_pkts', 'resp_pkts', 'conn_state', 'service',
                        'history'):
                if key in z:
                    flow[key] = z[key]
            edges.append({
                'step_id': step['step_id'],
                'technique': step['technique'],
                'status': ('identified'
                           if sources >= 2 and s['sport'] > 0
                           else 'candidate'),
                'sources': sources,
                'flow': flow,
                'zeek_matches': len(matches)})
    counts = defaultdict(int)
    for e in edges:
        counts[e['status']] += 1
    return {'edges': edges, 'counts': dict(counts),
            'steps': len(steps), 'n_edges': len(edges)}


def to_samples(steps, edges):
    meta = {s['step_id']: s for s in steps}
    samples = []
    for e in edges:
        if not e.get('flow'):
            continue
        s = meta.get(e['step_id'], {})
        flow = dict(e['flow'])
        flow['flow_id'] = (f"{e['step_id']}:{flow.get('src')}:"
                           f"{flow.get('sport')}:{flow.get('dst')}:"
                           f"{flow.get('dport')}")
        samples.append({
            'step': {'id': e['step_id'],
                     'pid': s.get('pid'),
                     'start': s.get('start'),
                     'end': s.get('end'),
                     'technique': e.get('technique', '')},
            'candidate': flow,
            'context': {'sources': e['sources'],
                        'source_status': e['status'],
                        'zeek_matches': e['zeek_matches']},
        })
    return samples


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--steps', required=True)
    ap.add_argument('--auditd', required=True)
    ap.add_argument('--zeek', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--samples', default=None)
    ap.add_argument('--tol', type=float, default=1.0)
    args = ap.parse_args()
    steps = load_steps(args.steps)
    report = build(steps, load_auditd(args.auditd),
                   load_zeek(args.zeek), args.tol)
    Path(args.output).write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    if args.samples:
        with open(args.samples, 'w', encoding='utf-8') as fh:
            for sample in to_samples(steps, report['edges']):
                fh.write(json.dumps(sample, ensure_ascii=False) + '\n')
    print(json.dumps(report['counts'], ensure_ascii=False))


if __name__ == '__main__':
    main()
