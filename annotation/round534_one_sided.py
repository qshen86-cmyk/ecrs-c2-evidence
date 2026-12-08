"""Round 534: one-sided-syscall degradation from hybrid records.

Simulates losing endpoint telemetry on one side.  The hybrid labels are
unchanged (they are network-only); only anchor availability is removed
for steps whose syscall source is dropped.

Conditions:
  both          attacker and victim auditd available
  attacker_only victim auditd removed -> victim-origin steps lose anchors
  victim_only   attacker auditd removed -> attacker-origin steps lose anchors

Step status:
  identified    an anchor exists on an available side and a true flow is
                supported;
  silver        no available anchor, but a true flow is supported;
  candidate     true flows exist but none is supported;
  unidentifiable no true flow is joined.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

SIDE = {
    'recon': 'attacker', 'ssh_brute': 'attacker',
    'c2_connect': 'attacker', 'exfil_post': 'attacker',
    'reverse_shell': 'victim', 'dns_exfil': 'victim',
    'lateral_ssh': 'victim', 'tls_c2': 'victim',
}


def load(path):
    return [json.loads(line) for line in
            Path(path).read_text(encoding='utf-8').splitlines()
            if line.strip()]


def analyse(rows, condition):
    by_step = defaultdict(list)
    for r in rows:
        by_step[(r['run'], r['step_id'])].append(r)
    out = []
    for (run, sid), rs in sorted(by_step.items()):
        tech = rs[0]['technique']
        side = SIDE.get(tech)
        anchor_ok = any(r.get('anchor') for r in rs)
        if condition == 'attacker_only' and side == 'victim':
            anchor_ok = False
        if condition == 'victim_only' and side == 'attacker':
            anchor_ok = False
        truth = [r for r in rs if r['truth']]
        supported = [r for r in truth if r['label'] == 'supports_step']
        if not truth:
            status = 'unidentifiable'
        elif anchor_ok and supported:
            status = 'identified'
        elif supported:
            status = 'silver'
        else:
            status = 'candidate'
        out.append({'run': run, 'step_id': sid, 'technique': tech,
                    'side': side, 'status': status,
                    'truth_flows': len(truth),
                    'supported_truth': len(supported),
                    'full': len(supported) == len(truth)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--records', nargs='+', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    args = ap.parse_args()

    rows = []
    for p in args.records:
        rows.extend(load(p))
    runs = sorted({r['run'] for r in rows})
    conditions = ('both', 'attacker_only', 'victim_only')
    report = {'runs': {}, 'steps': []}
    for run in runs:
        rr = [r for r in rows if r['run'] == run]
        report['runs'][run] = {}
        for cond in conditions:
            steps = analyse(rr, cond)
            counts = Counter(s['status'] for s in steps)
            n = len(steps)
            full = sum(1 for s in steps if s['full'])
            partial = sum(1 for s in steps
                          if 0 < s['supported_truth'] < s['truth_flows'])
            report['runs'][run][cond] = {
                'steps': n, **{k: counts.get(k, 0) for k in
                               ('identified', 'silver', 'candidate',
                                'unidentifiable')},
                'identified_coverage': counts.get('identified', 0) / n if n else 0,
                'resolved_coverage': (counts.get('identified', 0)
                                      + counts.get('silver', 0)) / n if n else 0,
                'full_support': full,
                'partial': partial,
                'full_coverage': full / n if n else 0,
                'detail': steps}
            report['steps'].extend(
                dict(condition=cond, **s) for s in steps)

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = ['# Round 534: one-sided-syscall degradation', '',
             '| run | condition | steps | identified | silver | candidate | '
             'unidentifiable | partial | full cov. | identified cov. | '
             'resolved cov. |',
             '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for run in runs:
        for cond in conditions:
            m = report['runs'][run][cond]
            lines.append(
                f'| {run} | {cond} | {m["steps"]} | {m["identified"]} | '
                f'{m["silver"]} | {m["candidate"]} | {m["unidentifiable"]} | '
                f'{m["partial"]} | {m["full_coverage"]:.3f} | '
                f'{m["identified_coverage"]:.3f} | '
                f'{m["resolved_coverage"]:.3f} |')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps({run: {c: {k: v for k, v in report['runs'][run][c].items()
                               if k != 'detail'} for c in conditions}
                      for run in runs}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
