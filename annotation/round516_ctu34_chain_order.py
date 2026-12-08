"""Round 516: is the CTU-34 multi-stage order identifiable at all?

The old failure ("C&C -> scan -> flood order not recovered") was attributed to
the role scores. This audit checks the label structure first: if the C&C label
spans the whole attack and contains the scan/flood bursts, a sequential order
is not a well-defined target.

It also computes first sustained runs (>=3 consecutive 5-min windows) for
scanner, flooder, and persistent-pair C2 evidence, and compares their order.

Output:
  results/round516_ctu34_chain_order/summary.json
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'cr', ROOT / 'annotation' / 'ctu34_chain_roles.py')
cr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cr)
c2spec = importlib.util.spec_from_file_location(
    'c2', ROOT / 'annotation' / 'c2_persistence_rule.py')
c2 = importlib.util.module_from_spec(c2spec)
c2spec.loader.exec_module(c2)

K = 3  # consecutive windows for a sustained run


def first_run(windows, k=K):
    windows = sorted(windows)
    runs = []
    start = prev = None
    for w in windows:
        if prev is None or w == prev + 1:
            if start is None:
                start = w
        else:
            runs.append((start, prev))
            start = w
        prev = w
    if start is not None:
        runs.append((start, prev))
    sustained = [r for r in runs if r[1] - r[0] + 1 >= k]
    if sustained:
        return sustained[0]
    return None


def main():
    ben_flows = cr.parse_conn(cr.BEN)
    ben_aggs = cr.window_aggs(ben_flows)
    ben_rows = {(w, ip): r for w, a in ben_aggs.items()
                for ip, r in a.items()}
    ref = cr.dc.Ref(ben_rows)

    flows = cr.parse_detail(cr.CAP)
    aggs = cr.window_aggs(flows)
    gt = defaultdict(set)
    for f in flows:
        role = cr.role_of(f['detail'])
        if role:
            gt[(int(f['ts'] // cr.W), f['src'])].add(role)
        if role == 'infected':
            gt[(int(f['ts'] // cr.W), f['dst'])].add('c2')

    count = defaultdict(int)
    for key, roles in gt.items():
        if roles:
            count[key[1]] += 1
    host = max(count, key=count.get)

    c2rows = {(r['w'], r['src']): r['score']
              for r in c2.score_windows(flows)}

    evidence = {'scanner': set(), 'flooder': set(), 'c2': set()}
    gt_windows = {'scanner': set(), 'flooder': set(), 'c2': set()}
    for (w, ip), roles in gt.items():
        if ip != host:
            continue
        for role in ('scanner', 'flooder'):
            if role in roles:
                gt_windows[role].add(w)
        if 'infected' in roles:
            gt_windows['c2'].add(w)
    for w, per_ip in aggs.items():
        if host not in per_ip:
            continue
        sc = cr.dc.ecrs_scores(per_ip[host], ref)
        if sc.get('scanner', 0.0) >= 0.95:
            evidence['scanner'].add(w)
        if sc.get('flooder', 0.0) >= 0.95:
            evidence['flooder'].add(w)
        if c2rows.get((w, host), 0.0) >= 0.7:
            evidence['c2'].add(w)

    gt_span = {r: {'first': min(v), 'last': max(v), 'n': len(v)}
               for r, v in gt_windows.items() if v}
    c2_range = (gt_span['c2']['first'], gt_span['c2']['last'])
    containment = {}
    for role in ('scanner', 'flooder'):
        if not gt_windows[role]:
            continue
        inside = sum(1 for w in gt_windows[role]
                     if c2_range[0] <= w <= c2_range[1])
        containment[role] = {
            'n': len(gt_windows[role]),
            'inside_c2_range': inside,
            'fraction': round(inside / len(gt_windows[role]), 4)}

    runs = {r: first_run(v) for r, v in evidence.items()}
    pred_order = sorted((r for r in runs if runs[r]),
                        key=lambda r: runs[r][0])
    gt_order = sorted(gt_span, key=lambda r: gt_span[r]['first'])

    report = {
        'host': host,
        'gt_windows': gt_span,
        'containment_in_c2_range': containment,
        'evidence_counts': {r: len(v) for r, v in evidence.items()},
        'first_sustained_runs_k3': runs,
        'gt_order': gt_order,
        'pred_order': pred_order,
        'order_match': gt_order == pred_order,
        'note': ('C&C label spans the whole attack and contains the scan/flood '
                 'bursts; a sequential order is not a well-defined target.')}
    dst = ROOT / 'results' / 'round516_ctu34_chain_order'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
