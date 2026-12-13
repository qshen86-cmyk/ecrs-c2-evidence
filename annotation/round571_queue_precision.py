"""Round 571: capacity-sized precision for the role candidate queue.

The paper calls the role layer a candidate queue. This script measures what a
fixed-size queue would contain: rank evaluation windows by the ECRS role score,
take the top K, and report precision and enrichment over the base rate.

The reference is a local benign slice; evaluation rows are held-out windows
from the same environment. This is a queue audit, not a detector benchmark.

Usage:
  python -I annotation/round571_queue_precision.py
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'annotation' / 'entity_gt_windows.csv'
OUT = ROOT / 'results' / 'round571_queue_precision'

FEATS = ('ports_out', 'peers_out', 'bytes_out', 'bytes_per_flow',
         'resp_ratio', 'repeat_max')


def fnum(r, key):
    try:
        return float(r.get(key, '') or 0.0)
    except (TypeError, ValueError):
        return 0.0


def load_rows():
    rows = []
    with open(SRC, encoding='utf-8', newline='') as fh:
        for r in csv.DictReader(fh):
            rows.append({**r, **{k: fnum(r, k) for k in FEATS}})
    return rows


def ref_percentiles(ref_rows):
    return {k: np.sort(np.asarray([r[k] for r in ref_rows], dtype=float))
            for k in FEATS}


def pct(x, ref):
    return float(np.searchsorted(ref, x, side='left')) / len(ref)


def score(row, ref, role):
    p = {k: pct(row[k], ref[k]) for k in FEATS}
    if role == 'scanner':
        return max(p['ports_out'], p['peers_out'])
    if role == 'exfil':
        return 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow'] + \
            0.2 * (1 - p['resp_ratio'])
    if role == 'flooder':
        return 0.6 * p['repeat_max'] + 0.4 * p['bytes_out']
    raise ValueError(role)


def audit(name, ref_rows, eval_rows, role, ks=(50, 100, 500)):
    ref = ref_percentiles(ref_rows)
    scored = [(score(r, ref, role), r) for r in eval_rows]
    scored.sort(key=lambda x: x[0], reverse=True)
    n = len(scored)
    n_pos = sum(1 for _, r in scored if r['label'] == role)
    base = n_pos / n if n else 0.0
    out = {'task': name, 'role': role, 'n_eval': n, 'n_pos': n_pos,
           'base_rate': round(base, 6), 'capacity': {}}
    for k in ks:
        kk = min(k, n)
        hits = sum(1 for _, r in scored[:kk] if r['label'] == role)
        prec = hits / kk if kk else 0.0
        out['capacity'][str(k)] = {
            'k': kk,
            'hits': hits,
            'precision': round(prec, 6),
            'enrichment': round(prec / base, 2) if base else None,
        }
    return out


def main():
    rows = load_rows()
    tasks = []

    uwf = [r for r in rows if r['dataset'] == 'UWF']
    day = [r for r in uwf if r['source'].startswith('2024-10-27')]
    ws = sorted({int(r['window']) for r in day})
    keep = set(ws[:len(ws) // 2])
    ref = [r for r in day if int(r['window']) in keep]
    ref_keys = {(r['source'], r['window']) for r in ref}
    eval_uwf = [r for r in uwf if (r['source'], r['window']) not in ref_keys]
    for role in ('scanner', 'exfil'):
        ev = [r for r in eval_uwf if r['label'] in ('benign', role)]
        tasks.append(audit(f'UWF-{role}', ref, ev, role))

    cic = [r for r in rows if r['dataset'] == 'CICIDS']
    ref_cic = [r for r in cic if r['source'] == 'monday.csv'
               and r['label'] == 'benign']
    eval_cic = [r for r in cic if r['source'] != 'monday.csv']
    for role in ('flooder', 'scanner'):
        ev = [r for r in eval_cic if r['label'] in ('benign', role)]
        tasks.append(audit(f'CICIDS-{role}', ref_cic, ev, role))

    ctu = [r for r in rows if r['dataset'] == 'CTU']
    ctu_ben = [r for r in ctu if r['label'] == 'benign']
    ws = sorted({int(r['window']) for r in ctu_ben})
    keep = set(ws[:len(ws) // 2])
    ref_ctu = [r for r in ctu_ben if int(r['window']) in keep]
    ref_keys = {(r['source'], r['window']) for r in ref_ctu}
    eval_ctu = [r for r in ctu if (r['source'], r['window']) not in ref_keys]
    ev = [r for r in eval_ctu if r['label'] in ('benign', 'scanner')]
    tasks.append(audit('CTU-scanner', ref_ctu, ev, 'scanner'))

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(tasks, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# Round 571: capacity-sized role-queue precision', '',
             'Top-K precision when evaluation windows are ranked by the ECRS '
             'role score. The reference is a local benign slice; K is the '
             'queue capacity.', '',
             '| task | eval n | positives | base rate | P@50 | P@100 | P@500 |',
             '|---|---:|---:|---:|---:|---:|---:|']
    for t in tasks:
        c = t['capacity']
        lines.append(
            f"| {t['task']} | {t['n_eval']:,} | {t['n_pos']} | "
            f"{t['base_rate']:.3%} | {c['50']['precision']:.3f} | "
            f"{c['100']['precision']:.3f} | {c['500']['precision']:.3f} |")
    lines += ['', 'Enrichment over base rate:', '',
              '| task | P@50 / base | P@100 / base | P@500 / base |',
              '|---|---:|---:|---:|']
    for t in tasks:
        c = t['capacity']
        lines.append(
            f"| {t['task']} | {c['50']['enrichment']} | "
            f"{c['100']['enrichment']} | {c['500']['enrichment']} |")
    (OUT / 'summary.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))
    print('wrote', OUT / 'summary.json')


if __name__ == '__main__':
    main()
