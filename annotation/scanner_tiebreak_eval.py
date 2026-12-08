"""Evaluate ECRS scanner v2 vs v2.1 (flow tie-break), Round 503.

Development: UWF 2024 attack weeks vs 2024 benign weeks (entity_gt_windows).
Holdout: UWF 2025 (first half of the all-benign week as reference, rest plus
the attack weeks as evaluation), parsed directly from the release parquet.

Metric: recall at a benign alert budget. The threshold is the benign score
just above the k-th largest with k = round(budget * n_benign), and alerts use
strict `>`, so the actual benign rate never exceeds the stated budget.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

CSV = ROOT / 'annotation' / 'entity_gt_windows.csv'
BUDGETS = (0.005, 0.01, 0.02, 0.05)
WEIGHTS = (0.0, 0.045)


def load_entity_rows():
    rows = list(csv.DictReader(open(CSV, encoding='utf-8')))
    by_ds = defaultdict(list)
    for row in rows:
        by_ds[row['dataset']].append(row)
    return by_ds


def eval_dataset(rows, weight):
    benign = [r for r in rows if r['label'] == 'benign']
    positive = [r for r in rows if r['label'] == 'scanner']
    ref = st.BenignRef(benign)
    bs = [st.scanner_score(r, ref, weight) for r in benign]
    ps = [st.scanner_score(r, ref, weight) for r in positive]
    block = {
        'n_benign': len(benign),
        'n_positive': len(positive),
        'auc': None if not positive else round(st.auc(ps, bs), 4),
        'budgets': st.evaluate(bs, ps, BUDGETS),
    }
    if positive:
        weekly = defaultdict(list)
        for row in positive:
            weekly[row['source'][:10]].append(
                st.scanner_score(row, ref, weight))
        thr = st.budget_threshold(bs, 0.01)
        block['per_week_recall_at_1pct'] = {
            week: round(float(np.mean(np.asarray(scores) > thr)), 4)
            for week, scores in sorted(weekly.items())}
    return block


def load_uwf2025():
    spec = importlib.util.spec_from_file_location(
        'uwf25', ROOT / 'annotation' / 'ecrs_uwf2025_holdout.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ref_rows, eval_benign, scanner = [], [], []
    for path in sorted(mod.ROOT.glob('*.parquet')):
        rows = mod.windows_for(path)
        if '2025-05-18' in path.name:
            windows = sorted({r['window'] for r in rows})
            cut = set(windows[:max(len(windows) // 2, 1)])
            for row in rows:
                if row['window'] in cut:
                    ref_rows.append(row)
                elif row['label'] == 'benign':
                    eval_benign.append(row)
        else:
            scanner += [r for r in rows if r['label'] == 'scanner']
            eval_benign += [r for r in rows if r['label'] == 'benign']
    return ref_rows, eval_benign, scanner


def eval_uwf2025(ref_rows, benign_rows, positive_rows, weight):
    ref = st.BenignRef(ref_rows)
    bs = [st.scanner_score(r, ref, weight) for r in benign_rows]
    ps = [st.scanner_score(r, ref, weight) for r in positive_rows]
    return {
        'n_ref': len(ref_rows),
        'n_benign': len(benign_rows),
        'n_positive': len(positive_rows),
        'auc': None if not positive_rows else round(st.auc(ps, bs), 4),
        'budgets': st.evaluate(bs, ps, BUDGETS),
    }


def load_ctu34():
    spec = importlib.util.spec_from_file_location(
        'ctu34', ROOT / 'annotation' / 'ctu34_chain_roles.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    from _build_annotation_package import add_flow, new_stats

    def aggregate(flows):
        stats = defaultdict(new_stats)
        for flow in flows:
            add_flow(stats, flow)
        out = {}
        for ip, s in stats.items():
            flows_out = max(s['flows_out'], 1)
            out[ip] = {
                'ports_out': len(s['ports_out']),
                'peers_out': len(s['peers_out']),
                'peers_in': len(s['peers_in']),
                'in_ports': len(s['ports_in']),
                'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
                'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
                'repeat_max': max(s['repeat'].values(), default=0),
                'repeat_cv': mod.dc._min_cv(s['ivals']) if s['ivals'] else 0.0,
                'dir_ratio': s['flows_in'] / flows_out,
                'bytes_out': s['bytes_out'],
                'bytes_per_flow': s['bytes_out'] / flows_out,
                'flows_out': s['flows_out'],
            }
        return out

    def windows(flows):
        buckets = defaultdict(list)
        for flow in flows:
            buckets[int(flow['ts'] // mod.W)].append(flow)
        return {w: aggregate(fs) for w, fs in buckets.items()}

    ben_rows = [r for aggs in windows(mod.parse_conn(mod.BEN)).values()
                for r in aggs.values()]
    flows = mod.parse_detail(mod.CAP)
    aggs = windows(flows)
    gt = defaultdict(set)
    for flow in flows:
        role = mod.role_of(flow['detail'])
        if role:
            gt[(int(flow['ts'] // mod.W), flow['src'])].add(role)
        if role == 'infected':
            gt[(int(flow['ts'] // mod.W), flow['dst'])].add('c2')
    rows = [{'features': agg, 'gt': gt.get((w, ip), set())}
            for w, per_ip in aggs.items() for ip, agg in per_ip.items()]
    return ben_rows, rows


def eval_ctu34(ben_rows, rows, weight):
    ref = st.BenignRef(ben_rows)
    bs = [st.scanner_score(r, ref, weight) for r in ben_rows]
    ps = [st.scanner_score(r['features'], ref, weight)
          for r in rows if 'scanner' in r['gt']]
    neg = [st.scanner_score(r['features'], ref, weight)
           for r in rows if not r['gt']]
    return {
        'n_ref': len(ben_rows),
        'n_benign': len(neg),
        'n_positive': len(ps),
        'auc': None if not ps else round(st.auc(ps, neg), 4),
        'budgets': st.evaluate(neg, ps, BUDGETS),
    }


def load_iot_sfc():
    import pyarrow.parquet as pq

    spec = importlib.util.spec_from_file_location(
        'iot_sfc', ROOT / 'annotation' / 'iot_sfc_chain.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def feats(row):
        out = mod.feats(row, True)
        out['flows_out'] = row.get('flows_out') or 0
        return out

    benign = [feats(r) for r in pq.read_table(mod.BEN).to_pylist()]
    types = {r['wi']: r for r in pq.read_table(mod.TYPES).to_pylist()}
    positive = []
    for row in pq.read_table(mod.ATK).to_pylist():
        meta = types.get(row['wi'])
        if not meta:
            continue
        atypes = [a for a in (meta['atype'] or '').split(',') if a]
        if any(mod.ROLE.get(a) == 'scanner' for a in atypes):
            positive.append(feats(row))
    return benign, positive


def eval_rows(benign_rows, positive_rows, weight):
    ref = st.BenignRef(benign_rows)
    bs = [st.scanner_score(r, ref, weight) for r in benign_rows]
    ps = [st.scanner_score(r, ref, weight) for r in positive_rows]
    return {
        'n_benign': len(benign_rows),
        'n_positive': len(positive_rows),
        'auc': None if not positive_rows else round(st.auc(ps, bs), 4),
        'budgets': st.evaluate(bs, ps, BUDGETS),
    }


def main():
    by_ds = load_entity_rows()
    out = {'weights': list(WEIGHTS), 'budgets': list(BUDGETS),
           'datasets': {}, 'uwf2025': {}}

    for ds in ('UWF', 'CTU', 'CICIDS'):
        rows = by_ds.get(ds, [])
        if not rows:
            continue
        out['datasets'][ds] = {
            str(w): eval_dataset(rows, w) for w in WEIGHTS}

    ref_rows, benign_rows, positive_rows = load_uwf2025()
    out['uwf2025'] = {
        str(w): eval_uwf2025(ref_rows, benign_rows, positive_rows, w)
        for w in WEIGHTS}

    ctu_ben, ctu_rows = load_ctu34()
    out['ctu34'] = {str(w): eval_ctu34(ctu_ben, ctu_rows, w)
                    for w in WEIGHTS}

    sfc_ben, sfc_pos = load_iot_sfc()
    out['iot_sfc'] = {str(w): eval_rows(sfc_ben, sfc_pos, w)
                      for w in WEIGHTS}

    dst = ROOT / 'results' / 'round503_scanner_tiebreak'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding='utf-8')

    for ds, blocks in out['datasets'].items():
        print(f'### {ds}')
        for w, block in blocks.items():
            print(' w', w, 'auc', block['auc'],
                  '1%', block['budgets']['0.01'],
                  '5%', block['budgets']['0.05'])
    print('### UWF 2025 holdout')
    for w, block in out['uwf2025'].items():
        print(' w', w, 'auc', block['auc'],
              '1%', block['budgets']['0.01'],
              '5%', block['budgets']['0.05'])
    print('### CTU-34')
    for w, block in out['ctu34'].items():
        print(' w', w, 'auc', block['auc'],
              '1%', block['budgets']['0.01'],
              '5%', block['budgets']['0.05'])
    print('### IoT-SFC')
    for w, block in out['iot_sfc'].items():
        print(' w', w, 'auc', block['auc'],
              '1%', block['budgets']['0.01'],
              '5%', block['budgets']['0.05'])
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
