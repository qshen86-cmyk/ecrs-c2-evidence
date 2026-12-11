"""Round 570: official RITA v5 scoring vs the paper's C2 rule on CTU-13.

RITA's scoring functions were executed by the official Go code (see
papers_external/rita_src/rita-main/analysis/zz_rita_repro_test.go) on the
host-pair table in results/round570_rita_repro/ctu13_host_pairs.json.
This script evaluates both scores at matched benign FPR.

Unit: source-destination host pair (RITA's unit). The paper's rule is
recomputed on the same host-pair aggregates; the paper's port-pair result
is reported separately for reference.

Usage:
  python -I annotation/round570_rita_compare.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

IN = ROOT / 'results' / 'round570_rita_repro'
OUT = IN


def rule_score(p):
    ts = sorted(p['ts'])
    wins = len({t // 300 for t in ts})
    hours = wins * 300.0 / 3600.0
    n = len(ts)
    per_h = n / hours if hours > 0 else 0.0
    bpf = sum(p['bytes']) / max(n, 1)
    rpf = sum(p['resp']) / max(n, 1)
    gated = bpf >= 200.0 or rpf >= 100.0
    score = 0.0 if gated else min(hours / (20 * 300 / 3600.0), 1.0) * min(per_h / 120.0, 1.0)
    return {'score': score, 'gated': gated, 'flows_per_hour': per_h,
            'bytes_per_flow': bpf, 'resp_per_flow': rpf,
            'active_hours': hours, 'n': n, 'unique_ts': len({t for t in ts})}


def evaluate(y, score, name):
    score = np.asarray(score, dtype=float)
    pos = score[y == 1]
    neg = score[y == 0]
    out = {'name': name, 'n': len(score), 'n_pos': int(len(pos)),
           'n_neg': int(len(neg)),
           'auc': round(float(roc_auc_score(y, score)), 4) if len(pos) and len(neg) else None,
           'ap': round(float(average_precision_score(y, score)), 6) if len(pos) else None,
           'thresholds': {}, 'raw_thresholds': {}}
    for th in (0.3, 0.4, 0.5, 0.6, 0.7, 0.75, 0.8, 0.9):
        tp = int((pos > th).sum())
        fp = int((neg > th).sum())
        out['raw_thresholds'][str(th)] = {
            'tp': tp, 'fp': fp,
            'recall': round(tp / max(len(pos), 1), 4),
            'fpr': round(fp / max(len(neg), 1), 5)}
    for budget in (0.005, 0.0074, 0.01):
        thr = st.budget_threshold(neg, budget)
        tp = int((pos > thr).sum())
        fp = int((neg > thr).sum())
        out['thresholds'][str(budget)] = {
            'threshold': round(float(thr), 4), 'tp': tp, 'fp': fp,
            'recall': round(tp / max(len(pos), 1), 4),
            'fpr': round(fp / max(len(neg), 1), 5),
            'precision': round(tp / max(tp + fp, 1), 6)}
    return out


def main():
    data = json.load(open(IN / 'ctu13_host_pairs.json', encoding='utf-8'))
    rita = {r['key']: r for r in json.load(
        open(IN / 'ctu13_rita_scores.json', encoding='utf-8'))}
    rows = []
    for p in data['pairs']:
        r = rita.get(p['key'])
        if r is None:
            continue
        if r.get('error') or r.get('unique_ts', 0) < 4 or r.get('n', 0) >= 86400:
            continue
        rule = rule_score(p)
        rows.append({'key': p['key'], 'pos': bool(p['pos']),
                     'rita': r['rita_score'], 'rita_parts': {
                         'ts': r['ts_score'], 'ds': r['ds_score'],
                         'dur': r['dur_score'], 'hist': r['hist_score']},
                     'rule': rule['score'], 'rule_parts': rule})
    y = np.asarray([1 if r['pos'] else 0 for r in rows])
    rita_scores = [r['rita'] for r in rows]
    rule_scores = [r['rule'] for r in rows]
    unscored_pos = []
    for p in data['pairs']:
        if not p['pos']:
            continue
        r = rita.get(p['key'])
        if r is None or r.get('error') or r.get('unique_ts', 0) < 4 or r.get('n', 0) >= 86400:
            unscored_pos.append({'key': p['key'], 'n': len(p['ts']),
                                 'unique_ts': r.get('unique_ts') if r else None,
                                 'reason': (r.get('error') if r and r.get('error')
                                            else 'unique_ts < 4 or count >= 86400')})
    report = {
        'unit': 'source-destination host pair',
        'n_pairs_input': len(data['pairs']),
        'n_pairs_scored': len(rows),
        'n_pos_input': data['n_pos'],
        'n_pos_scored': int(y.sum()),
        'n_pos_unscored': len(unscored_pos),
        'unscored_positives': unscored_pos,
        'n_neg_scored': int((y == 0).sum()),
        'rita': evaluate(y, rita_scores, 'RITA v5 official scoring functions'),
        'rule_host_pair': evaluate(y, rule_scores, 'paper rule, host-pair aggregate'),
        'positives': [
            {'key': r['key'], 'rita': r['rita'], 'rita_parts': r['rita_parts'],
             'rule': r['rule'], 'rule_gated': r['rule_parts']['gated'],
             'flows_per_hour': round(r['rule_parts']['flows_per_hour'], 2),
             'bytes_per_flow': round(r['rule_parts']['bytes_per_flow'], 2),
             'resp_per_flow': round(r['rule_parts']['resp_per_flow'], 2)}
            for r in rows if r['pos']],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'comparison.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    lines = ['# RITA v5 vs paper C2 rule on CTU-13 host pairs', '',
             f"- scored host pairs: {len(rows):,}; positives: {int(y.sum())}; negatives: {int((y == 0).sum())}",
             '', '| score | AUC | AP | recall@0.5% | @0.74% | @1% |',
             '|---|---:|---:|---:|---:|---:|']
    for key in ('rita', 'rule_host_pair'):
        m = report[key]
        lines.append(f"| {m['name']} | {m['auc']} | {m['ap']} | "
                     f"{m['thresholds']['0.005']['recall']} | "
                     f"{m['thresholds']['0.0074']['recall']} | "
                     f"{m['thresholds']['0.01']['recall']} |")
    lines += ['', f"Unscored positive host pairs: {len(unscored_pos)} "
              f"(RITA minimum unique timestamps = 4).", '',
              '| score | raw threshold | recall | FPR |',
              '|---|---:|---:|---:|']
    for key in ('rita', 'rule_host_pair'):
        m = report[key]
        for th, v in m['raw_thresholds'].items():
            lines.append(f"| {m['name']} | {th} | {v['recall']} | {v['fpr']} |")
    lines += ['', 'Positive host pairs:', '',
              '| pair | RITA | ts | ds | dur | hist | rule | gated | flows/h | B/flow | resp/flow |',
              '|---|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|']
    for p in report['positives']:
        parts = p['rita_parts']
        lines.append(f"| {p['key']} | {p['rita']} | {parts['ts']} | {parts['ds']} | "
                     f"{parts['dur']} | {parts['hist']} | {p['rule']:.3f} | "
                     f"{'Y' if p['rule_gated'] else 'N'} | {p['flows_per_hour']} | "
                     f"{p['bytes_per_flow']} | {p['resp_per_flow']} |")
    (OUT / 'comparison.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps({k: report[k] for k in ('n_pairs_scored', 'n_pos_scored',
                                             'n_neg_scored', 'rita',
                                             'rule_host_pair')},
                     indent=2, ensure_ascii=False))
    print('\n'.join(lines))
    print('wrote', OUT / 'comparison.json')


if __name__ == '__main__':
    main()
