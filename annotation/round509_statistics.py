"""Round 509: point estimates and 95% intervals for the paper claims.

Units are captures, weeks, days, or files, not entity-windows: windows inside
one capture are not independent. For single-capture claims we report Wilson
intervals on the positive/negative counts and state the unit. For clustered
claims we use a cluster bootstrap over weeks/days/files.

Output:
  results/round509_statistics/summary.json
  results/round509_statistics/table.tex
"""
from __future__ import annotations

import csv
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
IMPORT = ROOT / 'annotation'
import sys
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(IMPORT))

import scanner_tiebreak as st
from ecrs_role_q_sweep import features as role_features

RNG = np.random.default_rng(509)
B = 10000
Z = 1.959963984540054


def wilson(k, n):
    if n == 0:
        return None
    p = k / n
    denom = 1 + Z * Z / n
    center = (p + Z * Z / (2 * n)) / denom
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / denom
    return [round(max(0.0, center - half), 4),
            round(min(1.0, center + half), 4)]


def cluster_bootstrap(units, statistic):
    """units: list of rows; resample units with replacement."""
    values = []
    n = len(units)
    if n == 0:
        return None
    for _ in range(B):
        idx = RNG.integers(0, n, n)
        values.append(statistic([units[i] for i in idx]))
    return [round(float(np.quantile(values, 0.025)), 4),
            round(float(np.quantile(values, 0.975)), 4)]


def add(report, key, point, ci, n, unit, note=''):
    report[key] = {'point': round(float(point), 4),
                   'ci95': ci, 'n': int(n), 'unit': unit, 'note': note}


def load_entity_rows():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by = defaultdict(list)
    for row in rows:
        by[row['dataset']].append(row)
    return by


def scanner_scores(rows):
    benign = [r for r in rows if r['label'] == 'benign']
    ref = st.BenignRef(benign)
    return {id(r): st.scanner_score(r, ref, 0.0) for r in rows}


def flooder_scores(rows):
    benign = [role_features(r) for r in rows if r['label'] == 'benign']
    ref = {k: np.sort(np.asarray([b[k] for b in benign]))
           for k in role_features(rows[0]).keys()}
    out = {}
    for row in rows:
        f = role_features(row)
        p = {k: float(np.searchsorted(ref[k], f[k], side='left'))
             / len(ref[k]) for k in ref}
        out[id(row)] = 0.6 * p['repeat_max'] + 0.4 * p['bytes_out']
    return out


def main():
    report = {}
    by = load_entity_rows()

    # ---- UWF 2024 scanner: cluster bootstrap over five attack weeks ----
    round503 = json.load(open(
        ROOT / 'results' / 'round503_scanner_tiebreak' / 'summary.json',
        encoding='utf-8'))
    for weight in ('0.0', '0.045'):
        weekly = round503['datasets']['UWF'][weight]['per_week_recall_at_1pct']
        n_pos = defaultdict(int)
        for row in by['UWF']:
            if row['label'] == 'scanner':
                n_pos[row['source'][:10]] += 1
        units = [(weekly[w], n_pos[w]) for w in weekly]
        point = sum(r * n for r, n in units) / sum(n for _, n in units)
        ci = cluster_bootstrap(
            units, lambda sample: (sum(r * n for r, n in sample)
                                   / sum(n for _, n in sample)))
        add(report, f'uwf2024_scanner_1pct_w{weight}', point, ci,
            sum(n for _, n in units), 'five attack weeks, pooled')

    # ---- UWF 2024 exfil: cluster bootstrap over five weeks (macro mean) ----
    ex = json.load(open(ROOT / 'annotation' / 'uwf_exfil_temporal_holdout.json',
                        encoding='utf-8'))
    vals = [w['0.99']['recall'] for w in ex['weeks']
            if w['0.99']['recall'] is not None]
    add(report, 'uwf2024_exfil_0.99',
        float(np.mean(vals)),
        cluster_bootstrap(vals, lambda s: float(np.mean(s))),
        len(vals), 'five attack weeks, macro mean')

    # ---- UWF 2025 scanner: Wilson on 8 positives / 6,766 benign ----
    add(report, 'uwf2025_scanner_recall', 1.0, wilson(8, 8), 8,
        '8 positive windows, one capture')
    add(report, 'uwf2025_scanner_fpr', 13 / 6766, wilson(13, 6766), 6766,
        '6,766 benign windows, one capture')

    # ---- CTU-13 scanner: Wilson on 57/58 and 3,887/535,457 ----
    ctu13 = json.load(open(
        ROOT / 'results' / 'round506_ctu13_scanner_holdout' / 'summary.json',
        encoding='utf-8'))
    tp = round(ctu13['thresholds']['0.0']['budgets']['0.01']['recall'] * 58)
    add(report, 'ctu13_scanner_recall', tp / 58, wilson(int(tp), 58), 58,
        '58 positive windows, one capture')
    fpr = ctu13['thresholds']['0.0']['budgets']['0.01']['benign_alert']
    add(report, 'ctu13_scanner_fpr', fpr, wilson(int(round(fpr * 535457)),
                                                 535457), 535457,
        '535,457 benign windows, one capture')

    # ---- CTU / CICIDS from the entity table ----
    for ds, role, q in (('CTU', 'scanner', 0.99),
                        ('CICIDS', 'flooder', 0.95)):
        rows = by[ds]
        scores = scanner_scores(rows) if role == 'scanner' else flooder_scores(rows)
        benign = [r for r in rows if r['label'] == 'benign']
        pos = [r for r in rows if r['label'] == role]
        if role == 'scanner':
            hit = sum(1 for r in pos if scores[id(r)] >= q)
            fp = sum(1 for r in benign if scores[id(r)] >= q)
        else:
            hit = sum(1 for r in pos if scores[id(r)] >= q)
            fp = sum(1 for r in benign if scores[id(r)] >= q)
        add(report, f'{ds.lower()}_{role}_recall', hit / max(len(pos), 1),
            wilson(hit, len(pos)), len(pos), 'entity windows, one dataset')
        add(report, f'{ds.lower()}_{role}_fpr', fp / max(len(benign), 1),
            wilson(fp, len(benign)), len(benign),
            'benign entity windows, one dataset')

    # ---- CTU-34 scanner (5-min) / flooder (30-min) ----
    ctu34_scan = json.load(open(
        ROOT / 'results' / 'round487_ctu34_chain_roles' / 'summary.json',
        encoding='utf-8'))
    ctu34_flood = json.load(open(
        ROOT / 'results' / 'round487_ctu34_chain_roles_w1800' / 'summary.json',
        encoding='utf-8'))
    for role, ctu34 in (('scanner', ctu34_scan), ('flooder', ctu34_flood)):
        block = ctu34['roles'][role]
        add(report, f'ctu34_{role}_recall', block['recall'],
            wilson(int(round(block['recall'] * block['n_pos_windows'])),
                   block['n_pos_windows']), block['n_pos_windows'],
            'positive windows, one capture')
        add(report, f'ctu34_{role}_fpr', block['benign_alert'],
            wilson(int(round(block['benign_alert']
                             * block['n_benign_windows'])),
                   block['n_benign_windows']), block['n_benign_windows'],
            'benign windows, one capture')

    # ---- IoT-SFC: cluster bootstrap over days ----
    sfc = json.load(open(
        ROOT / 'results' / 'round493_iot_sfc_chain' / 'summary.json',
        encoding='utf-8'))
    for role in ('scanner', 'flooder'):
        units = []
        for day, block in sfc['days'].items():
            n_pos = block['roles'][role]['n_pos']
            rec = block['roles'][role]['recall']
            if n_pos and rec is not None:
                units.append((rec, n_pos))
        if units:
            point = sum(r * n for r, n in units) / sum(n for _, n in units)
            ci = cluster_bootstrap(
                units, lambda s: (sum(r * n for r, n in s)
                                  / sum(n for _, n in s)))
            add(report, f'iotsfc_{role}_recall', point, ci,
                sum(n for _, n in units), 'attack days, pooled')
        f_units = [(block['benign_alert'][role], block['n_benign_rows'])
                   for block in sfc['days'].values()
                   if block['n_benign_rows']]
        if f_units:
            point = (sum(f * n for f, n in f_units)
                     / sum(n for _, n in f_units))
            ci = cluster_bootstrap(
                f_units, lambda s: (sum(f * n for f, n in s)
                                    / sum(n for _, n in s)))
            add(report, f'iotsfc_{role}_fpr', point, ci,
                sum(n for _, n in f_units), 'benign days, pooled')

    # ---- AIT exfil: cluster bootstrap over four attack days ----
    ait = json.load(open(ROOT / 'results' / 'round499_ait_calibration'
                         / 'summary.json', encoding='utf-8'))
    units = [(d['fixed']['recall'], d['n_pos']) for d in ait['days'].values()
             if d['n_pos'] and d['fixed']['recall'] is not None]
    point = sum(r * n for r, n in units) / sum(n for _, n in units)
    add(report, 'ait_exfil_recall', point,
        cluster_bootstrap(units, lambda s: (sum(r * n for r, n in s)
                                            / sum(n for _, n in s))),
        sum(n for _, n in units), 'four attack days, pooled')
    f_units = [(d['fixed']['fpr'], d['n_neg']) for d in ait['days'].values()
               if d['n_neg'] and d['fixed']['fpr'] is not None]
    point = sum(f * n for f, n in f_units) / sum(n for _, n in f_units)
    add(report, 'ait_exfil_fpr', point,
        cluster_bootstrap(f_units, lambda s: (sum(f * n for f, n in s)
                                              / sum(n for _, n in s))),
        sum(n for _, n in f_units), 'six days, pooled')

    # ---- C2 counts ----
    c2 = json.load(open(ROOT / 'results' / 'round488_c2_persistence'
                        / 'summary.json', encoding='utf-8'))
    add(report, 'ctu34_c2_recall', c2['selected']['recall'],
        wilson(int(round(c2['selected']['recall']
                         * c2['ctu34']['n_pos_windows'])),
               c2['ctu34']['n_pos_windows']), c2['ctu34']['n_pos_windows'],
        '160 positive windows, one capture')
    add(report, 'ctu34_c2_fpr', 0.0, wilson(0, c2['ctu34']['n_neg_windows']),
        c2['ctu34']['n_neg_windows'], '129 benign windows, one capture')
    add(report, 'idseval_c2_benign', 0.0,
        wilson(0, c2['idseval_benign']['n_entity_windows']),
        c2['idseval_benign']['n_entity_windows'],
        '4,648 benign windows, one benign capture')

    iot = json.load(open(ROOT / 'results' / 'round500_iot23_c2_blind'
                         / 'summary.json', encoding='utf-8'))
    cap = next(x for x in iot['captures']
               if x['capture'] == 'CTU-IoT-Malware-Capture-8-1')
    n_pos = cap['n_c2_windows']
    rec = cap['0.7']['recall']
    add(report, 'iot23_8_1_c2_recall', rec, wilson(int(round(rec * n_pos)),
                                                   n_pos), n_pos,
        '276 positive windows, one blind capture')
    # benign denominator for 8-1 is the number of negative rows used by the
    # rule; the summary reports 15 entity-windows in this capture.
    add(report, 'iot23_8_1_c2_benign', 0.0, wilson(0, 15), 15,
        '15 benign windows, one blind capture; wide upper bound')

    ton = json.load(open(ROOT / 'results' / 'round507_c2_external'
                         / 'summary.json', encoding='utf-8'))
    add(report, 'toniot_c2_recall', 0.0,
        wilson(0, ton['backdoor_scene']['positive_entity_windows']),
        ton['backdoor_scene']['positive_entity_windows'],
        '111 positive windows, one capture; failed')
    add(report, 'toniot_c2_benign', 0.0,
        wilson(0, ton['benign_scenes']['entity_windows']),
        ton['benign_scenes']['entity_windows'],
        '16,322 benign windows')

    dst = ROOT / 'results' / 'round509_statistics'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')

    lines = []
    for key, block in report.items():
        ci = block['ci95']
        ci_text = '---' if ci is None else f"[{ci[0]:.3f}, {ci[1]:.3f}]"
        lines.append(
            f"{key.replace('_', ' ')} & {block['point']:.3f} & "
            f"{ci_text} & {block['n']:,} & {block['unit']} \\\\")
    (dst / 'table_body.tex').write_text('\n'.join(lines) + '\n',
                                        encoding='utf-8')
    print('wrote', dst / 'summary.json')
    for key, block in report.items():
        print(key, block)


if __name__ == '__main__':
    main()
