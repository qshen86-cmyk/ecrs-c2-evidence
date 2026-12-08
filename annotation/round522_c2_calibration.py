"""Round 522: local/conformal calibration of the C2 pair score.

Calibration sets:
  * CTU-IDSEVAL benign (shared, exposed)
  * IoT-23 Honeypot 5 (scenario-benign, 246 windows)
  * UWF benign weeks (cross-environment, exposed)

For each set we compute a conformal threshold at alpha in {0.01, 0.001},
then apply it to the 36-1/49-1/33-1 positive windows from Round519.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cr = load('cr', ROOT / 'annotation' / 'ctu34_chain_roles.py')
c2 = load('c2', ROOT / 'annotation' / 'c2_persistence_rule.py')
r521 = load('r521', ROOT / 'annotation' / 'round521_uwf_benign_c2_fpr.py')

HONEY = (ROOT / 'data' / 'external_public' / 'iot23_c2_blind_20261204' /
         'extracted' / 'CTU-Honeypot-Capture-5-1' / 'conn.log.labeled')


def scores_of(flows):
    return [r['score'] for r in c2.score_windows(flows)]


def conformal_threshold(cal_scores, alpha):
    n = len(cal_scores)
    if n == 0:
        return None
    k = max(int(np.floor(alpha * (n + 1))), 1)
    ordered = np.sort(np.asarray(cal_scores))[::-1]
    return float(ordered[min(k - 1, n - 1)])


def eval_positive(pos, thr):
    if not pos:
        return None
    alerted = [p for p in pos if p['score'] > thr]
    pair_hits = [p for p in alerted if p['pair_hit']]
    return {'threshold': round(thr, 4),
            'recall': round(len(alerted) / len(pos), 4),
            'pair_recall': round(len(pair_hits) / len(pos), 4),
            'attribution_precision': round(
                len(pair_hits) / max(len(alerted), 1), 4)
                if alerted else None,
            'alerted': len(alerted), 'n_pos': len(pos)}


def main():
    blind = json.load(open(
        ROOT / 'results' / 'round519_iot23_blind_c2' / 'summary.json',
        encoding='utf-8'))
    pos = {b['capture']: b.get('positive_scores', [])
           for b in blind['captures']}

    cal = {}
    ben_flows = cr.parse_conn(cr.BEN)
    cal['idseval'] = scores_of(ben_flows)
    cal['honeypot5'] = scores_of(cr.parse_detail(HONEY))
    for name, path in (
            ('uwf_2024-10-27', r521.FILES[0]),
            ('uwf_2025-05-18', r521.FILES[2])):
        cal[name] = scores_of(r521.flows_of(path))

    report = {'calibration': {}, 'positive': {}}
    for name, scores in cal.items():
        report['calibration'][name] = {
            'n': len(scores), 'mean': round(float(np.mean(scores)), 4),
            'q99': round(float(np.quantile(scores, 0.99)), 4),
            'q999': round(float(np.quantile(scores, 0.999)), 4),
            'max': round(float(np.max(scores)), 4),
            'nonzero': int(sum(1 for s in scores if s > 0))
        }
        for alpha in (0.01, 0.001):
            thr = conformal_threshold(scores, alpha)
            realized = sum(1 for s in scores if s > thr) / len(scores)
            key = f'{name}@{alpha}'
            report['calibration'][key] = {
                'threshold': round(thr, 4),
                'realized_fpr_on_cal': round(realized, 5)}
            for cap, rows in pos.items():
                if cap not in report['positive']:
                    report['positive'][cap] = {}
                report['positive'][cap][key] = eval_positive(rows, thr)

    dst = ROOT / 'results' / 'round522_c2_calibration'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
