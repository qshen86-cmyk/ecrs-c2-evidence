"""AIT-NDS warmup admissibility audit (Round 504).

The median-shift rule failed on AIT because the first day is not a benign
warmup. This audit asks a narrower question: can the contamination be detected
from unlabeled scores alone?

It reports, per day:
  * entity-window count and per-window flow rate,
  * fraction of entity-windows with score >= 0.95,
  * mass in the narrow band [0.95, 0.98] (the attack score band),
  * post-hoc label facts: fraction of 5-min windows containing any exfil flow.

The label facts are audit-only; they are not inputs to any rule. The conclusion
is written in docs/ROUND504_WARMUP_ADMISSIBILITY.md.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import warmup_admissibility as wa

spec = importlib.util.spec_from_file_location(
    'ait', ROOT / 'annotation' / 'ait_nds_exfil_scanner.py')
ait = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ait)


def uwf2025_warmup():
    """Pure-benign control: first half of the 2025-05-18 week."""
    spec = importlib.util.spec_from_file_location(
        'uwf25', ROOT / 'annotation' / 'ecrs_uwf2025_holdout.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rows = []
    for path in sorted(mod.ROOT.glob('*.parquet')):
        if '2025-05-18' in path.name:
            rows += mod.windows_for(path)
    windows = sorted({r['window'] for r in rows})
    cut = set(windows[:max(len(windows) // 2, 1)])
    warm = [r for r in rows if r['window'] in cut]
    ref = {k: np.sort(np.asarray([mod.fnum(r, k) for r in warm]))
           for k in mod.FEATS}

    def pct(key, value):
        arr = ref[key]
        return float(np.searchsorted(arr, value, side='left')) / len(arr)

    def exfil(row):
        return (0.5 * pct('bytes_out', mod.fnum(row, 'bytes_out'))
                + 0.3 * pct('bytes_per_flow',
                            mod.fnum(row, 'bytes_per_flow'))
                + 0.2 * (1 - pct('resp_ratio', mod.fnum(row, 'resp_ratio'))))

    def scanner(row):
        return max(pct('ports_out', mod.fnum(row, 'ports_out')),
                   pct('peers_out', mod.fnum(row, 'peers_out')))

    return {
        'n_warmup_entity_windows': len(warm),
        'exfil': wa.admissibility([exfil(r) for r in warm]),
        'scanner': wa.admissibility([scanner(r) for r in warm]),
    }


def main():
    flows = ait.read_udp()
    ben = ait.window(flows, lambda lab: lab in ait.BENIGN_UDP)
    ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
           for k in ait.FEATS}
    allw = ait.window(flows, lambda lab: True)
    gt = {(int(f['ts'] // ait.W), f['src']) for f in flows
          if f['label'] in ait.EXFIL}

    per_day_scores = defaultdict(list)
    per_window = defaultdict(lambda: {'entities': 0, 'flows': 0, 'exfil': 0})
    for key, row in allw.items():
        window, src = key
        day = datetime.utcfromtimestamp(window * ait.W).strftime('%Y-%m-%d')
        score = ait.scores(row, ref)['exfil']
        per_day_scores[day].append(score)
        per_window[window]['entities'] += 1
        per_window[window]['exfil'] += int(key in gt)
    for flow in flows:
        window = int(flow['ts'] // ait.W)
        per_window[window]['flows'] += 1

    report = {'window_s': ait.W, 'days': {}}
    for day, scores in sorted(per_day_scores.items()):
        windows = sorted(w for w in per_window
                         if datetime.utcfromtimestamp(
                             w * ait.W).strftime('%Y-%m-%d') == day)
        flows_per_window = [per_window[w]['flows'] for w in windows]
        entities_per_window = [per_window[w]['entities'] for w in windows]
        attack_windows = sum(1 for w in windows if per_window[w]['exfil'] > 0)
        values = np.asarray(scores)
        report['days'][day] = {
            'n_entity_windows': len(values),
            'n_windows': len(windows),
            'attack_entity_windows': int(sum(1 for k in gt
                                             if k[0] in set(windows))),
            'attack_window_fraction': round(
                attack_windows / max(len(windows), 1), 4),
            'flows_per_window_median': float(np.median(flows_per_window)),
            'flows_per_window_mean': round(float(np.mean(flows_per_window)), 2),
            'entities_per_window_median': float(
                np.median(entities_per_window)),
            'score_ge_0.95_fraction': round(float(np.mean(values >= 0.95)), 4),
            'band_0.95_0.98_mass': round(
                float(np.mean((values >= 0.95) & (values <= 0.98))), 4),
            'score_quantiles': {
                str(q): round(float(np.quantile(values, q)), 4)
                for q in (0.5, 0.9, 0.95, 0.99)},
            'admissibility': wa.admissibility(values),
        }
        print(day, json.dumps(report['days'][day], ensure_ascii=False),
              flush=True)

    report['uwf2025_warmup'] = uwf2025_warmup()
    print('uwf2025', json.dumps(report['uwf2025_warmup'],
                                ensure_ascii=False), flush=True)

    dst = ROOT / 'results' / 'round504_ait_warmup_audit'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
