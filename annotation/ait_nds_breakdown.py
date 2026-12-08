"""Per-label breakdown of the AIT-NDS blind test.

Explains two aggregate results:
  * why exfil recall collapses between q=0.95 and q=0.99 (score quantiles);
  * which scan labels the scanner rule catches (host discovery vs web scans).
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
spec = importlib.util.spec_from_file_location(
    'ait', 'annotation/ait_nds_exfil_scanner.py')
ait = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ait)


def main():
    out = {}
    # ---- UDP exfil ----
    flows = ait.read_udp()
    ben = ait.window(flows, lambda lab: lab in ait.BENIGN_UDP)
    ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
           for k in ait.FEATS}
    allw = ait.window(flows, lambda lab: True)
    gt = {(int(f['ts'] // ait.W), f['src']) for f in flows
          if f['label'] in ait.EXFIL}
    ps = np.asarray([ait.scores(allw[k], ref)['exfil']
                     for k in gt if k in allw])
    ns = np.asarray([ait.scores(r, ref)['exfil'] for k, r in allw.items()
                     if k not in gt])
    out['exfil_scores'] = {
        'n_pos': int(len(ps)),
        'pos_q': {str(q): round(float(np.quantile(ps, q)), 4)
                  for q in (0.1, 0.5, 0.9, 0.95, 0.99, 1.0)},
        'benign_q': {str(q): round(float(np.quantile(ns, q)), 4)
                     for q in (0.95, 0.99, 0.999)},
    }

    # ---- TCP scanner per label ----
    flows = ait.read_tcp()
    ben = ait.window(flows, lambda lab: lab in ait.BENIGN_TCP)
    ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
           for k in ait.FEATS}
    allw = ait.window(flows, lambda lab: True)
    per = defaultdict(list)
    for f in flows:
        if f['label'] in ait.SCAN:
            k = (int(f['ts'] // ait.W), f['src'])
            if k in allw:
                per[f['label']].append(ait.scores(allw[k], ref)['scanner'])
    out['scanner_per_label'] = {
        lab: {'n': len(v), 'recall@0.95': round(float(np.mean(
            np.asarray(v) >= 0.95)), 3), 'recall@0.99': round(float(
            np.mean(np.asarray(v) >= 0.99)), 3)}
        for lab, v in per.items()}

    Path('results/round490_ait_nds_blind/breakdown.json').write_text(
        json.dumps(out, indent=2), encoding='utf-8')
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    main()
