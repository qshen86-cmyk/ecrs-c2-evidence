"""Round 517: multi-capture entity-trust enrichment.

Trust score = max(ECRS role scores) with the local benign CDF as reference,
no attack labels. We measure candidate-level enrichment: malicious fraction
in the top 5% by trust divided by the base malicious fraction.

Environments: UWF, CICIDS, CTU (entity windows); AIT-NDS UDP/TCP; IoT-SFC.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

from ecrs_role_q_sweep import features as role_features
from ecrs_role_q_sweep import pcts, scores as role_scores

ROLES = ('scanner', 'flooder', 'exfil', 'victim')


def enrichment(scores, malicious, frac=0.05):
    scores = np.asarray(scores, dtype=float)
    malicious = np.asarray(malicious, dtype=bool)
    if len(scores) == 0:
        return None
    k = max(int(round(frac * len(scores))), 1)
    thr = float(np.sort(scores)[-k - 1])
    top = scores > thr
    base = float(malicious.mean())
    top_prec = float(malicious[top].mean()) if top.any() else None
    return {'n': int(len(scores)), 'n_malicious': int(malicious.sum()),
            'base_rate': round(base, 5), 'top_n': int(top.sum()),
            'top_malicious': int(malicious[top].sum()),
            'top_precision': round(top_prec, 4) if top_prec is not None else None,
            'enrichment': round(top_prec / base, 3)
            if top_prec is not None and base > 0 else None}


def entity_csv():
    rows = list(csv.DictReader(open(
        ROOT / 'annotation' / 'entity_gt_windows.csv', encoding='utf-8')))
    by = defaultdict(list)
    for row in rows:
        by[row['dataset']].append(row)
    out = {}
    for ds, data in by.items():
        benign = [r for r in data if r['label'] == 'benign']
        ref = {k: np.sort(np.asarray([role_features(r)[k]
                                      for r in benign]))
               for k in role_features(benign[0])}
        scores, malicious = [], []
        for row in data:
            f = role_features(row)
            sc = role_scores(pcts(f, ref))
            scores.append(max(sc[r] for r in ROLES))
            malicious.append(row['label'] in ROLES)
        out[ds] = enrichment(scores, malicious)
    return out


def ait():
    spec = importlib.util.spec_from_file_location(
        'ait', ROOT / 'annotation' / 'ait_nds_exfil_scanner.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = {}
    for proto in ('udp', 'tcp'):
        flows = mod.read_udp() if proto == 'udp' else mod.read_tcp()
        benign_labels = mod.BENIGN_UDP if proto == 'udp' else mod.BENIGN_TCP
        ben = mod.window(flows, lambda lab: lab in benign_labels)
        ref = {k: np.sort(np.asarray([r[k] for r in ben.values()]))
               for k in mod.FEATS}
        allw = mod.window(flows, lambda lab: True)
        mal_keys = set()
        for flow in flows:
            w = int(flow['ts'] // mod.W)
            if flow['label'] in (mod.EXFIL | mod.SCAN | mod.CRACK):
                mal_keys.add((w, flow['src']))
        scores = [max(mod.scores(r, ref).values()) for r in allw.values()]
        malicious = [k in mal_keys for k in allw]
        out[proto] = enrichment(scores, malicious)
    return out


def iot_sfc():
    spec = importlib.util.spec_from_file_location(
        'sfc', ROOT / 'annotation' / 'iot_sfc_chain.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ben = [mod.feats(r, True) for r in pq.read_table(mod.BEN).to_pylist()]
    ref = {k: np.sort(np.asarray([r[k] for r in ben])) for k in mod.FEATS}
    types = {r['wi']: r for r in pq.read_table(mod.TYPES).to_pylist()}
    scores, malicious = [], []
    for r in pq.read_table(mod.ATK).to_pylist():
        meta = types.get(r['wi'])
        roles = []
        if meta:
            atypes = [a for a in (meta['atype'] or '').split(',') if a]
            roles = [mod.ROLE[a] for a in atypes if a in mod.ROLE]
        f = mod.feats(r)
        scores.append(max(mod.score(f, ref).values()))
        malicious.append(bool(roles))
    for r in pq.read_table(mod.BEN).to_pylist():
        f = mod.feats(r, True)
        scores.append(max(mod.score(f, ref).values()))
        malicious.append(False)
    return enrichment(scores, malicious)


def main():
    report = {'entity_csv': entity_csv(), 'ait': ait(),
              'iot_sfc': iot_sfc()}
    dst = ROOT / 'results' / 'round517_trust_enrichment'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=1))
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
