"""Expand the trust C2-chain validation to three more CTU IoT captures.

The dual-chain result used only CTU-IDSEVAL-6 (2 malware captures). Here we
run the same frozen trust channel on CTU-IoT-Malware-Capture-20/21/34, whose
conn.log.labeled files carry per-flow Malicious/Benign labels.

Benign ECRS reference still comes from the IDSEVAL-6 benign capture. The C2
channel itself is label-free: IsolationForest trained on the warm prefix,
top-5% trust in the test part, earliest time-monotone chain.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _tpt_net_round452 import (
    TOP_QUANTILE, WARM_FRACTION, features, update, valid_role_flow,
)

ROOTS = [
    Path('data/external_public/ctu_idseval6_round73/extracted_zeek/zeek/'
         'ctu-idseval-6-malicious-malware-1.conn-labeled.log'),
    Path('data/external_public/ctu_idseval6_round73/extracted_zeek/zeek/'
         'ctu-idseval-6-malicious-malware-2.conn-labeled.log'),
    Path('results/round122_target_materialization_audit_20261119_v3/raw/'
         'CTU-IoT-Malware-Capture-20-1/conn.log.labeled'),
    Path('results/round122_target_materialization_audit_20261119_v3/raw/'
         'CTU-IoT-Malware-Capture-21-1/conn.log.labeled'),
    Path('results/round122_target_materialization_audit_20261119_v3/raw/'
         'CTU-IoT-Malware-Capture-34-1/conn.log.labeled'),
]
OUT = Path('results/round486_ctu_c2_expand')


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def parse_ctu(path):
    """Zeek conn.log with the CTU 'label   detailed-label' suffix."""
    fields, rows = None, []
    with path.open(encoding='utf-8', errors='replace') as fh:
        for line in fh:
            if line.startswith('#fields'):
                fields = line.rstrip('\n').split('\t')[1:]
                continue
            if line.startswith('#') or not fields:
                continue
            vals = line.rstrip('\n').split('\t')
            if len(vals) != len(fields):
                continue
            rec = dict(zip(fields, vals))
            # Two generator styles: separate tab columns (label at NF-2) or
            # the label glued into the last field as "-   Benign   -".
            label = rec.get('label', '').strip()
            if not label:
                tail = vals[-1].split()
                label = tail[1] if len(tail) >= 2 else ''
            src, dst = rec.get('id.orig_h', ''), rec.get('id.resp_h', '')
            ts = num(rec.get('ts'))
            if not ts or not src or not dst:
                continue
            rows.append({
                'ts': ts, 'src': src, 'sport': int(num(rec.get('id.orig_p'))),
                'dst': dst, 'dport': int(num(rec.get('id.resp_p'))),
                'proto': rec.get('proto', ''),
                'service': rec.get('service', ''),
                'duration': num(rec.get('duration')),
                'ob': num(rec.get('orig_bytes')),
                'rb': num(rec.get('resp_bytes')),
                'label': label, 'detail': '',
            })
    rows.sort(key=lambda r: r['ts'])
    return rows


def chain_earliest(flows, seed_ips, max_edges=8):
    links = [f for f in flows if f['src'] in seed_ips or f['dst'] in seed_ips]
    if not links:
        return []
    links.sort(key=lambda f: f['ts'])
    chain = [links[0]]
    nodes = {chain[0]['src'], chain[0]['dst']}
    used = {id(chain[0])}
    last_ts = chain[0]['ts']
    while len(chain) < max_edges:
        cand = [f for f in links if id(f) not in used and f['ts'] >= last_ts
                and (f['src'] in nodes or f['dst'] in nodes)]
        if not cand:
            break
        best = cand[0]
        chain.append(best)
        used.add(id(best))
        nodes |= {best['src'], best['dst']}
        last_ts = best['ts']
    return chain


def capname(path):
    return (path.stem if path.parent.name == 'zeek'
            else path.parent.name)


def run(path):
    flows = parse_ctu(path)
    n_mal = sum(1 for f in flows if f['label'] == 'Malicious')
    warm_n = max(int(len(flows) * WARM_FRACTION), 100)
    warm, test = flows[:warm_n], flows[warm_n:]
    mem, X = {}, []
    for f in warm:
        vec, _ = features(f, mem)
        X.append(vec)
        update(f, mem)
    X = np.asarray(X, dtype=float)
    if len(X) < 10 or len(test) < 10:
        return {'capture': capname(path), 'error': 'too few flows',
                'n_flows': len(flows)}
    iso = IsolationForest(n_estimators=100, random_state=0,
                          contamination='auto', n_jobs=-1).fit(X)
    w_anom = -iso.score_samples(X)
    mu, sd = float(w_anom.mean()), float(w_anom.std() or 1.0)
    Xt, meta, ft = [], [], []
    for f in test:
        vec, m = features(f, mem)
        Xt.append(vec)
        meta.append(m)
        ft.append(f)
        update(f, mem)
    anom = -iso.score_samples(np.asarray(Xt, dtype=float))
    trust = []
    for a, m in zip(anom, meta):
        novelty = m['peer_new'] + m['port_new'] + m['service_new']
        fanout = min(m['ports60'] / 20.0, 1.0) + min(m['peers60'] / 10.0, 1.0)
        beacon = 1.0 if (m['repeat'] >= 3 and m['ob'] < 500
                         and m['cv'] < 1.0) else 0.0
        exfil = 1.0 if (m['external'] and m['ob'] > 1e5
                        and m['ob'] > 5 * (m['rb'] + 1)) else 0.0
        trust.append((a - mu) / sd + 0.5 * novelty + 0.5 * fanout
                     + beacon + exfil)
    trust = np.asarray(trust)
    q = float(np.quantile(trust, TOP_QUANTILE))
    cand = [(f, t) for f, t in zip(test, trust)
            if t >= q and valid_role_flow(f)]
    if not cand:
        return {'capture': capname(path), 'c2_chain_len': 0,
                'c2_precision': None, 'n_flows': len(flows),
                'n_malicious': n_mal, 'n_candidates': 0}
    flows_c = [f for f, _ in cand]
    cand_prec = sum(1 for f in flows_c if f['label'] == 'Malicious') / len(flows_c)
    base = sum(1 for f in test if f['label'] == 'Malicious') / max(len(test), 1)
    early = chain_earliest(flows_c, {flows_c[0]['src']})
    top_flow = max(cand, key=lambda x: x[1])[0]
    top = chain_earliest(flows_c, {top_flow['src']})
    def prec(ch):
        return (round(sum(1 for f in ch if f['label'] == 'Malicious')
                      / len(ch), 4) if ch else None)

    # Entity-level trust: the bank-risk unit is the entity, not one flow.
    # Aggregate max trust per IP over the test part; measure the purity of the
    # flows touching the top entity (both directions).
    ent_trust, ent_labels = {}, {}
    for f, t in zip(test, trust):
        for ip in (f['src'], f['dst']):
            ent_trust[ip] = max(ent_trust.get(ip, -1e9), float(t))
            ent_labels.setdefault(ip, []).append(f['label'])
    ranked = sorted(ent_trust, key=lambda ip: -ent_trust[ip])
    def purity(ip):
        labs = ent_labels[ip]
        return round(sum(1 for x in labs if x == 'Malicious') / len(labs), 4)
    top1 = ranked[0] if ranked else None
    top3 = ranked[:3]
    top3_flows = [l for ip in top3 for l in ent_labels[ip]]
    return {
        'capture': capname(path), 'n_flows': len(flows),
        'n_malicious': n_mal,
        'malicious_fraction': round(n_mal / len(flows), 4),
        'test_malicious_fraction': round(base, 4),
        'n_candidates': len(cand),
        'candidate_precision': round(cand_prec, 4),
        'candidate_lift': round(cand_prec / base, 2) if base else None,
        'c2_chain_len_earliest': len(early),
        'c2_precision_earliest': prec(early),
        'c2_chain_len_top': len(top),
        'c2_precision_top': prec(top),
        'chain_labels_top': [f['label'] for f in top],
        'top_entity': top1,
        'top_entity_n_flows': len(ent_labels[top1]) if top1 else 0,
        'top_entity_precision': purity(top1) if top1 else None,
        'top_entity_lift': (round(purity(top1) / base, 2)
                            if top1 and base else None),
        'top3_entity_precision': (round(sum(1 for x in top3_flows
                                           if x == 'Malicious')
                                       / len(top3_flows), 4)
                                  if top3_flows else None),
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = [run(p) for p in ROOTS]
    for r in rows:
        print(json.dumps(r, ensure_ascii=False), flush=True)
    pe = [r['c2_precision_earliest'] for r in rows
          if r.get('c2_precision_earliest') is not None]
    pt = [r['c2_precision_top'] for r in rows
          if r.get('c2_precision_top') is not None]
    pc = [r['candidate_precision'] for r in rows
          if r.get('candidate_precision') is not None]
    summary = {
        'top_quantile': TOP_QUANTILE, 'warm_fraction': WARM_FRACTION,
        'captures': rows,
        'mean_chain_precision_earliest': round(float(np.mean(pe)), 4) if pe else None,
        'mean_chain_precision_top': round(float(np.mean(pt)), 4) if pt else None,
        'mean_candidate_precision': round(float(np.mean(pc)), 4) if pc else None,
        'mean_top_entity_precision': round(float(np.mean(
            [r['top_entity_precision'] for r in rows
             if r.get('top_entity_precision') is not None])), 4)
        if any(r.get('top_entity_precision') is not None for r in rows) else None,
        'n_captures_with_chain': len(pe),
    }
    (OUT / 'summary.json').write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    print('SUMMARY', json.dumps({k: v for k, v in summary.items()
                                 if k != 'captures'}, ensure_ascii=False))


if __name__ == '__main__':
    main()
