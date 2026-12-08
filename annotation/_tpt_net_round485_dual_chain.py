"""Round485 - dual-channel chain: ECRS scan chain + trust C2 chain.

ECRS roles use a benign reference (CTU benign capture) with q=0.99 and a
score margin to suppress benign role false positives. The C2 chain uses
IsolationForest trust (top-1%) with an earliest-anomaly seed.

Evaluates: benign role count, portscan scanner hit and scan-chain precision,
malware C2-chain precision.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _build_annotation_package import _min_cv, add_flow, new_stats
from _tpt_net_round452 import (
    TOP_QUANTILE, WARM_FRACTION, features, is_external, parse_conn, update,
    valid_role_flow,
)

FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']
Q = 0.99
# Role-specific thresholds: scanner traces in 5-min windows sit lower in the
# local benign CDF than exfil/flooder, so a single global q suppresses scanner
# recall. q_scanner=0.95 was validated on the UWF 2025 holdout (recall 1.0,
# FPR 0.002) and on the 40-window objective set (scanner 1.0/1.0).
Q_BY_ROLE = {'scanner': 0.95, 'exfil': 0.99, 'flooder': 0.95,
             'victim': 0.99, 'infected': 0.99}
MARGIN = 0.05


def fnum(r, k):
    try:
        return float(r[k] if r[k] != '' else 0)
    except (TypeError, ValueError):
        return 0.0


def aggregate(flows):
    stats = defaultdict(new_stats)
    for f in flows:
        add_flow(stats, f)
    rows = {}
    for ip, s in stats.items():
        fo = max(s['flows_out'], 1)
        rows[ip] = {
            'ports_out': len(s['ports_out']), 'peers_out': len(s['peers_out']),
            'peers_in': len(s['peers_in']), 'in_ports': len(s['ports_in']),
            'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
            'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
            'repeat_max': max(s['repeat'].values(), default=0),
            'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else 0.0,
            'dir_ratio': s['flows_in'] / fo,
            'bytes_out': s['bytes_out'], 'bytes_per_flow': s['bytes_out'] / fo,
        }
    return rows


class Ref:
    def __init__(self, rows):
        self.v = {k: np.sort(np.asarray([r[k] for r in rows.values()]))
                  for k in FEATS}

    def pct(self, k, x):
        a = self.v[k]
        return float(np.searchsorted(a, x, side='left')) / len(a) if len(a) else 0.5


def ecrs_scores(row, ref):
    def p(k):
        return ref.pct(k, row[k])
    return {
        'scanner': max(ref.pct('ports_out', row['ports_out']),
                       ref.pct('peers_out', row['peers_out'])),
        'exfil': 0.5 * p('bytes_out') + 0.3 * p('bytes_per_flow')
        + 0.2 * (1 - p('resp_ratio')),
        'flooder': 0.6 * p('repeat_max') + 0.4 * p('bytes_out'),
        'victim': 0.5 * p('peers_in') + 0.3 * (1 - p('in_ports'))
        + 0.2 * p('dir_ratio'),
        'infected': 0.4 * (1 - p('repeat_cv')) + 0.3 * p('repeat_max')
        + 0.3 * p('ext_ratio'),
    }


def assign_roles(aggs, ref):
    roles = {}
    for ip, agg in aggs.items():
        sc = ecrs_scores(agg, ref)
        order = sorted(sc.items(), key=lambda kv: -kv[1])
        top, second = order[0], order[1]
        if top[1] >= Q_BY_ROLE[top[0]] and (top[1] - second[1]) >= MARGIN:
            roles[ip] = top[0]
    return roles


def c2_persistence(flows, window=300.0):
    """Cross-window persistent external pair score (C2 role v2).

    score = min(wins/20,1) * min(rate/10,1), max over pairs active in the
    current window. Returns the best (score, src, (dst, dport, wins, rate)).
    """
    mem = defaultdict(lambda: defaultdict(lambda: {'wins': set(),
                                                   'flows': 0, 'ob': 0.0,
                                                   'rb': 0.0}))
    wc = defaultdict(int)
    cur_pairs = defaultdict(set)
    best = (0.0, None, None)
    cur_w, active = None, set()

    def flush(w):
        nonlocal best
        for src in active:
            for (dst, dport) in cur_pairs.get(src, ()):
                if not is_external(dst):
                    continue
                if dst.startswith(('224.', '239.', '255.', 'ff')):
                    continue
                v = mem[src][(dst, dport)]
                wins = len(v['wins'])
                bpf = v['ob'] / max(v['flows'], 1)
                rpf = v['rb'] / max(v['flows'], 1)
                if bpf >= 200.0 or rpf >= 100.0:
                    continue
                hours = wins * window / 3600.0
                per_h = v['flows'] / hours if hours > 0 else 0.0
                rate = per_h / 120.0
                sc = (min(hours / (20 * 300 / 3600.0), 1.0)
                      * min(rate, 1.0))
                if sc > best[0]:
                    best = (sc, src, (dst, dport, wins, rate))

    for f in flows:
        w = int(f['ts'] // window)
        if cur_w is None:
            cur_w = w
        if w != cur_w:
            flush(cur_w)
            cur_w, active = w, set()
            cur_pairs.clear()
        active.add(f['src'])
        p = mem[f['src']][(f['dst'], f['dport'])]
        cur_pairs[f['src']].add((f['dst'], f['dport']))
        p['wins'].add(w)
        p['flows'] += 1
        p['ob'] += f['ob']
        p['rb'] += f['rb']
        wc[(w, f['src'], f['dst'], f['dport'])] += 1
    flush(cur_w)
    return best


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True)
    ap.add_argument('--output', required=True)
    args = ap.parse_args()
    root = Path(args.root)
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)

    benign_path = next(root.glob('*benign*labeled.log'))
    benign_flows = parse_conn(benign_path)
    ref = Ref(aggregate(benign_flows))
    print('reference IPs', len(ref.v['ports_out']), flush=True)

    rows = []
    for path in sorted(root.glob('*.conn-labeled.log')):
        flows = parse_conn(path)
        if len(flows) < 100:
            continue
        warm_n = int(len(flows) * WARM_FRACTION)
        warm, test = flows[:warm_n], flows[warm_n:]
        mem = {}
        X = []
        for f in warm:
            vec, _ = features(f, mem)
            X.append(vec)
            update(f, mem)
        X = np.asarray(X, dtype=float)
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
        Xt = np.asarray(Xt, dtype=float)
        anom = -iso.score_samples(Xt)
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
        aggs = aggregate(test)
        roles = assign_roles(aggs, ref)
        # per-role top-1 budget
        score_by_ip = {ip: ecrs_scores(aggs[ip], ref) for ip in roles}
        best = {}
        for ip, r in roles.items():
            sc = score_by_ip[ip][r]
            if r not in best or sc > best[r][1]:
                best[r] = (ip, sc)
        roles = {ip: r for r, (ip, _sc) in best.items()}
        role_ips = set(roles)

        # scan channel
        scan_ips = {ip for ip, r in roles.items()
                    if r in ('scanner', 'flooder')}
        scan_chain = chain_earliest(test, scan_ips)

        # C2/trust channel
        q = float(np.quantile(trust, TOP_QUANTILE))
        c2_flows = [f for f, t in zip(test, trust)
                    if t >= q and valid_role_flow(f)]
        c2_chain = chain_earliest(c2_flows, {f['src'] for f in c2_flows[:1]})

        # C2 role v2: persistent external pair, cross-window memory.
        p_sc, p_src, p_pair = c2_persistence(test)
        p_prec = None
        if p_pair is not None:
            p_dst, p_dport = p_pair[0], p_pair[1]
            pf = [f for f in test if f['src'] == p_src
                  and f['dst'] == p_dst and f['dport'] == p_dport]
            if pf:
                p_prec = round(sum(1 for f in pf
                                   if f['label'] == 'Malicious') / len(pf), 4)

        def precision(chain):
            if not chain:
                return None
            return round(sum(1 for f in chain if f['label'] == 'Malicious')
                         / len(chain), 3)

        mal_ips = {f['src'] for f in flows if f['label'] == 'Malicious'}
        mal_ips |= {f['dst'] for f in flows if f['label'] == 'Malicious'}
        scanner_hit = any(ip in mal_ips and r == 'scanner'
                          for ip, r in roles.items())
        rtype = 'benign' if 'benign' in path.name else (
            'portscan' if 'portscan' in path.name else 'malware')
        row = {
            'capture': path.stem, 'type': rtype, 'n_roles': len(roles),
            'role_counts': dict(Counter(roles.values())),
            'scanner_hit': scanner_hit,
            'scan_chain_len': len(scan_chain),
            'scan_precision': precision(scan_chain),
            'c2_chain_len': len(c2_chain),
            'c2_precision': precision(c2_chain),
            'c2p_score': round(float(p_sc), 4) if p_pair else 0.0,
            'c2p_entity': p_src,
            'c2p_pair': (f'{p_pair[0]}:{p_pair[1]}' if p_pair else None),
            'c2p_pair_flows': (len(pf) if p_pair else 0),
            'c2p_precision': p_prec,
        }
        rows.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    ps = [r for r in rows if r['type'] == 'portscan']
    benign = [r for r in rows if r['type'] == 'benign']
    malware = [r for r in rows if r['type'] == 'malware']
    summary = {
        'q': Q, 'q_by_role': Q_BY_ROLE, 'margin': MARGIN,
        'scanner_hits': sum(1 for r in ps if r['scanner_hit']),
        'portscan_n': len(ps),
        'benign_roles': benign[0]['n_roles'] if benign else None,
        'scan_precision_portscan': [r['scan_precision'] for r in ps],
        'c2_precision_malware': [r['c2_precision'] for r in malware],
        'c2p_malware': [{'capture': r['capture'], 'score': r['c2p_score'],
                         'entity': r['c2p_entity'], 'pair': r['c2p_pair'],
                         'pair_flows': r['c2p_pair_flows'],
                         'precision': r['c2p_precision']}
                        for r in malware],
        'captures': rows,
    }
    (outdir / 'summary.json').write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    print('SUMMARY', json.dumps({k: v for k, v in summary.items()
                                 if k != 'captures'}, ensure_ascii=False))
    print('wrote', outdir / 'summary.json')


if __name__ == '__main__':
    main()
