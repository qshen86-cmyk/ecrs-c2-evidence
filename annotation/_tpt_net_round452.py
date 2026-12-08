"""Round451 - TPT-Net: temporal provenance trust on labeled network flows.

Frozen rules: docs/PREREGISTRATION_TPT_NET_ROUND451_20261201.md
    * streaming per-IP behavior memory; novelty judged before the event
    * IsolationForest trained on the first 20% of each capture (no labels)
    * trust = z(anomaly) + novelty/fanout/beacon/exfil evidence
    * roles from top-5% trust flows; chain via time-monotone extension

Labels are used only after scoring, for evaluation.
"""
from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter, defaultdict, deque
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score

SEED = 0
WARM_FRACTION = 0.20
TOP_QUANTILE = 0.95
FANOUT_WINDOW = 60.0
N_FEATURES = 15


def is_external(ip: str) -> bool:
    if not ip:
        return False
    if ip.startswith(('10.', '192.168.', '127.', '169.254.')):
        return False
    if ip.startswith('172.'):
        try:
            second = int(ip.split('.')[1])
            if 16 <= second <= 31:
                return False
        except ValueError:
            pass
    if ':' in ip:
        low = ip.lower()
        if low.startswith(('fe80', 'fc', 'fd', '::1')) or low == '::':
            return False
        return True
    return True


def num(value):
    if value in ('', '-', '(empty)'):
        return 0.0
    try:
        return float(value)
    except ValueError:
        return 0.0


def parse_conn(path: Path):
    fields = None
    rows = []
    with path.open(encoding='utf-8', errors='replace') as fh:
        for line in fh:
            if line.startswith('#fields'):
                fields = line.rstrip('\n').split('\t')[1:]
                continue
            if line.startswith('#'):
                continue
            if not fields:
                continue
            values = line.rstrip('\n').split('\t')
            if len(values) != len(fields):
                continue
            rec = dict(zip(fields, values))
            ts = num(rec.get('ts'))
            src = rec.get('id.orig_h', '')
            dst = rec.get('id.resp_h', '')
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
                'label': rec.get('label', ''),
                'detail': rec.get('detailedlabel', ''),
            })
    rows.sort(key=lambda r: r['ts'])
    return rows


class IPMemory:
    __slots__ = ('last', 'peers', 'ports', 'services', 'pairs', 'ivals',
                 'fan', 'n')

    def __init__(self):
        self.last = None
        self.peers = set()
        self.ports = set()
        self.services = set()
        self.pairs = Counter()
        self.ivals = defaultdict(list)
        self.fan = deque()
        self.n = 0

    def fanout(self, ts):
        while self.fan and ts - self.fan[0][0] > FANOUT_WINDOW:
            self.fan.popleft()
        peers = {d for _, d, _ in self.fan}
        ports = {p for _, _, p in self.fan}
        return len(peers), len(ports)


def features(flow, mem):
    src_mem = mem.get(flow['src'])
    peer_new = 1.0 if (src_mem is None or flow['dst'] not in src_mem.peers) else 0.0
    port_new = 1.0 if (src_mem is None or flow['dport'] not in src_mem.ports) else 0.0
    service_new = 1.0 if (src_mem is None or
                          (flow['service'] not in src_mem.services)) else 0.0
    if src_mem:
        peers60, ports60 = src_mem.fanout(flow['ts'])
        pair = (flow['dst'], flow['dport'])
        repeat = src_mem.pairs[pair]
        ivals = src_mem.ivals.get(pair, [])
        if len(ivals) >= 3:
            mean = sum(ivals) / len(ivals)
            var = sum((x - mean) ** 2 for x in ivals) / len(ivals)
            cv = math.sqrt(var) / mean if mean > 0 else 0.0
        else:
            cv = 0.0
    else:
        peers60 = ports60 = 0
        repeat = 0
        cv = 0.0
    external = 1.0 if is_external(flow['dst']) else 0.0
    internal_src = 1.0 if not is_external(flow['src']) else 0.0
    asym = math.log1p(flow['ob'] / (flow['rb'] + 1.0))
    vec = [
        math.log1p(flow['ob']), math.log1p(flow['rb']),
        math.log1p(flow['duration']), external, internal_src,
        peer_new, port_new, service_new,
        float(peers60), float(ports60), float(repeat), cv, asym,
        1.0 if flow['proto'] == 'tcp' else 0.0,
        1.0 if flow['proto'] == 'udp' else 0.0,
    ]
    return vec, {
        'peer_new': peer_new, 'port_new': port_new, 'service_new': service_new,
        'ports60': ports60, 'peers60': peers60, 'repeat': repeat, 'cv': cv,
        'external': external, 'ob': flow['ob'], 'rb': flow['rb'],
    }


def update(flow, mem):
    m = mem.setdefault(flow['src'], IPMemory())
    pair = (flow['dst'], flow['dport'])
    if m.last is not None:
        m.ivals[pair].append(flow['ts'] - m.last)
        if len(m.ivals[pair]) > 5:
            m.ivals[pair] = m.ivals[pair][-5:]
    m.last = flow['ts']
    m.peers.add(flow['dst'])
    m.ports.add(flow['dport'])
    m.services.add(flow['service'])
    m.pairs[pair] += 1
    m.fan.append((flow['ts'], flow['dst'], flow['dport']))
    m.n += 1


def valid_role_flow(f):
    if ':' in f['src'] or ':' in f['dst']:
        return False
    for ip in (f['src'], f['dst']):
        if ip.startswith(('224.', '239.', '169.254.')):
            return False
    return is_external(f['src']) or is_external(f['dst'])


def _cv(values):
    if len(values) < 3:
        return 0.0
    vals = sorted(values)
    ivals = [b - a for a, b in zip(vals, vals[1:]) if b > a]
    if len(ivals) < 2:
        return 0.0
    mean = sum(ivals) / len(ivals)
    if mean <= 0:
        return 0.0
    var = sum((x - mean) ** 2 for x in ivals) / len(ivals)
    return math.sqrt(var) / mean


def assign_roles(anomalous):
    out_by = defaultdict(list)
    in_by = defaultdict(list)
    for f in anomalous:
        out_by[f['src']].append(f)
        in_by[f['dst']].append(f)
    roles = {}
    # scanner first (highest priority)
    for ip, flows in out_by.items():
        ports = {f['dport'] for f in flows}
        med_ob = float(np.median([f['ob'] for f in flows])) if flows else 0.0
        if len(ports) >= 10 and med_ob < 200:
            roles[ip] = 'scanner'
    # c2 pairs: internal -> external, repeated, small, regular
    pair_flows = defaultdict(list)
    for f in anomalous:
        if not is_external(f['src']) and is_external(f['dst']):
            pair_flows[(f['src'], f['dst'], f['dport'])].append(f)
    c2_peers, infected = set(), set()
    for (src, dst, dport), vals in pair_flows.items():
        if len(vals) < 5:
            continue
        mean_ob = float(np.mean([f['ob'] for f in vals]))
        cv = _cv([f['ts'] for f in vals])
        if mean_ob < 500 and cv < 1.0:
            c2_peers.add(dst)
            infected.add(src)
    for ip in c2_peers:
        roles.setdefault(ip, 'c2')
    for ip in infected:
        roles.setdefault(ip, 'infected')
    # exfil
    for ip, flows in out_by.items():
        if is_external(ip):
            continue
        ext = [f for f in flows if is_external(f['dst'])]
        out_bytes = sum(f['ob'] for f in ext)
        in_bytes = sum(f['rb'] for f in ext)
        if out_bytes > 1e6 and out_bytes > 10 * (in_bytes + 1):
            roles.setdefault(ip, 'exfil')
    # relay
    for ip in set(out_by) | set(in_by):
        if is_external(ip):
            continue
        ext_in = [f for f in in_by.get(ip, []) if is_external(f['src'])]
        ext_out = [f for f in out_by.get(ip, []) if is_external(f['dst'])]
        if ext_in and ext_out and max(f['ts'] for f in ext_out) > min(f['ts'] for f in ext_in):
            roles.setdefault(ip, 'relay')
    # victim
    for ip, flows in in_by.items():
        if is_external(ip):
            continue
        ext_in = [f for f in flows if is_external(f['src'])]
        if len(ext_in) >= 5 and len({f['dport'] for f in ext_in}) <= 3:
            roles.setdefault(ip, 'victim')
    return roles


def extract_chain(anomalous, trust_by_flow):
    if not anomalous:
        return []
    tmap = {id(f): t for f, t in zip(anomalous, trust_by_flow)}
    score = defaultdict(float)
    for f, t in zip(anomalous, trust_by_flow):
        score[f['src']] += t
        score[f['dst']] += t
    seed = max(score, key=score.get)
    involving = [f for f in anomalous if seed in (f['src'], f['dst'])]
    involving.sort(key=lambda f: f['ts'])
    chain = [involving[0]]
    nodes = {chain[0]['src'], chain[0]['dst']}
    used = {id(chain[0])}
    last_ts = chain[0]['ts']
    while len(chain) < 8:
        candidates = [f for f in anomalous
                      if id(f) not in used and f['ts'] >= last_ts
                      and (f['src'] in nodes or f['dst'] in nodes)]
        if not candidates:
            break
        best = max(candidates, key=lambda f: tmap[id(f)])
        chain.append(best)
        used.add(id(best))
        nodes |= {best['src'], best['dst']}
        last_ts = best['ts']
    return chain


def capture_type(path: Path):
    name = path.stem
    if 'benign' in name:
        return 'benign'
    if 'portscan' in name:
        return 'portscan'
    return 'malware'


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True)
    ap.add_argument('--output', required=True)
    args = ap.parse_args()
    root = Path(args.root)
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)

    results = []
    for path in sorted(root.glob('*.conn-labeled.log')):
        flows = parse_conn(path)
        if len(flows) < 100:
            continue
        warm_n = int(len(flows) * WARM_FRACTION)
        warm, test = flows[:warm_n], flows[warm_n:]
        mem = {}
        Xwarm = []
        for f in warm:
            vec, _ = features(f, mem)
            Xwarm.append(vec)
            update(f, mem)
        Xwarm = np.asarray(Xwarm, dtype=float)
        model = IsolationForest(n_estimators=100, random_state=SEED,
                                contamination='auto', n_jobs=-1)
        model.fit(Xwarm)
        warm_anom = -model.score_samples(Xwarm)
        mu, sigma = float(warm_anom.mean()), float(warm_anom.std() or 1.0)

        Xtest, meta, flows_test = [], [], []
        for f in test:
            vec, m = features(f, mem)
            Xtest.append(vec)
            meta.append(m)
            flows_test.append(f)
            update(f, mem)
        Xtest = np.asarray(Xtest, dtype=float)
        anom = -model.score_samples(Xtest)
        trust = []
        for z, m in zip(anom, meta):
            zz = (z - mu) / sigma
            novelty = m['peer_new'] + m['port_new'] + m['service_new']
            fanout = min(m['ports60'] / 20.0, 1.0) + min(m['peers60'] / 10.0, 1.0)
            beacon = 1.0 if (m['repeat'] >= 3 and m['ob'] < 500
                             and m['cv'] < 1.0) else 0.0
            exfil = 1.0 if (m['external'] and m['ob'] > 1e5
                            and m['ob'] > 5 * (m['rb'] + 1)) else 0.0
            trust.append(zz + 0.5 * novelty + 0.5 * fanout
                         + 1.0 * beacon + 1.0 * exfil)
        trust = np.asarray(trust)

        labels = np.array([1 if f['label'] == 'Malicious' else 0
                           for f in flows_test])
        ctype = capture_type(path)
        row = {'capture': path.stem, 'type': ctype,
               'flows': len(flows), 'test_flows': len(test),
               'malicious_flows': int(labels.sum()),
               'warm_anom_mean': round(mu, 3), 'warm_anom_std': round(sigma, 3)}
        if labels.sum() > 0 and labels.sum() < len(labels):
            row['ap'] = round(float(average_precision_score(labels, trust)), 3)
            row['auroc'] = round(float(roc_auc_score(labels, trust)), 3)
        else:
            row['ap'] = None
            row['auroc'] = None

        ip_score = defaultdict(float)
        for f, t in zip(flows_test, trust):
            ip_score[f['src']] += float(t)
            ip_score[f['dst']] += float(t)
        rank = sorted(ip_score.items(), key=lambda kv: -kv[1])
        mal_ips = set()
        for f in flows_test:
            if f['label'] == 'Malicious':
                mal_ips.add(f['src'])
                mal_ips.add(f['dst'])
        row['malicious_ips'] = len(mal_ips)
        row['ip_top1'] = bool(rank and rank[0][0] in mal_ips)
        row['ip_top5'] = bool(rank and any(ip in mal_ips
                                           for ip, _ in rank[:5]))

        q = float(np.quantile(trust, TOP_QUANTILE))
        idx = [i for i, t in enumerate(trust) if t >= q]
        anomalous_all = [flows_test[i] for i in idx]
        atrust_all = [float(trust[i]) for i in idx]
        pairs = [(f, t) for f, t in zip(anomalous_all, atrust_all)
                 if valid_role_flow(f)]
        anomalous = [p[0] for p in pairs]
        atrust = [p[1] for p in pairs]
        roles = assign_roles(anomalous)
        row['roles'] = dict(sorted(roles.items()))
        row['role_counts'] = dict(Counter(roles.values()))

        chain = extract_chain(anomalous, atrust)
        chain_labels = [f['label'] for f in chain]
        row['chain_len'] = len(chain)
        row['chain'] = [{'ts': round(f['ts'], 3), 'src': f['src'],
                         'dst': f['dst'], 'dport': f['dport'],
                         'label': f['label'],
                         'role_src': roles.get(f['src']),
                         'role_dst': roles.get(f['dst'])}
                        for f in chain]
        mal_edges = sum(1 for lab in chain_labels if lab == 'Malicious')
        row['chain_malicious_edges'] = mal_edges
        row['chain_precision'] = round(mal_edges / max(len(chain), 1), 3)

        # role ground truth (labels only for evaluation)
        gt = {}
        if ctype == 'portscan':
            gt['scanner'] = {f['src'] for f in flows_test
                             if f['label'] == 'Malicious'}
        elif ctype == 'malware':
            gt['c2'] = {f['dst'] for f in flows_test
                        if f['label'] == 'Malicious'
                        and not is_external(f['src']) and is_external(f['dst'])}
            gt['infected'] = {f['src'] for f in flows_test
                              if f['label'] == 'Malicious'
                              and not is_external(f['src'])}
        hits = {}
        if 'scanner' in gt:
            hits['scanner'] = bool(gt['scanner'] & {ip for ip, r in roles.items()
                                                    if r == 'scanner'})
        if 'c2' in gt:
            hits['c2'] = bool(gt['c2'] & {ip for ip, r in roles.items()
                                          if r == 'c2'})
        if 'infected' in gt:
            hits['infected'] = bool(gt['infected'] & set(roles))
        row['role_hits'] = hits
        results.append(row)
        print(json.dumps({k: row[k] for k in
                          ('capture', 'type', 'malicious_flows', 'ap',
                           'ip_top1', 'chain_len', 'chain_precision',
                           'role_hits')}))

    malware = [r for r in results if r['type'] == 'malware']
    portscan = [r for r in results if r['type'] == 'portscan']
    mal = malware + portscan
    top1_ok = sum(1 for r in mal if r['ip_top1'])
    c2_ok = sum(1 for r in malware if r['role_hits'].get('c2'))
    infected_ok = sum(1 for r in malware if r['role_hits'].get('infected'))
    scanner_ok = sum(1 for r in portscan if r['role_hits'].get('scanner'))
    ps_chain_ok = sum(1 for r in portscan if r['chain_precision'] >= 0.90
                      and r['chain_malicious_edges'] >= 1)
    mal_chain_ok = sum(1 for r in malware if r['chain_precision'] >= 0.50
                       and r['chain_malicious_edges'] >= 1)
    mal_ap_ok = sum(1 for r in malware if r['ap'] is not None and r['ap'] >= 0.50)
    summary = {
        'protocol': {'warm_fraction': WARM_FRACTION,
                     'top_quantile': TOP_QUANTILE,
                     'labels_used_for_score': False,
                     'role_flow_filter': 'IPv4, non-multicast, >=1 external'},
        'n_malware': len(malware), 'n_portscan': len(portscan),
        'top1_ok': top1_ok,
        'c2_ok': c2_ok, 'infected_ok': infected_ok,
        'scanner_ok': scanner_ok,
        'portscan_chain_ok': ps_chain_ok,
        'malware_chain_ok': mal_chain_ok,
        'malware_ap_ok': mal_ap_ok,
        'captures': results,
    }
    summary['success'] = {
        'top1_ge_4_of_5': top1_ok >= 4,
        'malware_c2_ge_1': c2_ok >= 1,
        'malware_infected_ge_1': infected_ok >= 1,
        'portscan_scanner_ge_2': scanner_ok >= 2,
        'portscan_chain_ge_2': ps_chain_ok >= 2,
        'malware_chain_ge_1': mal_chain_ok >= 1,
        'malware_ap_ge_1': mal_ap_ok >= 1,
    }
    summary['success']['all'] = all(summary['success'].values())
    (outdir / 'summary.json').write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    print('SUMMARY', json.dumps(
        {k: v for k, v in summary.items() if k != 'captures'},
        ensure_ascii=False, indent=1))
    print('wrote', outdir / 'summary.json')


if __name__ == '__main__':
    main()
