"""Build a label-blind entity annotation package from the real datasets.

Sources:
    CTU-IDSEVAL-6  (Zeek conn logs, 6 captures)
    CICIDS2017     (CNS2022 improved CSV, 5 days)
    UWF-ZeekData24 (parquet, 7 files)

For each capture/day/file, 40 IP entities are sampled in four strata:
    top outbound port fan-out, top repeat count, top external bytes,
    and a seeded random draw from the rest.
No ground-truth label is written to the sample: annotators see behaviour only.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import random
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _tpt_net_round452 import is_external, parse_conn

SEED = 20261202
PER_STRATUM = 10
MAX_EXAMPLES = 5
OUT = Path('annotation')


def new_stats():
    return {
        'flows_out': 0, 'flows_in': 0,
        'bytes_out': 0.0, 'bytes_in': 0.0, 'ext_bytes_out': 0.0,
        'peers_out': set(), 'peers_in': set(),
        'ports_out': set(), 'ports_in': set(),
        'repeat': Counter(), 'first': None, 'last': None,
        'examples': [], 'dests': Counter(), 'ports': Counter(),
        'protos': Counter(), 'ivals': defaultdict(list),
        'in_ports_counter': Counter(),
    }


def touch(stats, ip, ts):
    s = stats.setdefault(ip, new_stats())
    if s['first'] is None or ts < s['first']:
        s['first'] = ts
    if s['last'] is None or ts > s['last']:
        s['last'] = ts
    return s


def add_flow(stats, f):
    src, dst = f['src'], f['dst']
    so = touch(stats, src, f['ts'])
    di = touch(stats, dst, f['ts'])
    so['flows_out'] += 1
    so['bytes_out'] += f['ob']
    so['peers_out'].add(dst)
    so['ports_out'].add(f['dport'])
    so['repeat'][(dst, f['dport'])] += 1
    so['dests'][dst] += 1
    so['ports'][f['dport']] += 1
    so['protos'][f['proto']] += 1
    so['ivals'][(dst, f['dport'])].append(f['ts'])
    if is_external(dst):
        so['ext_bytes_out'] += f['ob']
    di['flows_in'] += 1
    di['bytes_in'] += f['rb']
    di['peers_in'].add(src)
    di['ports_in'].add(f['dport'])
    di['in_ports_counter'][f['dport']] += 1
    if len(so['examples']) < MAX_EXAMPLES:
        so['examples'].append(
            f"{dt.datetime.utcfromtimestamp(f['ts']).isoformat()} "
            f"{src}:{f['sport']} -> {dst}:{f['dport']} {f['proto']} "
            f"ob={int(f['ob'])} rb={int(f['rb'])}")


def _min_cv(ivals):
    import math
    best = None
    for times in ivals.values():
        if len(times) < 3:
            continue
        times = sorted(times)
        diffs = [b - a for a, b in zip(times, times[1:])]
        mean = sum(diffs) / len(diffs)
        if mean <= 0:
            continue
        var = sum((x - mean) ** 2 for x in diffs) / len(diffs)
        cv = math.sqrt(var) / mean
        best = cv if best is None else min(best, cv)
    return round(best, 3) if best is not None else ''


def sample_capture(stats, dataset, capture, rng):
    ips = list(stats)
    if not ips:
        return []
    def top(key, n=PER_STRATUM):
        return sorted(ips, key=lambda ip: -key(stats[ip]))[:n]
    strata = []
    strata += top(lambda s: len(s['ports_out']))
    strata += top(lambda s: max(s['repeat'].values(), default=0))
    strata += top(lambda s: s['ext_bytes_out'])
    chosen = list(dict.fromkeys(strata))
    rest = [ip for ip in ips if ip not in set(chosen)]
    rng.shuffle(rest)
    chosen += rest[:PER_STRATUM]
    rows = []
    for ip in chosen[:4 * PER_STRATUM]:
        s = stats[ip]
        rows.append({
            'sample_id': f'{dataset}|{capture}|{ip}',
            'dataset': dataset, 'capture': capture, 'ip': ip,
            'first_ts': dt.datetime.utcfromtimestamp(s['first']).isoformat()
            if s['first'] else '',
            'last_ts': dt.datetime.utcfromtimestamp(s['last']).isoformat()
            if s['last'] else '',
            'flows_out': s['flows_out'], 'flows_in': s['flows_in'],
            'peers_out': len(s['peers_out']), 'ports_out': len(s['ports_out']),
            'bytes_out': int(s['bytes_out']), 'bytes_in': int(s['bytes_in']),
            'ext_bytes_out': int(s['ext_bytes_out']),
            'repeat_max': max(s['repeat'].values(), default=0),
            'repeat_cv': _min_cv(s['ivals']),
            'dir_ratio': round(s['flows_in'] / max(s['flows_out'], 1), 3),
            'resp_ratio': round(s['bytes_in'] / max(s['bytes_out'], 1), 3),
            'top_ports': ';'.join(str(p) for p, _ in s['ports'].most_common(4)),
            'top_in_ports': ';'.join(str(p) for p, _ in s['in_ports_counter'].most_common(4)),
            'peers_in': len(s['peers_in']),
            'in_ports': len(s['ports_in']),
            'proto_mix': ';'.join(f'{p}:{c}' for p, c in s['protos'].most_common()),
            'top_dests': ';'.join(d for d, _ in s['dests'].most_common(3)),
            'example_flows': ' || '.join(s['examples']),
            'role_a': '', 'role_b': '', 'adjudicated_role': '',
            'chain_id': '', 'chain_order': '', 'confidence': '', 'notes': '',
        })
    return rows


def build_ctu(root, rng):
    rows = []
    for path in sorted(Path(root).glob('*.conn-labeled.log')):
        stats = defaultdict(new_stats)
        for f in parse_conn(path):
            add_flow(stats, f)
        rows += sample_capture(stats, 'CTU-IDSEVAL-6', path.stem, rng)
    return rows


def build_cicids(zip_path, rng):
    rows = []
    with zipfile.ZipFile(zip_path) as zf:
        for name in ('monday.csv', 'tuesday.csv', 'wednesday.csv',
                     'thursday.csv', 'friday.csv'):
            stats = defaultdict(new_stats)
            with zf.open(name) as raw:
                import io
                text = io.TextIOWrapper(raw, encoding='utf-8', errors='replace')
                reader = csv.reader(text)
                header = next(reader)
                idx = {h: i for i, h in enumerate(header)}
                for row in reader:
                    try:
                        ts = __import__('datetime').datetime.fromisoformat(
                            row[idx['Timestamp']]).timestamp()
                    except Exception:
                        continue
                    src, dst = row[idx['Src IP']], row[idx['Dst IP']]
                    if not src or not dst:
                        continue
                    try:
                        f = {'ts': ts, 'src': src,
                             'sport': int(float(row[idx['Src Port']] or 0)),
                             'dst': dst,
                             'dport': int(float(row[idx['Dst Port']] or 0)),
                             'proto': row[idx['Protocol']],
                             'ob': float(row[idx['Total Length of Fwd Packet']] or 0),
                             'rb': float(row[idx['Total Length of Bwd Packet']] or 0)}
                    except ValueError:
                        continue
                    add_flow(stats, f)
            rows += sample_capture(stats, 'CICIDS2017', name.replace('.csv', ''), rng)
    return rows


def build_uwf(directory, rng):
    rows = []
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek', 'dest_port_zeek',
            'proto', 'orig_bytes', 'resp_bytes', 'ts']
    for path in sorted(Path(directory).glob('*.parquet')):
        table = pq.read_table(path, columns=cols)
        data = {c: table.column(c).to_pylist() for c in cols}
        stats = defaultdict(new_stats)
        for i in range(table.num_rows):
            src, dst = data['src_ip_zeek'][i], data['dest_ip_zeek'][i]
            if not src or not dst:
                continue
            f = {'ts': float(data['ts'][i] or 0), 'src': src,
                 'sport': int(data['src_port_zeek'][i] or 0), 'dst': dst,
                 'dport': int(data['dest_port_zeek'][i] or 0),
                 'proto': str(data['proto'][i]),
                 'ob': float(data['orig_bytes'][i] or 0),
                 'rb': float(data['resp_bytes'][i] or 0)}
            add_flow(stats, f)
        rows += sample_capture(stats, 'UWF-ZeekData24', path.stem[:24], rng)
    return rows


def write_rubric(outdir):
    text = '''# 角色标注量表（label-blind）

标注者只看到 `samples.csv` 中的行为统计与示例流，**不看数据集的原始标签**。
每个实体（IP）主角色只能选一个；可选填第二角色与链信息。

## 角色定义

| 角色 | 判据（行为） | 典型反例 |
| --- | --- | --- |
| scanner | 一个源在短时间联系大量目的端口或目的主机，载荷小、响应少 | 正常备份/更新也会联系多主机，但载荷大且周期固定 |
| c2 | 一个内部源反复联系同一外部目的（少量字节、较规律），目的罕见 | 浏览器/更新服务的周期连接，目的流行 |
| infected | 内部主机出现 c2 行为，或与已知恶意目的交互 | 正常的远程管理 |
| exfil | 内部→外部的大量出向字节，显著高于该源历史与外向比例 | 云备份、视频上传 |
| victim | 内部主机收到大量外部入向（少量目的端口） | 公开 Web 服务器 |
| relay | 内部主机先收到外部入向，随后向另一外部目的发起出向 | 代理/NAT |
| benign | 以上均不符合的正常行为 | — |
| unknown | 信息不足，无法判断 | — |

## 链标注（可选）

若同一时间窗内多个实体构成攻击路径，填写相同 `chain_id` 与 `chain_order`
（1,2,3…），并在 `notes` 写明依据。

## 两标注者流程

1. 标注者 A、B 独立填写 `role_a`、`role_b`；
2. 争议由第三人裁定，写入 `adjudicated_role`；
3. 用 `kappa.py` 计算 Cohen's κ（目标 ≥0.70）；
4. 只使用 `adjudicated_role` 做最终评估。

## 注意

- 统计字段是流级聚合，不等于攻击证据；请结合 `example_flows`；
- 不要根据 IP、端口号猜测攻击；只根据行为；
- 不确定时选 `unknown`，不要强行归类。
'''
    (outdir / 'rubric.md').write_text(text, encoding='utf-8')


def write_kappa(outdir):
    code = '''"""Cohen's kappa for the annotation package."""
import csv, sys
from collections import Counter
from sklearn.metrics import cohen_kappa_score

path = sys.argv[1] if len(sys.argv) > 1 else 'annotation/samples.csv'
rows = list(csv.DictReader(open(path, encoding='utf-8')))
pairs = [(r['role_a'], r['role_b']) for r in rows
         if r['role_a'] and r['role_b']]
if not pairs:
    print('no double-annotated rows')
    raise SystemExit(0)
a = [p[0] for p in pairs]; b = [p[1] for p in pairs]
print('n =', len(pairs))
print('Cohen kappa =', round(cohen_kappa_score(a, b), 3))
print('agreement =', round(sum(1 for x, y in pairs if x == y) / len(pairs), 3))
for ds in sorted({r['dataset'] for r in rows}):
    sub = [(r['role_a'], r['role_b']) for r in rows
           if r['dataset'] == ds and r['role_a'] and r['role_b']]
    if sub:
        print(ds, 'n =', len(sub), 'kappa =',
              round(cohen_kappa_score([x[0] for x in sub],
                                      [x[1] for x in sub]), 3))
print('confusion:', Counter(pairs).most_common(10))
'''
    (outdir / 'kappa.py').write_text(code, encoding='utf-8')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ctu-root',
                    default='data/external_public/ctu_idseval6_round73/extracted_zeek/zeek')
    ap.add_argument('--cicids-zip',
                    default='data/external_public/cicids2017_cns2022_round105/CICIDS2017_improved.zip')
    ap.add_argument('--uwf-dir',
                    default='data/external_public/uwf_zeekdata24_round294')
    ap.add_argument('--output', default=str(OUT))
    args = ap.parse_args()
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)

    rows = []
    rows += build_ctu(args.ctu_root, rng)
    rows += build_cicids(args.cicids_zip, rng)
    rows += build_uwf(args.uwf_dir, rng)

    fields = list(rows[0].keys())
    with (outdir / 'samples.csv').open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    write_rubric(outdir)
    write_kappa(outdir)
    manifest = {
        'seed': SEED, 'per_stratum': PER_STRATUM,
        'n_samples': len(rows),
        'by_dataset': dict(Counter(r['dataset'] for r in rows)),
        'sources': {
            'CTU-IDSEVAL-6': {
                'doi': '10.5281/zenodo.21027042',
                'license': 'CC-BY-4.0',
                'creators': ['Garcia, Sebastian', 'Valeros, Veronica', 'Alya, Gomaa'],
                'title': 'CTU-IDSEVAL-6: A Labeled Network Dataset for the Evaluation of Intrusion Detection Systems'},
            'CICIDS2017': {
                'license': 'see original CICIDS2017 terms; CNS2022 improved version',
                'citation': 'Liu et al., Error Prevalence in NIDS datasets, IEEE CNS 2022; Sharafaldin et al., CICIDS2017, 2018'},
            'UWF-ZeekData24': {
                'doi': '10.3390/data10050059',
                'license': 'CC-BY-4.0',
                'citation': 'Elam, Mink, Bagui, Plenkers, Bagui, Data 10(5):59, 2025'},
        },
    }
    (outdir / 'manifest.json').write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8')
    print('samples', len(rows), manifest['by_dataset'])
    print('wrote', outdir)


if __name__ == '__main__':
    main()
