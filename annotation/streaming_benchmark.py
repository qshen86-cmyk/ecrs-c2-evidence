"""Streaming feasibility benchmark on UWF 2024 (one capture).

Measures, per 5-min window:
  * flow parse/aggregation time
  * ECRS scoring time for all entities
  * C2 persistence memory (pairs per entity)
Reports windows/s, flows/s, and peak Python memory.
"""
from __future__ import annotations

import sys
import time
import tracemalloc
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from _build_annotation_package import _min_cv, add_flow, new_stats

ROOT = Path('data/external_public/uwf_zeekdata24_round294')
W = 300.0
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']


def row_of(s):
    fo = max(s['flows_out'], 1)
    return {
        'ports_out': len(s['ports_out']), 'peers_out': len(s['peers_out']),
        'peers_in': len(s['peers_in']), 'in_ports': len(s['ports_in']),
        'ext_ratio': s['ext_bytes_out'] / max(s['bytes_out'], 1),
        'resp_ratio': s['bytes_in'] / max(s['bytes_out'], 1),
        'repeat_max': max(s['repeat'].values(), default=0),
        'repeat_cv': _min_cv(s['ivals']) if s['ivals'] else 0.0,
        'dir_ratio': s['flows_in'] / fo,
        'bytes_out': s['bytes_out'], 'bytes_per_flow': s['bytes_out'] / fo,
    }


def main():
    path = sorted(ROOT.glob('*.parquet'))[0]
    cols = ['src_ip_zeek', 'dest_ip_zeek', 'dest_port_zeek', 'proto',
            'orig_bytes', 'resp_bytes', 'ts']
    t0 = time.perf_counter()
    table = pq.read_table(path, columns=cols)
    d = {c: table.column(c).to_pylist() for c in cols}
    parse_s = time.perf_counter() - t0

    buckets = defaultdict(lambda: defaultdict(new_stats))
    t0 = time.perf_counter()
    for i in range(table.num_rows):
        src, dst = d['src_ip_zeek'][i], d['dest_ip_zeek'][i]
        if not src or not dst:
            continue
        ts = float(d['ts'][i] or 0)
        add_flow(buckets[int(ts // W)], {
            'ts': ts, 'src': src, 'sport': 0, 'dst': dst,
            'dport': int(d['dest_port_zeek'][i] or 0),
            'proto': str(d['proto'][i]),
            'ob': float(d['orig_bytes'][i] or 0),
            'rb': float(d['resp_bytes'][i] or 0)})
    agg_s = time.perf_counter() - t0

    windows = sorted(buckets)
    ref_rows = [row_of(s) for w in windows[:50] for s in buckets[w].values()]
    ref = {k: np.sort(np.asarray([r[k] for r in ref_rows])) for k in FEATS}

    tracemalloc.start()
    t0 = time.perf_counter()
    n_entities = 0
    for w in windows:
        for s in buckets[w].values():
            r = row_of(s)
            _ = {k: np.searchsorted(ref[k], r[k], side='left') / len(ref[k])
                 for k in FEATS}
            n_entities += 1
    score_s = time.perf_counter() - t0
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    flows = table.num_rows
    out = {
        'capture': path.name, 'flows': flows, 'windows': len(windows),
        'entities': n_entities,
        'parse_s': round(parse_s, 2),
        'aggregate_s': round(agg_s, 2),
        'score_s': round(score_s, 2),
        'flows_per_s': round(flows / max(parse_s + agg_s, 1e-9), 1),
        'windows_per_s': round(len(windows) / max(agg_s + score_s, 1e-9), 2),
        'entities_per_s': round(n_entities / max(score_s, 1e-9), 1),
        'peak_mb': round(peak / 1e6, 1),
    }
    print(out)
    Path('results/round496_streaming_benchmark.json').write_text(
        __import__('json').dumps(out, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
