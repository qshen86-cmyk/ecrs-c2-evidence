"""Streaming feasibility benchmark on UWF 2024 (one capture).

The benchmark reports one end-to-end throughput per unit and a separate
stage breakdown. Earlier versions divided flows by (parse + aggregate),
windows by (aggregate + score), and entities by (score only); those three
numbers had different denominators and could not be combined into a single
sentence. This version reports:

  * end-to-end rates: unit / (parse + aggregate + score);
  * stage-only rates, clearly named;
  * per-window scoring latency (p50 / p95 / p99);
  * process RSS peak during the run (psutil sampler);
  * hardware and software context.

The capture is a single UWF 2024 parquet file. The measurement is
single-threaded Python and excludes the upstream exporter, storage, and the
analyst; it is a feasibility measurement, not a production benchmark.

Usage:
  python -I annotation/streaming_benchmark.py [--runs 5]
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from _build_annotation_package import _min_cv, add_flow, new_stats

DATA = ROOT / 'data' / 'external_public' / 'uwf_zeekdata24_round294'
OUT = ROOT / 'results' / 'round496_streaming_benchmark.json'
W = 300.0
FEATS = ['ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
         'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio',
         'bytes_out', 'bytes_per_flow']
COLS = ['src_ip_zeek', 'dest_ip_zeek', 'dest_port_zeek', 'proto',
        'orig_bytes', 'resp_bytes', 'ts']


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


class RssSampler(threading.Thread):
    """Poll process RSS in a background thread and keep the peak."""

    def __init__(self, interval_s=0.02):
        super().__init__(daemon=True)
        self.interval_s = interval_s
        self.peak = 0
        self.start_rss = 0
        self.end_rss = 0
        self._stop_event = threading.Event()

    def run(self):
        try:
            import psutil
            proc = psutil.Process()
            self.start_rss = proc.memory_info().rss
            self.peak = self.start_rss
            while not self._stop_event.is_set():
                self.peak = max(self.peak, proc.memory_info().rss)
                time.sleep(self.interval_s)
            self.end_rss = proc.memory_info().rss
        except Exception:
            # psutil is optional; the timing result remains valid.
            self.peak = 0
            self.end_rss = 0

    def stop(self):
        self._stop_event.set()
        self.join(timeout=2)


def hardware_info():
    try:
        import psutil
        ram_gb = round(psutil.virtual_memory().total / 1e9, 1)
    except Exception:
        ram_gb = None
    return {
        'platform': platform.platform(),
        'processor': platform.processor() or platform.uname().processor or 'unknown',
        'machine': platform.machine(),
        'cpu_count': os.cpu_count(),
        'ram_gb': ram_gb,
        'python': platform.python_version(),
        'numpy': np.__version__,
    }


def run_once(path):
    sampler = RssSampler()
    sampler.start()

    t0 = time.perf_counter()
    table = pq.read_table(path, columns=COLS)
    d = {c: table.column(c).to_pylist() for c in COLS}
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

    t0 = time.perf_counter()
    n_entities = 0
    per_window = []
    for w in windows:
        tw = time.perf_counter()
        for s in buckets[w].values():
            r = row_of(s)
            _ = {k: np.searchsorted(ref[k], r[k], side='left') / len(ref[k])
                 for k in FEATS}
            n_entities += 1
        per_window.append(time.perf_counter() - tw)
    score_s = time.perf_counter() - t0

    sampler.stop()
    total_s = parse_s + agg_s + score_s
    flows = table.num_rows
    lat_ms = np.asarray(per_window) * 1e3
    return {
        'parse_s': parse_s,
        'aggregate_s': agg_s,
        'score_s': score_s,
        'total_s': total_s,
        'flows': flows,
        'windows': len(windows),
        'entities': n_entities,
        'latency_ms': {
            'p50': round(float(np.percentile(lat_ms, 50)), 4),
            'p95': round(float(np.percentile(lat_ms, 95)), 4),
            'p99': round(float(np.percentile(lat_ms, 99)), 4),
        },
        'rss_peak_mb': round(sampler.peak / 1e6, 1) if sampler.peak else None,
        'rss_start_mb': round(sampler.start_rss / 1e6, 1) if sampler.start_rss else None,
        'rss_end_mb': round(sampler.end_rss / 1e6, 1) if sampler.end_rss else None,
    }


def median(values):
    return float(statistics.median(values))


def summarize(runs):
    warm = runs[1:] if len(runs) > 1 else runs
    cold = runs[0]
    out = {
        'capture': runs[0]['capture'],
        'runs': len(runs),
        'flows': cold['flows'],
        'windows': cold['windows'],
        'entities': cold['entities'],
        'hardware': runs[0]['hardware'],
        'cold': {
            'parse_s': round(cold['parse_s'], 3),
            'aggregate_s': round(cold['aggregate_s'], 3),
            'score_s': round(cold['score_s'], 3),
            'total_s': round(cold['total_s'], 3),
        },
        'warm_median_stages_s': {
            'parse': round(median([r['parse_s'] for r in warm]), 3),
            'aggregate': round(median([r['aggregate_s'] for r in warm]), 3),
            'score': round(median([r['score_s'] for r in warm]), 3),
            'total': round(median([r['total_s'] for r in warm]), 3),
        },
        'run_total_s': [round(r['total_s'], 3) for r in runs],
        'latency_ms_per_window': {
            'p50': round(median([r['latency_ms']['p50'] for r in warm]), 4),
            'p95': round(median([r['latency_ms']['p95'] for r in warm]), 4),
            'p99': round(median([r['latency_ms']['p99'] for r in warm]), 4),
        },
        'rss_peak_mb': max(
            [r['rss_peak_mb'] for r in runs if r['rss_peak_mb']] or [None]),
        'rss_start_mb': warm[0]['rss_start_mb'],
        'rss_end_mb': warm[-1]['rss_end_mb'],
    }
    t = out['warm_median_stages_s']
    flows, windows, entities = out['flows'], out['windows'], out['entities']
    out['throughput_end_to_end'] = {
        'flows_per_s': round(flows / t['total'], 1),
        'windows_per_s': round(windows / t['total'], 2),
        'entities_per_s': round(entities / t['total'], 1),
    }
    out['throughput_stage_only'] = {
        'flows_per_s_parse': round(flows / t['parse'], 1),
        'flows_per_s_parse_aggregate': round(flows / (t['parse'] + t['aggregate']), 1),
        'windows_per_s_aggregate_score': round(windows / (t['aggregate'] + t['score']), 2),
        'entities_per_s_score_only': round(entities / t['score'], 1),
    }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--runs', type=int, default=5)
    ap.add_argument('--capture', default=None)
    args = ap.parse_args()

    path = Path(args.capture) if args.capture else sorted(DATA.glob('*.parquet'))[0]
    if not path.exists():
        raise SystemExit(f'capture not found: {path}')

    hw = hardware_info()
    runs = []
    for i in range(max(1, args.runs)):
        r = run_once(path)
        r['capture'] = path.name
        r['hardware'] = hw
        runs.append(r)
        print(f'run {i + 1}/{args.runs}: total={r["total_s"]:.2f}s '
              f'parse={r["parse_s"]:.2f}s agg={r["aggregate_s"]:.2f}s '
              f'score={r["score_s"]:.2f}s rss_peak={r["rss_peak_mb"]}MB',
              flush=True)

    out = summarize(runs)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding='utf-8')
    md = OUT.with_suffix('.md')
    lines = [
        '# Streaming benchmark (UWF 2024, one capture)', '',
        f'- capture: `{out["capture"]}`',
        f'- flows / windows / entities: {out["flows"]} / {out["windows"]} / {out["entities"]}',
        f'- runs: {out["runs"]} (warm median reported)',
        f'- hardware: {out["hardware"]["processor"]}, {out["hardware"]["cpu_count"]} CPUs, '
        f'{out["hardware"]["ram_gb"]} GB RAM',
        f'- software: Python {out["hardware"]["python"]}, NumPy {out["hardware"]["numpy"]}',
        '', '## End-to-end throughput (same denominator)', '',
        '| unit | per second |', '|---|---:|',
        f'| flows | {out["throughput_end_to_end"]["flows_per_s"]:.1f} |',
        f'| 5-min windows | {out["throughput_end_to_end"]["windows_per_s"]:.2f} |',
        f'| entity scores | {out["throughput_end_to_end"]["entities_per_s"]:.1f} |',
        '', '## Stage-only rates (not additive)', '',
        '| stage | per second |', '|---|---:|',
        f'| flows (parse only) | {out["throughput_stage_only"]["flows_per_s_parse"]:.1f} |',
        f'| flows (parse + aggregate) | {out["throughput_stage_only"]["flows_per_s_parse_aggregate"]:.1f} |',
        f'| windows (aggregate + score) | {out["throughput_stage_only"]["windows_per_s_aggregate_score"]:.2f} |',
        f'| entity scores (score only) | {out["throughput_stage_only"]["entities_per_s_score_only"]:.1f} |',
        '', '## Latency and memory', '',
        f'- per-window scoring latency: p50 {out["latency_ms_per_window"]["p50"]:.3f} ms, '
        f'p95 {out["latency_ms_per_window"]["p95"]:.3f} ms, '
        f'p99 {out["latency_ms_per_window"]["p99"]:.3f} ms',
        f'- process RSS peak: {out["rss_peak_mb"]} MB',
        '', 'The measurement is single-threaded Python and excludes the upstream exporter,',
        'storage, and the analyst. It is a feasibility measurement, not a production benchmark.',
    ]
    md.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps(out, indent=2, ensure_ascii=False))
    print('wrote', OUT, 'and', md)


if __name__ == '__main__':
    main()
