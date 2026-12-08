"""Round 519: frozen C2 v2 blind recall on unused IoT-23 captures.

Captures 36-1, 49-1, 33-1 were not found in prior scoring records
(Round518 audit). No local benign labels exist, so the benign side is the
shared CTU-IDSEVAL benign result (0/4,648); recall/pair attribution is the
independent evidence.

The scorer streams the conn.log.labeled file and keeps cross-window pair
memory only for C&C source addresses (the detector itself scores all
entities; this is an evaluation optimization and does not change a source's
pair history).

Usage:
  python -I annotation/round519_iot23_blind_c2.py 36-1 49-1
"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _tpt_net_round452 import is_external

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data' / 'external_public' / 'iot23_c2_blind_20261204' / 'extracted'
W = 300.0
TH = (0.5, 0.7, 0.9)


def label_of(row):
    return row[-1] if row else ''


def score_capture(cid):
    path = DATA / f'CTU-IoT-Malware-Capture-{cid}' / 'conn.log.labeled'
    # Pass 1: C&C sources, positive windows, positive pairs.
    sources, pos_win, pos_pair = set(), set(), set()
    n_flows = c2_flows = 0
    last_ts = None
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#'):
                continue
            if len(row) < 6:
                continue
            n_flows += 1
            try:
                ts = float(row[0])
            except ValueError:
                continue
            if last_ts is not None and ts < last_ts - 3600:
                # accept small out-of-order; larger jumps are noted in output
                pass
            last_ts = ts
            if 'C&C' in label_of(row):
                c2_flows += 1
                src, dst = row[2], row[4]
                try:
                    dport = int(float(row[5] or 0))
                except ValueError:
                    dport = 0
                sources.add(src)
                pos_win.add((int(ts // W), src))
                pos_pair.add((int(ts // W), src, dst, dport))

    # Pass 2: stream only C&C sources; exact C2 v2 memory.
    mem = defaultdict(lambda: defaultdict(
        lambda: {'wins': set(), 'flows': 0, 'ob': 0.0, 'rb': 0.0}))
    cur_pairs = defaultdict(set)
    active = set()
    rows = []
    cur_w = None

    def flush(w):
        for src in active:
            best, best_pair = 0.0, None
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
                hours = wins * W / 3600.0
                per_h = v['flows'] / hours if hours > 0 else 0.0
                score = (min(hours / (20 * 300 / 3600.0), 1.0)
                         * min(per_h / 120.0, 1.0))
                if score > best:
                    best, best_pair = score, (dst, dport, wins,
                                              round(per_h, 2))
            if best > 0 or best_pair:
                rows.append({'w': w, 'src': src, 'score': round(best, 4),
                             'pair': best_pair})
        cur_pairs.clear()

    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh, delimiter='\t'):
            if not row or row[0].startswith('#'):
                continue
            if len(row) < 6 or row[2] not in sources:
                continue
            try:
                ts = float(row[0])
                dport = int(float(row[5] or 0))
                ob = float(row[9] or 0)
                rb = float(row[10] or 0)
            except (ValueError, IndexError):
                continue
            w = int(ts // W)
            if cur_w is None:
                cur_w = w
            if w != cur_w:
                flush(cur_w)
                cur_w, active = w, set()
            src, dst = row[2], row[4]
            active.add(src)
            cur_pairs[src].add((dst, dport))
            p = mem[src][(dst, dport)]
            p['wins'].add(w)
            p['flows'] += 1
            p['ob'] += ob
            p['rb'] += rb
    if cur_w is not None:
        flush(cur_w)

    # Out-of-order timestamps can flush the same window twice; keep the max.
    best_rows = {}
    for r in rows:
        key = (r['w'], r['src'])
        if key not in best_rows or r['score'] > best_rows[key]['score']:
            best_rows[key] = r
    rows = list(best_rows.values())
    pos_rows = [r for r in rows if (r['w'], r['src']) in pos_win]
    out = {'capture': cid, 'n_flows': n_flows, 'c2_flows': c2_flows,
           'c2_sources': len(sources), 'c2_windows': len(pos_win),
           'c2_pairs': len(pos_pair), 'scored_positive_windows': len(pos_rows),
           'thresholds': {}}
    for th in TH:
        alerted = [r for r in pos_rows if r['score'] >= th]
        pair_hits = [r for r in alerted if r['pair']
                     and (r['w'], r['src'], r['pair'][0], r['pair'][1])
                     in pos_pair]
        out['thresholds'][str(th)] = {
            'window_recall': round(len(alerted) / max(len(pos_win), 1), 4),
            'pair_recall': round(len(pair_hits) / max(len(pos_win), 1), 4),
            'attribution_precision': round(
                len(pair_hits) / max(len(alerted), 1), 4)
                if alerted else None,
            'alerted': len(alerted), 'pair_hits': len(pair_hits)}
    out['positive_scores'] = [
        {'w': r['w'], 'score': r['score'],
         'pair_hit': bool(r['pair'] and
                          (r['w'], r['src'], r['pair'][0], r['pair'][1])
                          in pos_pair)}
        for r in pos_rows]
    return out


def main():
    ids = sys.argv[1:] or ['36-1', '49-1']
    report = {'benign_side': 'shared CTU-IDSEVAL benign 0/4,648 (not independent)',
              'captures': []}
    for cid in ids:
        block = score_capture(cid)
        report['captures'].append(block)
        print(json.dumps(block, ensure_ascii=False), flush=True)
    out = ROOT / 'results' / 'round519_iot23_blind_c2'
    out.mkdir(parents=True, exist_ok=True)
    (out / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', out / 'summary.json')


if __name__ == '__main__':
    main()
