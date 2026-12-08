"""CTU-13 scenario 1 scanner holdout for ECRS v2 vs v2.1 (Round 506).

Scenario 1 (Neris) has one botnet host, 147.32.84.165, whose outbound flows
reach 4,190 distinct destinations. Background/Normal flows give the benign
reference; the botnet host's 5-min windows are scanner positives.

Only fanout features are needed (ports_out, peers_out, flows_out), so this
script uses a lightweight aggregator instead of the full ECRS feature set.
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

import scanner_tiebreak as st

CAP = (ROOT / 'data' / 'external_public' / 'ctu13_scan_round506' /
       'extracted' / 'CTU-13-Dataset' / '1' / 'capture20110810.binetflow')
W = 300.0
BUDGETS = (0.005, 0.01, 0.02, 0.05)


def parse_ts(text, cache):
    date, clock = text.split(' ')
    ordinal = cache.get(date)
    if ordinal is None:
        year, month, day = (int(x) for x in date.split('/'))
        ordinal = dt.date(year, month, day).toordinal()
        cache[date] = ordinal
    hour, minute, second = clock.split(':')
    return (ordinal * 86400 + int(hour) * 3600 + int(minute) * 60
            + float(second))


def parse_int(text):
    text = (text or '').strip()
    if not text:
        return 0
    if text.lower().startswith('0x'):
        return int(text, 16)
    return int(float(text))


def main():
    benign = defaultdict(lambda: {'ports': set(), 'dsts': set(),
                                  'flows': 0, 'bytes': 0.0})
    botnet = defaultdict(lambda: {'ports': set(), 'dsts': set(),
                                  'flows': 0, 'bytes': 0.0})
    cache, n, bot_flows = {}, 0, 0
    with open(CAP, encoding='utf-8', errors='replace', newline='') as fh:
        reader = csv.reader(fh)
        next(reader)
        for row in reader:
            if len(row) < 15:
                continue
            n += 1
            ts = parse_ts(row[0], cache)
            window = int(ts // W)
            label = row[14]
            if 'From-Botnet' in label:
                bucket = botnet
                bot_flows += 1
            elif 'Background' in label or 'Normal' in label:
                bucket = benign
            else:
                continue
            key = (window, row[3])
            rec = bucket[key]
            rec['ports'].add(parse_int(row[7]))
            rec['dsts'].add(row[6])
            rec['flows'] += 1
            rec['bytes'] += float(row[13] or 0)

    print('rows', n, 'botnet flows', bot_flows,
          'benign windows', len(benign), 'botnet windows', len(botnet),
          flush=True)

    # Benign reference: first half of the benign windows by time; the second
    # half is the evaluation negative set.
    windows = sorted({w for w, _ in benign})
    cut = windows[len(windows) // 2]
    ref_rows = [r for (w, _), r in benign.items() if w < cut]
    eval_rows = [r for (w, _), r in benign.items() if w >= cut]

    def feature(rec):
        return {'fields': {'ports_out': len(rec['ports']),
                           'peers_out': len(rec['dsts']),
                           'flows_out': rec['flows']}}

    ref = st.BenignRef([feature(r)['fields'] for r in ref_rows])

    report = {'rows': n, 'botnet_flows': bot_flows,
              'n_benign_windows': len(benign),
              'n_botnet_windows': len(botnet),
              'n_ref': len(ref_rows), 'n_eval_benign': len(eval_rows),
              'cut_window': cut, 'thresholds': {}}
    for weight in (0.0, 0.045):
        bs = [st.scanner_score(feature(r)['fields'], ref, weight)
              for r in eval_rows]
        ps = [st.scanner_score(feature(r)['fields'], ref, weight)
              for r in botnet.values()]
        report['thresholds'][str(weight)] = {
            'auc': None if not ps else round(st.auc(ps, bs), 4),
            'budgets': st.evaluate(bs, ps, BUDGETS),
        }
        print('weight', weight, 'auc',
              report['thresholds'][str(weight)]['auc'], flush=True)
        for budget in BUDGETS:
            block = report['thresholds'][str(weight)]['budgets'][str(budget)]
            print('  budget', budget, block, flush=True)

    # Descriptive fanout of botnet windows (no labels used in scoring).
    fanout = sorted((len(r['dsts']) for r in botnet.values()), reverse=True)
    report['botnet_window_peers_quantiles'] = {
        str(q): int(np.quantile(fanout, q)) for q in (0, .1, .25, .5, .9, 1)}

    dst = ROOT / 'results' / 'round506_ctu13_scanner_holdout'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
