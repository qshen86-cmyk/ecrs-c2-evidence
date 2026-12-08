"""Round 557: Bot-IoT 5% audit.

The review asks for Bot-IoT.  The official 5% sample is available as four
CSVs.  This script audits whether it can support the paper's local
benign-budget protocol, and reports the answer rather than forcing a result.

Usage:
  python -I annotation/round557_botiot_audit.py
"""
from __future__ import annotations

import csv
import glob
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data' / 'external_public' / 'botiot_round557'
OUT = ROOT / 'results' / 'round557_botiot_audit'
W = 300.0


def main():
    files = sorted(glob.glob(str(DATA / '*.csv')))
    cat = defaultdict(int)
    srcs = defaultdict(set)
    wins = defaultdict(set)
    bytes_by = defaultdict(float)
    flows_by = defaultdict(int)
    n = 0
    for path in files:
        with open(path, encoding='utf-8', errors='replace', newline='') as fh:
            rd = csv.DictReader(fh)
            for r in rd:
                n += 1
                c = r.get('category', '')
                cat[c] += 1
                s = r.get('saddr', '')
                srcs[c].add(s)
                try:
                    ts = float(r.get('stime', 0) or 0)
                    wins[c].add(int(ts // W))
                    bytes_by[c] += float(r.get('bytes', 0) or 0)
                except ValueError:
                    pass
                flows_by[c] += 1
    report = {'files': [Path(p).name for p in files], 'rows': n,
              'categories': {}}
    for c, k in sorted(cat.items(), key=lambda kv: -kv[1]):
        report['categories'][c] = {
            'flows': k,
            'share': round(k / n, 6),
            'sources': len(srcs[c]),
            'windows_5min': len(wins[c]),
            'bytes_per_flow': round(bytes_by[c] / max(k, 1), 2)}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
