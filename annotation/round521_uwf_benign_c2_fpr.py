"""Round 521: exploratory C2 v2 FPR on UWF benign weeks.

UWF is a different environment from IoT-23 and has been used in development, so
this is *not* an independent FPR. It is the only local benign flow source that
can be run through the frozen C2 pair rule without new downloads.

Output:
  results/round521_uwf_benign_c2_fpr/summary.json
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'c2', ROOT / 'annotation' / 'c2_persistence_rule.py')
c2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c2)

FILES = [
    ROOT / 'data/external_public/uwf_zeekdata24_round294' /
    '2024-10-27__part-00000-69700ccb-c1c1-4763-beb7-cd0f1a61c268-c000.snappy.parquet',
    ROOT / 'data/external_public/uwf_zeekdata24_round294' /
    '2024-11-03__part-00000-f078acc1-ab56-40a6-a6e1-99d780645c57-c000.snappy.parquet',
    ROOT / 'data/external_public/uwf_zeekdatasum25_2_round294' /
    '2025-05-18__part-00000-4a30e497-f66c-48fe-8821-1562e55976ab-c000.snappy.parquet',
]
COLS = ['src_ip_zeek', 'dest_ip_zeek', 'src_port_zeek', 'dest_port_zeek',
        'proto', 'orig_bytes', 'resp_bytes', 'ts', 'label_binary']


def flows_of(path):
    table = pq.read_table(path, columns=COLS)
    data = {c: table.column(c).to_pylist() for c in COLS}
    flows = []
    for i in range(table.num_rows):
        label = str(data['label_binary'][i])
        if label == 'Duplicate' or label == 'True':
            continue
        src = data['src_ip_zeek'][i]
        dst = data['dest_ip_zeek'][i]
        ts = data['ts'][i]
        if not src or not dst or ts is None:
            continue
        flows.append({
            'ts': float(ts), 'src': str(src),
            'sport': int(data['src_port_zeek'][i] or 0),
            'dst': str(dst),
            'dport': int(data['dest_port_zeek'][i] or 0),
            'proto': str(data['proto'][i] or ''),
            'ob': float(data['orig_bytes'][i] or 0),
            'rb': float(data['resp_bytes'][i] or 0),
        })
    flows.sort(key=lambda f: f['ts'])
    return flows


def main():
    report = {'note': 'UWF is cross-environment and development-exposed; '
                      'not an independent FPR',
              'captures': []}
    for path in FILES:
        flows = flows_of(path)
        rows = c2.score_windows(flows)
        block = {'capture': path.name[:10], 'flows': len(flows),
                 'entity_windows': len(rows), 'thresholds': {}}
        for th in (0.5, 0.7, 0.9):
            alerts = sum(1 for r in rows if r['score'] >= th)
            block['thresholds'][str(th)] = {
                'alerts': alerts,
                'rate': round(alerts / max(len(rows), 1), 5)}
        report['captures'].append(block)
        print(json.dumps(block, ensure_ascii=False), flush=True)

    dst = ROOT / 'results' / 'round521_uwf_benign_c2_fpr'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
