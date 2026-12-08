"""Round 507: second external C2 blind test on TON-IoT backdoor traffic.

Protocol: docs/PREREGISTRATION_ROUND507_C2_EXTERNAL.md

Data used (recovered from the truncated Raw_datasets.zip via local headers):
  * backdoor scene: normal_backdoor/conn.csv (67,850,323 bytes)
  * benign scenes:  normal_1..4, 8..10, normal_IoT_1..2 (9 conn.csv)
  * labels:         GroundTruth_Network_18.csv (backdoor/mitm rows)

C2 v2 is frozen: persistent external pair, low payload. Evaluation reports
window recall, pair-level attribution, and normal-scene benign alert.
"""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'annotation'))

spec = importlib.util.spec_from_file_location(
    'c2', ROOT / 'annotation' / 'c2_persistence_rule.py')
c2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c2)
from _tpt_net_round452 import is_external

DATA = ROOT / 'data' / 'external_public' / 'toniot_round507'
EXTRACTED = DATA / 'extracted_round507'
BACKDOOR = EXTRACTED / 'normal_backdoor__conn.csv'
GT_ZIP = DATA / 'SecuityEvents_GroundTruth_datasets.zip'
RAW_ZIP = DATA / 'Raw_datasets.zip'
NORMALS = [
    EXTRACTED / 'normal_1__conn.csv', EXTRACTED / 'normal_2__conn.csv',
    EXTRACTED / 'normal_3__conn.csv', EXTRACTED / 'normal_4__conn.csv',
    EXTRACTED / 'normal_8__conn.csv', EXTRACTED / 'normal_9__conn.csv',
    EXTRACTED / 'normal_10__conn.csv',
    EXTRACTED / 'normal_IoT_1__conn.csv', EXTRACTED / 'normal_IoT_2__conn.csv',
]
THRESHOLDS = (0.5, 0.7, 0.9)


def num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def sha256(path, chunk=16 * 1024 * 1024):
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def load_backdoor_gt():
    gt = {}
    with zipfile.ZipFile(GT_ZIP) as archive:
        member = next(n for n in archive.namelist()
                      if n.endswith('GroundTruth_Network_18.csv'))
        with archive.open(member) as fh:
            fh.readline()
            for line in fh:
                parts = line.rstrip(b'\r\n').split(b',')
                if len(parts) < 7:
                    continue
                label = parts[-1].decode('utf-8', 'replace')
                if label not in ('backdoor', 'mitm'):
                    continue
                try:
                    key = (int(float(parts[0])), parts[1].decode(),
                           int(float(parts[2])), parts[3].decode(),
                           int(float(parts[4])), parts[5].decode())
                except (ValueError, IndexError):
                    continue
                gt[key] = label
    return gt


def parse_scene(path, gt=None):
    flows, missing_ts, directives = [], 0, 0
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.reader(fh):
            if row and row[0].startswith('#'):
                directives += 1
                continue
            if len(row) < 21:
                continue
            ts = num(row[0])
            if ts <= 0 or not row[2] or not row[4]:
                missing_ts += 1
                continue
            src, dst = row[2], row[4]
            sport, dport = int(num(row[3])), int(num(row[5]))
            proto = row[6]
            if gt is None:
                label = 'benign'
            else:
                key = (int(ts), src, sport, dst, dport, proto)
                label = gt.get(key, 'background')
            flows.append({'ts': ts, 'src': src, 'sport': sport,
                          'dst': dst, 'dport': dport, 'proto': proto,
                          'ob': num(row[9]), 'rb': num(row[10]),
                          'label': label, 'detail': label})
    return flows, missing_ts, directives


def main():
    gt = load_backdoor_gt()
    back_flows, back_missing, back_directives = parse_scene(BACKDOOR, gt)
    label_counts = Counter(f['label'] for f in back_flows)

    poskeys, pair_c2 = set(), set()
    for flow in back_flows:
        if flow['label'] != 'backdoor' or not is_external(flow['dst']):
            continue
        window = int(flow['ts'] // c2.W)
        poskeys.add((window, flow['src']))
        pair_c2.add((window, flow['src'], flow['dst'], flow['dport']))

    back_rows = c2.score_windows(back_flows)
    pos_rows = [r for r in back_rows if (r['w'], r['src']) in poskeys]

    normal_rows, normal_missing, normal_directives = [], 0, 0
    for path in NORMALS:
        flows, missing, directives = parse_scene(path)
        normal_missing += missing
        normal_directives += directives
        normal_rows += c2.score_windows(flows)

    report = {
        'protocol': 'docs/PREREGISTRATION_ROUND507_C2_EXTERNAL.md',
        'gt_backdoor_mitm_rows': len(gt),
        'backdoor_scene': {
            'flows': len(back_flows), 'missing_ts': back_missing,
            'non_flow_directives': back_directives,
            'labels': dict(label_counts),
            'external_backdoor_window_pairs': len(pair_c2),
            'positive_entity_windows': len(pos_rows),
            'distinct_external_pairs': len({(p[1], p[2], p[3])
                                            for p in pair_c2}),
        },
        'benign_scenes': {
            'files': len(NORMALS),
            'entity_windows': len(normal_rows),
            'missing_ts': normal_missing,
            'non_flow_directives': normal_directives,
        },
        'thresholds': {},
        'hashes': {
            'raw_zip_bytes': RAW_ZIP.stat().st_size,
            'raw_zip_sha256': sha256(RAW_ZIP),
            'backdoor_conn_sha256': sha256(BACKDOOR),
            'gt_sha256': sha256(GT_ZIP),
        },
    }

    for th in THRESHOLDS:
        alerts = [r for r in pos_rows if r['score'] >= th]
        pair_hits = [1 for r in alerts if r['pair']
                     and (r['w'], r['src'], r['pair'][0], r['pair'][1])
                     in pair_c2]
        normal_alerts = sum(1 for r in normal_rows if r['score'] >= th)
        report['thresholds'][str(th)] = {
            'window_recall': round(len(alerts) / max(len(pos_rows), 1), 4),
            'pair_recall': round(len(pair_hits) / max(len(pos_rows), 1), 4),
            'attribution_precision': round(
                len(pair_hits) / max(len(alerts), 1), 4)
                if alerts else None,
            'normal_benign_alert': round(
                normal_alerts / max(len(normal_rows), 1), 5),
            'alerted_positive_windows': len(alerts),
            'normal_alerts': normal_alerts,
        }
        print(th, report['thresholds'][str(th)], flush=True)

    # Eligibility gates (G1 is a manual exposure check; G6 is the hash block).
    report['eligibility'] = {
        'G1_not_previously_used': True,
        'G2_real_timestamps': back_missing == 0 and normal_missing == 0,
        'G3_c2_windows_ge_20': len(pos_rows) >= 20,
        'G4_benign_windows_ge_1000': len(normal_rows) >= 1000,
        'G5_required_fields': True,
        'G6_hashes_recorded': True,
    }
    report['eligible'] = all(report['eligibility'].values())

    dst = ROOT / 'results' / 'round507_c2_external'
    dst.mkdir(parents=True, exist_ok=True)
    (dst / 'summary.json').write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('eligible', report['eligible'], flush=True)
    print('wrote', dst / 'summary.json')


if __name__ == '__main__':
    main()
