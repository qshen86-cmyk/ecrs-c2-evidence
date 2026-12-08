"""Build v4s inputs (precomputed ECRS scores) from the v3p percentile rows.

Keeps the LLM as a pure rule executor. Scores follow the current ECRS
formulas, so when a rule changes only this script and the LLM rerun are needed.
"""
from __future__ import annotations

import json
from pathlib import Path

Q = {'scanner': 0.95, 'exfil': 0.99, 'flooder': 0.95,
     'victim': 0.99, 'infected': 0.99}
SRC = Path('annotation/llm_v3p_windows40.jsonl')
DST = Path('annotation/llm_v4s_windows40.jsonl')


def score(f):
    p = {k: float(f['pct_' + k]) for k in (
        'ports_out', 'peers_out', 'peers_in', 'in_ports', 'ext_ratio',
        'resp_ratio', 'repeat_max', 'repeat_cv', 'dir_ratio', 'bytes_out',
        'bytes_per_flow')}
    return {
        'scanner': max(p['ports_out'], p['peers_out']),
        'exfil': 0.5 * p['bytes_out'] + 0.3 * p['bytes_per_flow']
        + 0.2 * (1 - p['resp_ratio']),
        'flooder': 0.6 * p['repeat_max'] + 0.4 * p['bytes_out'],
        'victim': 0.5 * p['peers_in'] + 0.3 * (1 - p['in_ports'])
        + 0.2 * p['dir_ratio'],
        'infected': 0.4 * (1 - p['repeat_cv']) + 0.3 * p['repeat_max']
        + 0.3 * p['ext_ratio'],
    }


def main():
    n = 0
    with DST.open('w', encoding='utf-8') as fh:
        for line in SRC.open(encoding='utf-8'):
            if not line.strip():
                continue
            r = json.loads(line)
            f = dict(r['features'])
            for role, v in score(f).items():
                f['score_' + role] = round(v, 4)
                f['q_' + role] = Q[role]
            fh.write(json.dumps({'id': r['id'], 'features': f,
                                 'true_label': r.get('true_label')},
                                ensure_ascii=False) + '\n')
            n += 1
    print('wrote', n, 'to', DST)


if __name__ == '__main__':
    main()
