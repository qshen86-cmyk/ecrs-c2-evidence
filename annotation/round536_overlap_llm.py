"""Round 536: focused 3-role annotation of the overlapping 22-port flows.

Only the four decisive flows are annotated:
  s01 owns 37280 (recon) and 37270 is the ssh flow;
  s02 owns 37270 (ssh) and 37280 is the recon flow.
This tests whether the LLM can assign each truth flow to its own step and
reject the cross-step candidate, without running the full pool.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'net531', ROOT / 'annotation' / 'round531_network_only_annotation.py')
NET = importlib.util.module_from_spec(spec)
spec.loader.exec_module(NET)
ANN = NET.ANN


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--records', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--model', default='deepseek-flash')
    args = ap.parse_args()

    rows = [json.loads(line) for line in
            Path(args.records).read_text(encoding='utf-8').splitlines()
            if line.strip()]
    chosen = []
    for r in rows:
        c = r['sample']['candidate']
        if c['dport'] != 22:
            continue
        if r['flow_id'] in ('s01:10.77.250.20:37280:10.77.250.10:22',
                            's01:10.77.250.20:37270:10.77.250.10:22',
                            's02:10.77.250.20:37270:10.77.250.10:22',
                            's02:10.77.250.20:37280:10.77.250.10:22'):
            chosen.append(r)

    def call(prompt):
        text, _err = NET.call_claude(prompt, args.model)
        return text or '{}'

    out = []
    for r in chosen:
        rec = ANN.annotate(r['sample'], call, call)
        rec.update({'step_id': r['step_id'], 'flow_id': r['flow_id'],
                    'truth_step': 's01' if '37280' in r['flow_id']
                    else 's02'})
        out.append(rec)
        print(json.dumps(rec, ensure_ascii=False), flush=True)

    Path(args.output).write_text(
        '\n'.join(json.dumps(r, ensure_ascii=False) for r in out) + '\n',
        encoding='utf-8')
    print(f'wrote {len(out)} records')


if __name__ == '__main__':
    main()
