"""Round 538: focused LLM annotation of the TLS and SSH groups.

The span rule abstains on both groups because their first-packet spans
exceed 0.25 s.  This runs the 3-role annotator only on those records.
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
    ap.add_argument('--steps', default='s02,s03')
    ap.add_argument('--dports', default='22,443')
    ap.add_argument('--model', default='deepseek-flash')
    args = ap.parse_args()

    steps = set(args.steps.split(','))
    dports = {int(x) for x in args.dports.split(',')}
    rows = [json.loads(line) for line in
            Path(args.records).read_text(encoding='utf-8').splitlines()
            if line.strip()]
    chosen = [r for r in rows
              if r['step_id'] in steps
              and r['sample']['candidate']['dport'] in dports]

    def call(prompt):
        text, _err = NET.call_claude(prompt, args.model)
        return text or '{}'

    out = []
    for r in chosen:
        rec = ANN.annotate(r['sample'], call, call)
        rec.update({'step_id': r['step_id'], 'flow_id': r['flow_id']})
        out.append(rec)
        print(json.dumps(rec, ensure_ascii=False), flush=True)
    Path(args.output).write_text(
        '\n'.join(json.dumps(r, ensure_ascii=False) for r in out) + '\n',
        encoding='utf-8')
    print(f'wrote {len(out)} records')


if __name__ == '__main__':
    main()
