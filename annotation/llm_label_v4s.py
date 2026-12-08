"""LLM v4s: precomputed role scores, LLM only applies argmax + threshold.

Input JSONL rows must contain score_<role> and q_<role> features. This removes
arithmetic errors from the LLM; the remaining accuracy equals the rule ceiling.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

ROLES = ['scanner', 'victim', 'exfil', 'lateral', 'flooder',
         'infected', 'c2', 'benign']
INSTRUCTION = (
    'You are a rule executor. For each sample, compare the precomputed '
    'score_<role> values. Let R be the role with the largest score and S its '
    'value. If S >= q_<R>, output role=R; otherwise output role=benign. '
    'Do not recompute scores. Cite rule "ARGMAX" and evidence listing the '
    'winning score_<role> and q_<role>. Output one JSON object matching '
    'output_schema, no Markdown.\n\n')


def call(model, prompt, timeout=420):
    exe = shutil.which('claude') or 'claude'
    try:
        proc = subprocess.run([exe, '--model', model, '-p'], input=prompt,
                              capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=timeout)
    except Exception as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, proc.stderr[-300:]
    return proc.stdout.strip(), ''


def parse(text, batch_id, ids):
    t = (text or '').strip()
    if '```' in t:
        t = t.split('```')[1]
        if t.lstrip().startswith('json'):
            t = t.lstrip()[4:]
    s, e = t.find('{'), t.rfind('}')
    if s < 0 or e < 0:
        return None, 'no json'
    try:
        d = json.loads(t[s:e + 1])
    except json.JSONDecodeError as exc:
        return None, f'decode {exc}'
    if str(d.get('batch_id')) != str(batch_id):
        return None, 'batch_id'
    out = {}
    for item in d.get('labels') or []:
        sid = str(item.get('id', '')).strip()
        if sid in ids and sid not in out:
            role = str(item.get('role', '')).lower()
            out[sid] = {'role': role if role in ROLES else 'unknown',
                        'rule': str(item.get('rule', '')).upper(),
                        'confidence': str(item.get('confidence', 'low')).lower(),
                        'evidence': item.get('evidence') or []}
    missing = set(ids) - set(out)
    return (None, f'missing {sorted(missing)}') if missing else (out, '')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--batch', type=int, default=10)
    ap.add_argument('--model', default='deepseek-flash')
    args = ap.parse_args()
    rows = [json.loads(l) for l in open(args.input, encoding='utf-8') if l.strip()]
    out = Path(args.output)
    written = 0
    with out.open('w', encoding='utf-8') as fh:
        for start in range(0, len(rows), args.batch):
            batch = rows[start:start + args.batch]
            batch_id = f'v4s-{start // args.batch:03d}'
            samples = [{'id': f'S{i}', 'features': r['features']}
                       for i, r in enumerate(batch, 1)]
            mapping = {f'S{i}': r for i, r in enumerate(batch, 1)}
            payload = {
                'schema_version': '3.0', 'task': 'apply_role_threshold',
                'batch_id': batch_id, 'roles': ROLES, 'samples': samples,
                'output_schema': {'batch_id': batch_id,
                                  'labels': [{'id': 'S1', 'rule': 'ARGMAX',
                                              'role': 'taxonomy',
                                              'confidence': 'high',
                                              'evidence': ['score_x>=q_x']}]},
            }
            prompt = INSTRUCTION + json.dumps(payload, ensure_ascii=False)
            parsed, err = None, ''
            for _ in range(2):
                text, err = call(args.model, prompt)
                if text is not None:
                    parsed, err = parse(text, batch_id, set(mapping))
                if parsed is not None:
                    break
            if parsed is None:
                print('batch', batch_id, 'failed', err[:100])
                continue
            for sid, item in parsed.items():
                rec = {'id': mapping[sid]['id'],
                       'true_label': mapping[sid].get('true_label'),
                       **item, 'model': args.model, 'prompt_version': 'v4s'}
                fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
                written += 1
    print('wrote', written, 'to', out)


if __name__ == '__main__':
    main()
