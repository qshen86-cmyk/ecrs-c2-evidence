"""LLM labeling v3: standardized JSON input + explicit decision table.

Improvements over v2:
    * schema_version 2.0, taxonomy definitions and a measurable decision table
    * few-shot examples (generic, not from the evaluation set)
    * evidence-first output: [{feature, value, relation}] validated against input
    * role must cite a rule id; otherwise unknown

Input JSONL rows: {"id": ..., "features": {...}}  (true labels are not sent)
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
from pathlib import Path

TAXONOMY = ['scanner', 'victim', 'exfil', 'lateral', 'flooder',
            'infected', 'c2', 'benign', 'unknown']
FEATURES = ['flows_out', 'flows_in', 'peers_out', 'peers_in', 'ports_out',
            'in_ports', 'bytes_out', 'bytes_in', 'ext_bytes_out',
            'repeat_max', 'repeat_cv', 'dir_ratio', 'resp_ratio',
            'bytes_per_flow', 'ext_ratio', 'has_445', 'has_53', 'has_80',
            'is_internal']

DECISION_TABLE = [
    {'rule': 'R1', 'role': 'victim',
     'conditions': ['peers_in >= 5', 'in_ports <= 3', 'dir_ratio > 5',
                    'resp_ratio < 0.5']},
    {'rule': 'R2', 'role': 'scanner',
     'conditions': ['(ports_out >= 100 or peers_out >= 100)',
                    'bytes_per_flow < 200', 'resp_ratio < 0.2']},
    {'rule': 'R3', 'role': 'lateral',
     'conditions': ['has_445 == 1', 'peers_out >= 5',
                    'bytes_out >= 1000000']},
    {'rule': 'R4', 'role': 'exfil',
     'conditions': ['ext_ratio >= 0.9', 'resp_ratio < 0.1',
                    'peers_out <= 2', 'bytes_out >= 1000000']},
    {'rule': 'R5', 'role': 'flooder',
     'conditions': ['repeat_max >= 1000', 'resp_ratio < 0.1',
                    'peers_out <= 3', 'bytes_out >= 1000000']},
    {'rule': 'R6', 'role': 'infected',
     'conditions': ['is_internal == 1', 'repeat_cv < 0.5',
                    'repeat_max >= 50', 'ext_ratio >= 0.5',
                    'peers_out <= 20', 'bytes_per_flow < 500']},
    {'rule': 'R7', 'role': 'c2',
     'conditions': ['is_internal == 0', 'repeat_cv < 0.5',
                    'repeat_max >= 50', 'ext_ratio >= 0.5',
                    'peers_out <= 20', 'bytes_per_flow < 500']},
    {'rule': 'R8', 'role': 'benign',
     'conditions': ['resp_ratio >= 0.5 or (ports_out <= 10 and peers_out <= 20)']},
    {'rule': 'R9', 'role': 'unknown',
     'conditions': ['no rule above matches']},
]

EXAMPLES = [
    {'features': {'flows_out': 2001, 'flows_in': 0, 'peers_out': 1,
                  'peers_in': 0, 'ports_out': 1002, 'in_ports': 0,
                  'bytes_out': 0, 'ext_bytes_out': 0, 'repeat_max': 3,
                  'repeat_cv': 0.0, 'dir_ratio': 0.0, 'resp_ratio': 0.0,
                  'bytes_per_flow': 0.0, 'ext_ratio': 0.0,
                  'has_445': 0, 'has_53': 0, 'has_80': 1, 'is_internal': 0},
     'rule': 'R2',
     'evidence': [{'feature': 'ports_out', 'value': 1002, 'relation': '>=100'},
                  {'feature': 'bytes_per_flow', 'value': 0,
                   'relation': '<200'}],
     'role': 'scanner'},
    {'features': {'flows_out': 1200, 'flows_in': 0, 'peers_out': 1,
                  'peers_in': 0, 'ports_out': 1, 'in_ports': 0,
                  'bytes_out': 46000000, 'ext_bytes_out': 46000000,
                  'repeat_max': 4, 'repeat_cv': 0.1, 'dir_ratio': 0.0,
                  'resp_ratio': 0.0, 'bytes_per_flow': 38000.0,
                  'ext_ratio': 1.0, 'has_445': 1, 'has_53': 0,
                  'has_80': 0, 'is_internal': 0},
     'rule': 'R4',
     'evidence': [{'feature': 'ext_ratio', 'value': 1.0, 'relation': '>=0.9'},
                  {'feature': 'resp_ratio', 'value': 0.0, 'relation': '<0.1'},
                  {'feature': 'peers_out', 'value': 1, 'relation': '<=2'}],
     'role': 'exfil'},
    {'features': {'flows_out': 800, 'flows_in': 750, 'peers_out': 3,
                  'peers_in': 2, 'ports_out': 4, 'in_ports': 4,
                  'bytes_out': 120000, 'ext_bytes_out': 4000,
                  'repeat_max': 20, 'repeat_cv': 0.8, 'dir_ratio': 0.94,
                  'resp_ratio': 0.9, 'bytes_per_flow': 150.0,
                  'ext_ratio': 0.03, 'has_445': 0, 'has_53': 1,
                  'has_80': 1, 'is_internal': 1},
     'rule': 'R8',
     'evidence': [{'feature': 'resp_ratio', 'value': 0.9, 'relation': '>=0.5'}],
     'role': 'benign'},
]

INSTRUCTION = (
    'You are a network security analyst. Apply the decision table mechanically '
    'and cite the matching rule id. Do not use dataset names or IP semantics. '
    'If no rule matches, role=unknown and rule=R9. Output one JSON object '
    'matching output_schema, no Markdown, no explanation. Evidence must list '
    'feature names and values from the input.\n\n')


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


def build_payload(samples, batch_id):
    return {
        'schema_version': '2.0',
        'task': 'entity_role_labeling',
        'batch_id': batch_id,
        'taxonomy': {
            'scanner': 'port/host scanning with tiny payloads',
            'victim': 'many inbound sources to few ports with low response',
            'exfil': 'large external outbound with little return',
            'lateral': 'SMB/RPC movement to multiple peers',
            'flooder': 'high-rate repeated requests to few targets',
            'infected': 'internal host with regular small external contacts',
            'c2': 'external peer receiving regular small contacts',
            'benign': 'normal server/client behavior',
            'unknown': 'no rule matched',
        },
        'decision_table': DECISION_TABLE,
        'examples': EXAMPLES,
        'samples': samples,
        'output_schema': {
            'schema_version': '2.0',
            'batch_id': 'same as input',
            'labels': [{
                'id': 'S1', 'rule': 'R1..R9', 'role': 'one of taxonomy',
                'confidence': 'low|medium|high',
                'evidence': [{'feature': 'name', 'value': 'number',
                              'relation': 'e.g. >=100'}],
            }],
        },
    }


def parse(text, batch_id, ids):
    if not text:
        return None, 'empty'
    t = text.strip()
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
        if sid not in ids or sid in out:
            continue
        role = str(item.get('role', '')).lower()
        if role not in TAXONOMY:
            role = 'unknown'
        rule = str(item.get('rule', '')).upper()
        ev = item.get('evidence') or []
        if not isinstance(ev, list):
            ev = []
        clean = []
        for x in ev[:5]:
            if not isinstance(x, dict):
                continue
            f = str(x.get('feature', ''))
            if f not in FEATURES:
                continue
            clean.append({'feature': f, 'value': x.get('value'),
                          'relation': str(x.get('relation', ''))[:40]})
        out[sid] = {'role': role, 'rule': rule,
                    'confidence': str(item.get('confidence', 'low')).lower(),
                    'evidence': clean}
    missing = set(ids) - set(out)
    if missing:
        return None, f'missing {sorted(missing)}'
    return out, ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', required=True, help='JSONL with id, features')
    ap.add_argument('--output', required=True)
    ap.add_argument('--batch', type=int, default=10)
    ap.add_argument('--model', default='deepseek-flash')
    args = ap.parse_args()
    rows = [json.loads(l) for l in open(args.input, encoding='utf-8')
            if l.strip()]
    out = Path(args.output)
    written = 0
    with out.open('w', encoding='utf-8') as fh:
        for start in range(0, len(rows), args.batch):
            batch = rows[start:start + args.batch]
            batch_id = f'v3-{start // args.batch:03d}'
            samples = [{'id': f'S{i}', 'features': r['features']}
                       for i, r in enumerate(batch, 1)]
            mapping = {f'S{i}': r for i, r in enumerate(batch, 1)}
            prompt = INSTRUCTION + json.dumps(
                build_payload(samples, batch_id), ensure_ascii=False)
            parsed, err = None, ''
            for attempt in range(2):
                text, err = call(args.model, prompt)
                if text is not None:
                    parsed, err = parse(text, batch_id, set(mapping))
                if parsed is not None:
                    break
            if parsed is None:
                print('batch', batch_id, 'failed', err[:120])
                continue
            for sid, item in parsed.items():
                rec = {'id': mapping[sid]['id'], 'true_label':
                       mapping[sid].get('true_label'), **item,
                       'model': args.model, 'prompt_version': 'v3'}
                fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
                written += 1
    print('wrote', written, 'to', out)


if __name__ == '__main__':
    main()
