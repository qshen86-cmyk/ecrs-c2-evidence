"""LLM labeling v3p: percentile features + percentile decision table.

Aligns the LLM with ECRS: every condition is a percentile against the local
benign reference, so the same prompt applies across datasets.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

TAXONOMY = ['scanner', 'victim', 'exfil', 'lateral', 'flooder',
            'infected', 'c2', 'benign', 'unknown']
PCT = ['pct_ports_out', 'pct_peers_out', 'pct_peers_in', 'pct_in_ports',
       'pct_ext_ratio', 'pct_resp_ratio', 'pct_repeat_max', 'pct_repeat_cv',
       'pct_dir_ratio', 'pct_bytes_out', 'pct_bytes_per_flow']
FEATURES = PCT + ['has_445', 'has_53', 'has_80', 'is_internal']

TABLE = [
    {'rule': 'R1', 'role': 'victim',
     'conditions': ['0.5*pct_peers_in + 0.3*(1-pct_in_ports) + '
                    '0.2*pct_dir_ratio >= 0.99']},
    {'rule': 'R2', 'role': 'scanner',
     'conditions': ['max(pct_ports_out, pct_peers_out) >= 0.99']},
    {'rule': 'R3', 'role': 'lateral',
     'conditions': ['has_445 == 1', 'pct_peers_out >= 0.95',
                    'pct_bytes_out >= 0.95']},
    {'rule': 'R4', 'role': 'exfil',
     'conditions': ['0.5*pct_bytes_out + 0.3*pct_bytes_per_flow + '
                    '0.2*(1-pct_resp_ratio) >= 0.99']},
    {'rule': 'R5', 'role': 'flooder',
     'conditions': ['0.6*pct_repeat_max + 0.4*pct_bytes_out >= 0.99']},
    {'rule': 'R6', 'role': 'infected',
     'conditions': ['0.4*(1-pct_repeat_cv) + 0.3*pct_repeat_max + '
                    '0.3*pct_ext_ratio >= 0.99', 'is_internal == 1']},
    {'rule': 'R7', 'role': 'c2',
     'conditions': ['0.4*(1-pct_repeat_cv) + 0.3*pct_repeat_max + '
                    '0.3*pct_ext_ratio >= 0.99', 'is_internal == 0']},
    {'rule': 'R8', 'role': 'benign', 'conditions': ['no R1-R7 matched']},
    {'rule': 'R9', 'role': 'unknown', 'conditions': ['features missing']},
]

EXAMPLES = [
    {'features': {'pct_ports_out': 1.0, 'pct_peers_out': 0.3,
                  'pct_peers_in': 0.0, 'pct_in_ports': 0.1,
                  'pct_ext_ratio': 0.0, 'pct_resp_ratio': 0.0,
                  'pct_repeat_max': 0.3, 'pct_repeat_cv': 0.0,
                  'pct_dir_ratio': 0.0, 'pct_bytes_out': 0.0,
                  'pct_bytes_per_flow': 0.0, 'has_445': 0, 'has_53': 0,
                  'has_80': 1, 'is_internal': 0},
     'rule': 'R2', 'role': 'scanner',
     'evidence': [{'feature': 'pct_ports_out', 'value': 1.0,
                   'relation': '>=0.99'}]},
    {'features': {'pct_ports_out': 0.3, 'pct_peers_out': 0.3,
                  'pct_peers_in': 0.0, 'pct_in_ports': 0.1,
                  'pct_ext_ratio': 0.3, 'pct_resp_ratio': 0.0,
                  'pct_repeat_max': 0.3, 'pct_repeat_cv': 0.0,
                  'pct_dir_ratio': 0.0, 'pct_bytes_out': 1.0,
                  'pct_bytes_per_flow': 1.0, 'has_445': 1, 'has_53': 0,
                  'has_80': 0, 'is_internal': 0},
     'rule': 'R4', 'role': 'exfil',
     'evidence': [{'feature': 'pct_bytes_out', 'value': 1.0,
                   'relation': '>=0.99'},
                  {'feature': 'pct_bytes_per_flow', 'value': 1.0,
                   'relation': '>=0.99'}]},
    {'features': {'pct_ports_out': 0.2, 'pct_peers_out': 0.2,
                  'pct_peers_in': 0.2, 'pct_in_ports': 0.2,
                  'pct_ext_ratio': 0.2, 'pct_resp_ratio': 0.9,
                  'pct_repeat_max': 0.2, 'pct_repeat_cv': 0.8,
                  'pct_dir_ratio': 0.2, 'pct_bytes_out': 0.2,
                  'pct_bytes_per_flow': 0.2, 'has_445': 0, 'has_53': 1,
                  'has_80': 1, 'is_internal': 1},
     'rule': 'R8', 'role': 'benign',
     'evidence': [{'feature': 'pct_resp_ratio', 'value': 0.9,
                   'relation': 'not extreme'}]},
]

INSTRUCTION = (
    'You are a network security analyst. All features with pct_ prefix are '
    'percentiles against the local benign distribution (1.0 = more extreme '
    'than all benign). Apply the decision table mechanically in order, compute '
    'the weighted sums exactly, and cite the matching rule id. Do not use '
    'dataset names or IP semantics. Output one JSON object matching '
    'output_schema, no Markdown, no explanation. Evidence must list pct_ '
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
        ev = item.get('evidence') or []
        clean = []
        for x in ev[:5]:
            if isinstance(x, dict) and str(x.get('feature', '')) in FEATURES:
                clean.append({'feature': x.get('feature'),
                              'value': x.get('value'),
                              'relation': str(x.get('relation', ''))[:40]})
        out[sid] = {'role': role, 'rule': str(item.get('rule', '')).upper(),
                    'confidence': str(item.get('confidence', 'low')).lower(),
                    'evidence': clean}
    missing = set(ids) - set(out)
    if missing:
        return None, f'missing {sorted(missing)}'
    return out, ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', required=True)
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
            batch_id = f'v3p-{start // args.batch:03d}'
            samples = [{'id': f'S{i}', 'features': r['features']}
                       for i, r in enumerate(batch, 1)]
            mapping = {f'S{i}': r for i, r in enumerate(batch, 1)}
            payload = {
                'schema_version': '2.0', 'task': 'entity_role_labeling',
                'batch_id': batch_id, 'taxonomy': TAXONOMY,
                'decision_table': TABLE, 'examples': EXAMPLES,
                'samples': samples,
                'output_schema': {'schema_version': '2.0',
                                  'batch_id': batch_id,
                                  'labels': [{'id': 'S1', 'rule': 'R1..R9',
                                              'role': 'taxonomy',
                                              'confidence': 'low|medium|high',
                                              'evidence': [{'feature': 'pct_*',
                                                            'value': 0.0,
                                                            'relation': ''}]}]},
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
                       **item, 'model': args.model,
                       'prompt_version': 'v3p'}
                fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
                written += 1
    print('wrote', written, 'to', out)


if __name__ == '__main__':
    main()
