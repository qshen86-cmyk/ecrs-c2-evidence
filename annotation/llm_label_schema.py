"""LLM-assisted labeling with a strict JSON in / JSON out protocol.

Protocol:
    input  : {"schema_version":"1.0","task":"entity_role_labeling",
              "batch_id":..., "taxonomy":[...], "guidance":{...},
              "samples":[{id, features, top_dests, examples}],
              "output_schema":{...}}
    output : {"schema_version":"1.0","batch_id":...,"labels":[
              {id, role, confidence, evidence[], chain_id, chain_order,
               abstain_reason}]}

The local `claude -p` CLI is called through stdin; the batch is validated and
retried once if the JSON is malformed or the id/role sets are invalid.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / 'samples.csv'
HUMAN = ROOT / 'labels_user.jsonl'
SCHEMA_VERSION = '1.0'
TAXONOMY = ['scanner', 'c2', 'infected', 'exfil', 'victim',
            'relay', 'flooder', 'lateral', 'benign', 'unknown']
CONFIDENCE = {'low', 'medium', 'high'}
FEATURES = ('flows_out', 'flows_in', 'peers_out', 'ports_out',
            'bytes_out', 'bytes_in', 'ext_bytes_out', 'repeat_max',
            'repeat_cv', 'dir_ratio', 'resp_ratio', 'peers_in', 'in_ports')

INSTRUCTION = ('你是网络安全分析师。请严格按 output_schema 输出一个 JSON 对象，'
               '不要 Markdown，不要解释。只根据行为证据判断；拿不准选 unknown。'
               '每个 label 的 evidence 必须引用输入中的特征名与数值。\\n\\n')

OUTPUT_SCHEMA = {
    'schema_version': '1.0',
    'batch_id': 'same as input',
    'labels': [{
        'id': 'sample id, e.g. S1',
        'role': 'one of taxonomy',
        'confidence': 'low|medium|high',
        'evidence': ['string citing feature=value'],
        'chain_id': 'string or null',
        'chain_order': 'integer or null',
        'abstain_reason': 'string or null',
    }],
}


def load_rows():
    with SAMPLES.open(encoding='utf-8') as fh:
        return list(csv.DictReader(fh))


def load_human():
    done = {}
    if HUMAN.exists():
        for line in HUMAN.read_text(encoding='utf-8').splitlines():
            if line.strip():
                r = json.loads(line)
                done[r['sample_id']] = r['role']
    return done


def as_int(value):
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


def build_payload(batch, batch_id):
    samples = []
    for i, row in enumerate(batch, 1):
        examples = [e.strip() for e in
                    (row['example_flows'] or '').split(' || ') if e.strip()][:5]
        feats = {}
        for k in FEATURES:
            try:
                feats[k] = float(row.get(k) or 0)
            except (TypeError, ValueError):
                feats[k] = 0.0
        feats['top_ports'] = row.get('top_ports', '')
        feats['top_in_ports'] = row.get('top_in_ports', '')
        feats['proto_mix'] = row.get('proto_mix', '')
        feats['bytes_per_flow'] = int(feats['bytes_out'] / max(feats['flows_out'], 1))
        feats['ext_ratio'] = round(feats['ext_bytes_out'] / max(feats['bytes_out'], 1), 3)
        feats['in_out_ratio'] = round(feats['flows_in'] / max(feats['flows_out'], 1), 3)
        try:
            t0 = dt.datetime.fromisoformat(row['first_ts'])
            t1 = dt.datetime.fromisoformat(row['last_ts'])
            feats['duration_s'] = int((t1 - t0).total_seconds())
        except Exception:
            feats['duration_s'] = 0
        samples.append({
            'id': f'S{i}',
            'features': feats,
            'top_dests': [d for d in (row['top_dests'] or '').split(';') if d][:5],
            'examples': examples,
        })
    return {
        'schema_version': SCHEMA_VERSION,
        'task': 'entity_role_labeling',
        'batch_id': batch_id,
        'taxonomy': TAXONOMY,
        'guidance': {
            'rule': 'only behavior; do not guess from IP or port meaning; '
                    'abstain with unknown',
            'evidence': 'cite feature names and values from the input',
        },
        'samples': samples,
        'output_schema': OUTPUT_SCHEMA,
    }


def call_claude(prompt):
    exe = shutil.which('claude') or 'claude'
    try:
        proc = subprocess.run([exe, '-p'], input=prompt,
                              capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=300)
    except Exception as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, proc.stderr[-400:]
    return proc.stdout.strip(), ''


def parse_output(text, batch_id, mapping):
    if not text:
        return None, 'empty output'
    t = text.strip()
    if '```' in t:
        t = t.split('```')[1]
        if t.lstrip().startswith('json'):
            t = t.lstrip()[4:]
    start, end = t.find('{'), t.rfind('}')
    if start < 0 or end < 0:
        return None, 'no JSON object'
    try:
        data = json.loads(t[start:end + 1])
    except json.JSONDecodeError as exc:
        return None, f'json decode: {exc}'
    if not isinstance(data, dict):
        return None, 'not an object'
    if str(data.get('batch_id')) != str(batch_id):
        return None, 'batch_id mismatch'
    labels = data.get('labels')
    if not isinstance(labels, list):
        return None, 'labels missing'
    result = {}
    for item in labels:
        if not isinstance(item, dict):
            continue
        sid = str(item.get('id', '')).strip()
        if sid not in mapping or sid in result:
            continue
        role = str(item.get('role', '')).strip().lower()
        if role not in TAXONOMY:
            role = 'unknown'
        conf = str(item.get('confidence', '')).strip().lower()
        if conf not in CONFIDENCE:
            conf = 'low'
        ev = item.get('evidence')
        if isinstance(ev, str):
            ev = [ev]
        if not isinstance(ev, list):
            ev = []
        ev = [str(x)[:160] for x in ev][:5]
        chain_id = item.get('chain_id')
        if chain_id in ('', 'null'):
            chain_id = None
        order = item.get('chain_order')
        if order in ('', 'null'):
            order = None
        try:
            order = int(order) if order is not None else None
        except (TypeError, ValueError):
            order = None
        result[sid] = {
            'role': role, 'confidence': conf, 'evidence': ev,
            'chain_id': str(chain_id) if chain_id is not None else None,
            'chain_order': order,
            'abstain_reason': item.get('abstain_reason'),
        }
    missing = set(mapping) - set(result)
    if missing:
        return None, f'missing ids: {sorted(missing)}'
    return result, ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', default=str(ROOT / 'labels_llm.jsonl'))
    ap.add_argument('--batch', type=int, default=20)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--include-labeled', action='store_true')
    ap.add_argument('--only-human', action='store_true')
    ap.add_argument('--skip-nonroutable', action='store_true')
    args = ap.parse_args()

    rows = load_rows()
    human = load_human()
    if args.only_human:
        rows = [r for r in rows if r['sample_id'] in human]
    elif not args.include_labeled:
        rows = [r for r in rows if r['sample_id'] not in human]
    if args.skip_nonroutable:
        def routable(r):
            ip = r['ip']
            if ':' in ip or not ip:
                return False
            try:
                last = int(ip.split('.')[-1])
            except ValueError:
                return False
            if last in (0, 255):
                return False
            return not ip.startswith(('224.', '239.', '169.254.'))
        rows = [r for r in rows if routable(r)]
    if args.limit:
        rows = rows[:args.limit]

    out = Path(args.output)
    done = set()
    if out.exists():
        for line in out.read_text(encoding='utf-8').splitlines():
            if line.strip():
                done.add(json.loads(line)['sample_id'])
    rows = [r for r in rows if r['sample_id'] not in done]
    total = len(rows)
    written = 0
    failed_batches = []

    for start in range(0, total, args.batch):
        batch = rows[start:start + args.batch]
        batch_id = f'batch-{start // args.batch:04d}'
        payload = build_payload(batch, batch_id)
        prompt = INSTRUCTION + json.dumps(payload, ensure_ascii=False)
        digest = hashlib.sha256(prompt.encode('utf-8')).hexdigest()[:16]
        mapping = {f'S{i}': row for i, row in enumerate(batch, 1)}

        result, err = None, ''
        for attempt in range(2):
            text, err = call_claude(prompt if attempt == 0 else
                                    prompt + '\n\n上一次输出不是合法 JSON，'
                                    '请只输出符合 output_schema 的 JSON 对象。')
            if text is None:
                continue
            result, err = parse_output(text, batch_id, mapping)
            if result is not None:
                break

        if result is None:
            failed_batches.append(batch_id)
            print(f'{batch_id}: FAILED ({err[:120]})')
            continue

        with out.open('a', encoding='utf-8') as fh:
            for sid, row in mapping.items():
                rec = {
                    'sample_id': row['sample_id'],
                    'ip': row['ip'],
                    **result[sid],
                    'annotator': 'llm',
                    'model': 'claude-cli/deepseek-flash',
                    'schema_version': SCHEMA_VERSION,
                    'batch_id': batch_id,
                    'prompt_hash': digest,
                    'ts': dt.datetime.now().isoformat(),
                }
                fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
                written += 1
        print(f'{batch_id}: {len(result)} labels ({written}/{total})')

    print('wrote', written, 'to', out)
    if failed_batches:
        print('failed batches:', failed_batches)


if __name__ == '__main__':
    main()
