"""LLM-assisted labeling via the local `claude -p` CLI.

Input rows are blinded: dataset/capture names are removed and samples are
renamed S1..Sn per batch. Output is JSONL with model, prompt hash and evidence.

Usage:
    python annotation/llm_label.py --limit 8 --output annotation/labels_llm_test.jsonl
    python annotation/llm_label.py --output annotation/labels_llm.jsonl
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import subprocess
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / 'samples.csv'
HUMAN = ROOT / 'labels_user.jsonl'

ROLES = ('scanner', 'c2', 'infected', 'exfil', 'victim',
         'relay', 'benign', 'unknown', 'flooder', 'lateral')

RUBRIC = '''你是网络安全分析师。根据下面的行为统计，给每个实体（IP）分配一个角色。
可选角色：scanner（端口/主机扫描）、c2（信标/命令控制）、infected（内部被控主机）、
exfil（大量外传出）、victim（被大量入向打击）、relay（先入后出的中转）、
flooder（高频泛洪/DoS）、lateral（SMB/远程服务横向移动）、benign（正常）、unknown（信息不足）。
判断只看行为，不要猜 IP 或端口含义；拿不准就选 unknown。
只输出 JSON 数组，不要 Markdown，不要解释。每个元素：
{"id":"S1","role":"...","confidence":"low|medium|high","evidence":"<=120字，引用具体数字"}
'''

FIELDS = ('flows_out', 'flows_in', 'peers_out', 'ports_out',
          'bytes_out', 'bytes_in', 'ext_bytes_out', 'repeat_max',
          'top_dests', 'example_flows')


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


def make_prompt(batch):
    lines = [RUBRIC, '']
    for i, row in enumerate(batch, 1):
        flows = (row['example_flows'] or '').replace(' || ', '\n')[:900]
        lines.append(f'实体 S{i}:')
        lines.append(f"  flows_out={row['flows_out']} flows_in={row['flows_in']} "
                     f"peers={row['peers_out']} ports={row['ports_out']} "
                     f"bytes_out={row['bytes_out']} bytes_in={row['bytes_in']} "
                     f"ext_bytes_out={row['ext_bytes_out']} repeat_max={row['repeat_max']}")
        lines.append(f"  top_dests={row['top_dests']}")
        lines.append(f'  example_flows:\n{flows}')
        lines.append('')
    return '\n'.join(lines)


def call_claude(prompt):
    exe = shutil.which('claude') or 'claude'
    try:
        proc = subprocess.run([exe, '-p'], input=prompt,
                              capture_output=True, text=True, timeout=240)
    except Exception as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, proc.stderr[-500:]
    return proc.stdout.strip(), ''


def parse_json(text):
    if not text:
        return None
    t = text.strip()
    if '```' in t:
        t = t.split('```')[1]
        if t.startswith('json'):
            t = t[4:]
    start, end = t.find('['), t.rfind(']')
    if start < 0 or end < 0:
        return None
    try:
        data = json.loads(t[start:end + 1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, list) else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', default=str(ROOT / 'labels_llm.jsonl'))
    ap.add_argument('--batch', type=int, default=10)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--include-labeled', action='store_true')
    args = ap.parse_args()

    rows = load_rows()
    human = load_human()
    if not args.include_labeled:
        rows = [r for r in rows if r['sample_id'] not in human]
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
    for start in range(0, total, args.batch):
        batch = rows[start:start + args.batch]
        prompt = make_prompt(batch)
        digest = hashlib.sha256(prompt.encode('utf-8')).hexdigest()[:16]
        text, err = call_claude(prompt)
        data = parse_json(text)
        if data is None:
            print(f'batch {start // args.batch}: parse failed ({err[:120]})')
            continue
        mapping = {f'S{i}': row for i, row in enumerate(batch, 1)}
        with out.open('a', encoding='utf-8') as fh:
            for item in data:
                sid = str(item.get('id', '')).strip()
                row = mapping.get(sid)
                if row is None:
                    continue
                role = str(item.get('role', '')).strip().lower()
                if role not in ROLES:
                    role = 'unknown'
                rec = {
                    'sample_id': row['sample_id'],
                    'ip': row['ip'],
                    'role': role,
                    'confidence': str(item.get('confidence', '')).lower(),
                    'evidence': str(item.get('evidence', ''))[:200],
                    'annotator': 'llm',
                    'model': 'claude-cli/deepseek-flash',
                    'prompt_hash': digest,
                    'ts': dt.datetime.now().isoformat(),
                }
                fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
                written += 1
        print(f'batch {start // args.batch}: {len(data)} labels '
              f'({written}/{total})')
    print('wrote', written, 'to', out)


if __name__ == '__main__':
    main()
