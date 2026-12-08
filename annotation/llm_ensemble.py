"""Multi-LLM ensemble labeling with majority vote, judge and consensus records.

ASCII-only prompts to avoid shell/encoding corruption. Uses the strict JSON
protocol from llm_label_schema.py.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_label_schema import (
    TAXONOMY, build_payload, load_human, load_rows, parse_output,
)

CONF = {'low': 0, 'medium': 1, 'high': 2}

BASE = ('You are a network security analyst. Follow output_schema strictly. '
        'Output one JSON object only, no Markdown, no explanation. '
        'Every evidence item must cite feature names and values from the input.\n')

COMMON = (
    'Hard rules, in order:\n'
    '1) peers_in >= 5 and in_ports <= 3 and dir_ratio > 1 -> victim.\n'
    '2) Outbound mainly to 445/139: peers_out >= 5 -> lateral; peers_out <= 2 and '
    'large data -> exfil.\n'
    '3) ext_ratio > 0.9 and resp_ratio < 0.1 and peers_out <= 2 -> exfil.\n'
    '4) Internal host with repeat_cv < 0.5, high repeat_max, small external '
    'bytes -> infected; if the subject is an external peer -> c2.\n'
    '5) Many ports or peers with small bytes_per_flow -> scanner.\n'
    '6) High-rate repeated flows to few targets with very low resp_ratio -> '
    'flooder; if resp_ratio is near 1 (normal DNS/NTP) -> benign.\n'
    '7) Otherwise -> benign; insufficient evidence -> unknown.\n\n')

STYLE_A = BASE + COMMON

STYLE_C = BASE + COMMON + (
    'Conservative mode: choose an attack role only with explicit, citable '
    'evidence. If the evidence only shows volume but not intent, choose '
    'benign or unknown.\n\n')

STYLE_D = BASE + COMMON + (
    'Aggressive mode: choose the most likely attack role whenever there is '
    'any behavioral signal; use unknown only when almost no information is '
    'available. Prioritize scanner/flooder/infected/exfil/lateral.\n\n')

JUDGE_PROMPT = (
    'You are the adjudicator. Given the entity features and the votes of '
    'three labelers, choose the final role (or unknown if evidence is '
    'insufficient). Output JSON only: '
    '{"role":"...","confidence":"low|medium|high","evidence":["..."]}. '
    'No Markdown, no explanation.\n')

LABELERS = [
    {'name': 'flash-A', 'model': 'deepseek-flash', 'prompt': STYLE_A},
    {'name': 'flash-C', 'model': 'deepseek-flash', 'prompt': STYLE_C},
    {'name': 'v4-D', 'model': 'DeepSeek-V4-Pro', 'prompt': STYLE_D},
]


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


def call_judge(sample, votes, model='DeepSeek-V4-Pro'):
    body = json.dumps({'sample': sample, 'votes': votes}, ensure_ascii=False)
    text, _ = call(model, JUDGE_PROMPT + body)
    if text is None:
        return None
    start, end = text.find('{'), text.rfind('}')
    if start < 0 or end < 0:
        return None
    try:
        data = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None
    role = str(data.get('role', '')).strip().lower()
    return role if role in TAXONOMY else None


def resolve(votes):
    roles = [v['role'] for v in votes.values() if v]
    counts = Counter(roles)
    if not counts:
        return 'unknown', 0, 'no-votes'
    top = counts.most_common()
    if top[0][1] > len(roles) / 2:
        return top[0][0], top[0][1], 'majority'
    tied = [r for r, c in top if c == top[0][1]]
    if len(tied) == 1:
        return tied[0], top[0][1], 'plurality'
    scores = {r: 0 for r in tied}
    for v in votes.values():
        if v and v['role'] in scores:
            scores[v['role']] += CONF.get(v.get('confidence', 'low'), 0)
    best = max(scores, key=scores.get)
    if list(scores.values()).count(scores[best]) > 1:
        return 'unknown', top[0][1], 'tie'
    return best, top[0][1], 'confidence-tiebreak'


def routable(row):
    ip = row.get('ip') or ''
    if not ip or ':' in ip:
        return False
    try:
        last = int(ip.split('.')[-1])
    except ValueError:
        return False
    if last in (0, 255):
        return False
    return not ip.startswith(('224.', '239.', '169.254.'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', required=True)
    ap.add_argument('--batch', type=int, default=8)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--skip-nonroutable', action='store_true')
    ap.add_argument('--only-human', action='store_true')
    args = ap.parse_args()

    rows = load_rows()
    human = load_human()
    if args.only_human:
        rows = [r for r in rows if r['sample_id'] in human]
    if args.skip_nonroutable:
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

    for start in range(0, total, args.batch):
        batch = rows[start:start + args.batch]
        batch_id = f'ensemble-{start // args.batch:04d}'
        payload = build_payload(batch, batch_id)
        body = json.dumps(payload, ensure_ascii=False)
        mapping = {f'S{i}': row for i, row in enumerate(batch, 1)}
        votes = {sid: {} for sid in mapping}

        for labeler in LABELERS:
            t0 = time.time()
            text, err = call(labeler['model'], labeler['prompt'] + body)
            print(f'{batch_id} {labeler["name"]} {round(time.time()-t0,1)}s',
                  flush=True)
            parsed = None
            perr = ''
            if text is not None:
                parsed, perr = parse_output(text, batch_id, mapping)
            if parsed is None:
                t1 = time.time()
                text, err = call(labeler['model'], labeler['prompt'] + body)
                print(f'  retry {round(time.time()-t1,1)}s', flush=True)
                if text is not None:
                    parsed, perr = parse_output(text, batch_id, mapping)
            if parsed is None:
                print(f'  failed {err[:80]} {perr[:80]}', flush=True)
                continue
            for sid, item in parsed.items():
                votes[sid][labeler['name']] = item

        with out.open('a', encoding='utf-8') as fh:
            for sid, row in mapping.items():
                role, support, status = resolve(votes[sid])
                judge_role = None
                if status in ('tie', 'no-votes') or support < 2:
                    judge_role = call_judge(
                        payload['samples'][int(sid[1:]) - 1],
                        votes[sid])
                    if judge_role:
                        role = judge_role
                        status = 'judge'
                rec = {
                    'sample_id': row['sample_id'],
                    'ip': row['ip'],
                    'role': role,
                    'support': support,
                    'n_votes': len(votes[sid]),
                    'vote_status': status,
                    'votes': {k: v['role'] for k, v in votes[sid].items()},
                    'judge_role': judge_role,
                    'needs_review': status in ('tie', 'no-votes'),
                    'annotator': 'llm_ensemble',
                    'batch_id': batch_id,
                    'ts': dt.datetime.now().isoformat(),
                }
                fh.write(json.dumps(rec, ensure_ascii=False) + '\n')
                written += 1
        print(f'{batch_id}: {len(mapping)} consensus ({written}/{total})',
              flush=True)
    print('wrote', written, 'to', out)


if __name__ == '__main__':
    main()
