"""Round 527: structured, multi-role LLM step annotator (no human review).

The LLM never sees free-form packet text; it sees a JSON candidate generated
by deterministic joins (step PID/time -> auditd socket -> Zeek flow). It may
only return a decision about an existing flow_id, with evidence field names.

Pipeline:
  1. deterministic anchor: if auditd + Zeek agree on the 5-tuple and time,
     label identified without the LLM;
  2. otherwise, three roles (auditor, skeptic, timeline) vote;
  3. validator rejects invented flow_ids/fields/decisions;
  4. 2/3 consensus -> supports/not_support; disagreement -> unknown;
  5. judge only on disagreement; invalid judge -> unknown.

Output labels are a *silver standard*, not independent ground truth.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Callable

DECISIONS = ('supports_step', 'not_support', 'unknown')
ROLES = ('auditor', 'skeptic', 'timeline')


def validate_output(text, sample):
    """Return (parsed_or_None, error). No free text accepted."""
    t = (text or '').strip()
    if '```' in t:
        parts = t.split('```')
        t = next((p for p in parts if '{' in p), parts[-1])
        t = t.replace('json', '', 1).strip() if t.startswith('json') else t
    if not t.startswith('{'):
        start, end = t.find('{'), t.rfind('}')
        if start != -1 and end > start:
            t = t[start:end + 1]
    try:
        out = json.loads(t)
    except Exception as exc:
        return None, f'json: {exc}'
    fid = out.get('flow_id')
    if fid != sample['candidate']['flow_id']:
        return None, 'unknown flow_id'
    if out.get('decision') not in DECISIONS:
        return None, 'bad decision'
    fields = out.get('evidence_fields')
    # Models often return {field: value} instead of [field]; both are
    # structured and only the key set is used for the hallucination check.
    if isinstance(fields, dict):
        fields = list(fields.keys())
    if not isinstance(fields, list) or not fields:
        return None, 'no evidence_fields'
    if not all(isinstance(f, str) for f in fields):
        return None, 'non-string evidence field'
    allowed = set(sample['candidate']) | set(sample.get('context', {}))
    if any(f not in allowed for f in fields):
        return None, 'invented evidence field'
    try:
        conf = float(out.get('confidence', 0.0))
    except (TypeError, ValueError):
        return None, 'bad confidence'
    if not 0.0 <= conf <= 1.0:
        return None, 'confidence out of range'
    return out, None


def anchor(sample):
    """Deterministic identified label when auditd and Zeek agree."""
    c = sample['candidate']
    if (c.get('auditd_pid') and c.get('zeek_uid')
            and c.get('time_delta') is not None
            and float(c.get('sport') or 0) > 0):
        try:
            if abs(float(c['time_delta'])) <= 1.0:
                return 'identified'
        except (TypeError, ValueError):
            pass
    return None


def aggregate(votes):
    """votes: list of validated outputs."""
    if not votes:
        return 'unknown'
    c = Counter(v['decision'] for v in votes)
    n = len(votes)
    if c['supports_step'] >= max(2, (n + 1) // 3 * 2) and c['not_support'] == 0:
        return 'supports_step'
    if c['not_support'] >= max(2, (n + 1) // 3 * 2) and c['supports_step'] == 0:
        return 'not_support'
    return 'unknown'


def annotate(sample, call_fn: Callable[[str], str], judge_fn=None):
    """call_fn(role_prompt) -> raw JSON text; judge_fn(prompt) -> raw text."""
    base = anchor(sample)
    if base:
        return {'label': base, 'method': 'anchor', 'votes': []}

    votes, errors = [], []
    for role in ROLES:
        prompt = (
            f'Role={role}. You are a strict evidence auditor. Use only the '
            f'JSON fields. Decide if this flow supports the attack step. '
            f'Return JSON with flow_id, decision=supports_step|not_support|'
            f'unknown, evidence_fields (existing keys), confidence 0..1. '
            f'Never invent a flow or field.\n\n'
            + json.dumps(sample, ensure_ascii=False))
        out, err = None, None
        for attempt in range(2):
            ask = prompt if attempt == 0 else (
                prompt + '\nReturn one JSON object only, no Markdown.')
            raw = call_fn(ask)
            out, err = validate_output(raw, sample)
            if out is not None:
                break
        if out is None:
            errors.append(err)
        else:
            votes.append(out)

    label = aggregate(votes)
    method = 'majority'
    if label == 'unknown' and judge_fn is not None and votes:
        prompt = (
            'Reconcile these validated votes. Use only the sample JSON and '
            'the votes. Return the same schema; do not invent fields.\n\n'
            + json.dumps({'sample': sample, 'votes': votes},
                         ensure_ascii=False))
        out, err = validate_output(judge_fn(prompt), sample)
        if out is None:
            errors.append(err)
        else:
            label = out['decision']
            method = 'judge'
    return {'label': label, 'method': method, 'votes': votes,
            'errors': errors}


def call_claude(prompt, model='deepseek-flash', timeout=420):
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--samples', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--model', default='deepseek-flash')
    ap.add_argument('--anchor-only', action='store_true')
    ap.add_argument('--limit', type=int, default=0)
    args = ap.parse_args()

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(args.samples, encoding='utf-8') as fh, \
            open(out, 'w', encoding='utf-8') as dst:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            sample = json.loads(line)
            fid = sample['candidate']['flow_id']
            if args.anchor_only:
                label = anchor(sample) or 'unknown'
                rec = {'flow_id': fid, 'step_id': sample['step']['id'],
                       'label': label, 'method': 'anchor_only'}
            else:
                def call(prompt):
                    text, err = call_claude(prompt, args.model)
                    return text or '{}'
                rec = annotate(sample, call, call)
                rec.update({'flow_id': fid,
                            'step_id': sample['step']['id']})
            dst.write(json.dumps(rec, ensure_ascii=False) + '\n')
            n += 1
            if args.limit and n >= args.limit:
                break
    print(f'wrote {n} labels -> {out}')


if __name__ == '__main__':
    main()
