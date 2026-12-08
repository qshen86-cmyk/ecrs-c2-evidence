"""Round 531: network-only step annotation (no PID, no auditd).

Production condition: endpoint syscall truth is unavailable.  For each
scripted step we propose *all* Zeek flows in a time window around the
step, expose only network features as JSON, and ask the 3-role annotator
whether each flow supports the step.  Deterministic anchors are
impossible here (no auditd PID), so every flow goes through the LLM.

Ground truth is the scenario semantics: a flow is true for a step if it
starts in the step's exact execution window (+0.2 s tail), has the
technique's expected direction, and uses one of its expected ports.  That
also covers multi-attempt flows (three hydra connections, four DNS
chunks) that the single-PID anchor cannot attribute.
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import os
import shutil
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

ATTACKER = '10.77.250.20'
VICTIM = '10.77.250.10'
EXPECTED = {
    'recon': {'src': ATTACKER, 'ports': {22, 8080}},
    'ssh_brute': {'src': ATTACKER, 'ports': {22}},
    'c2_connect': {'src': ATTACKER, 'ports': {4444}},
    'exfil_post': {'src': ATTACKER, 'ports': {8080}},
    'reverse_shell': {'src': VICTIM, 'ports': {5555}},
    'dns_exfil': {'src': VICTIM, 'ports': {53}},
    'lateral_ssh': {'src': VICTIM, 'ports': {22}},
    'tls_c2': {'src': VICTIM, 'ports': {443}},
}
ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ANN = load_module('ann527', ROOT / 'annotation' / 'round527_llm_step_annotator.py')
B526 = load_module('b526', ROOT / 'annotation' / 'round526_chain_truth_builder.py')


def flow_id(step_id, f):
    return (f'{step_id}:{f["src"]}:{f.get("sport", 0)}:'
            f'{f["dst"]}:{f["dport"]}')


def in_truth(step, f):
    spec = EXPECTED.get(step['technique'])
    if not spec or f['src'] != spec['src'] or f['dport'] not in spec['ports']:
        return False
    return step['start'] - 0.1 <= f['ts'] <= step['end'] + 0.2


def candidate(step, f, n, window):
    ob, rb = f.get('orig_bytes', 0.0), f.get('resp_bytes', 0.0)
    op, rp = f.get('orig_pkts', 0.0), f.get('resp_pkts', 0.0)
    payload = {
        'flow_id': flow_id(step['step_id'], f),
        'src': f['src'], 'sport': f.get('sport', 0),
        'dst': f['dst'], 'dport': f['dport'], 'proto': f['proto'],
        'ts_rel': round(f['ts'] - step['start'], 4),
        'duration': f.get('duration'),
        'orig_bytes': ob, 'resp_bytes': rb,
        'orig_pkts': op, 'resp_pkts': rp,
        'bytes_per_pkt': round(ob / op, 2) if op else None,
        'resp_byte_ratio': round(rb / ob, 4) if ob else None,
        'zeek_uid': f.get('uid'),
    }
    return {
        'step': {'id': step['step_id'],
                 'technique': step['technique'],
                 'start': step['start'], 'end': step['end']},
        'candidate': payload,
        'context': {'window_s': window, 'n_candidates': n},
    }


def call_claude(prompt, model, timeout=None):
    if timeout is None:
        timeout = int(os.environ.get('CLAUDE_TIMEOUT', '420'))
    exe = shutil.which('claude') or 'claude'
    try:
        proc = subprocess.run([exe, '--model', model, '-p'], input=prompt,
                              capture_output=True, text=True,
                              encoding='utf-8', errors='replace',
                              timeout=timeout)
    except Exception as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, proc.stderr[-300:]
    return proc.stdout.strip(), ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run-dir', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--summary', default=None)
    ap.add_argument('--model', default='deepseek-flash')
    ap.add_argument('--window', type=float, default=0.6)
    ap.add_argument('--limit', type=int, default=0)
    args = ap.parse_args()

    run = Path(args.run_dir)
    steps = B526.load_steps(run / 'steps.csv')
    flows = B526.load_zeek(run / 'conn.tsv')
    chain = json.loads((run / 'chain.json').read_text(encoding='utf-8'))
    anchor_ids = defaultdict(set)
    for e in chain.get('edges', []):
        if e['status'] == 'identified' and e.get('flow'):
            f = e['flow']
            anchor_ids[e['step_id']].add(flow_id(e['step_id'], f))

    records = []
    n_done = 0
    def call(prompt):
        text, _err = call_claude(prompt, args.model)
        return text or '{}'

    for step in steps:
        pool = [f for f in flows
                if step['start'] - args.window <= f['ts'] <= step['end'] + args.window]
        for f in pool:
            sample = candidate(step, f, len(pool), args.window)
            rec = ANN.annotate(sample, call, call)
            rec.update({
                'run': run.name,
                'step_id': step['step_id'],
                'technique': step['technique'],
                'flow_id': sample['candidate']['flow_id'],
                'truth': in_truth(step, f),
                'anchor': sample['candidate']['flow_id']
                in anchor_ids.get(step['step_id'], set()),
                'sample': sample,
            })
            records.append(rec)
            n_done += 1
            if args.limit and n_done >= args.limit:
                break
        if args.limit and n_done >= args.limit:
            break

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'w', encoding='utf-8') as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + '\n')

    by_step = defaultdict(list)
    for r in records:
        by_step[r['step_id']].append(r)
    step_stats = []
    for sid, rs in by_step.items():
        truth = [r for r in rs if r['truth']]
        tp = sum(1 for r in truth if r['label'] == 'supports_step')
        fp = sum(1 for r in rs if not r['truth']
                 and r['label'] == 'supports_step')
        unknown = sum(1 for r in truth if r['label'] == 'unknown')
        anchored = sum(1 for r in truth if r['anchor'])
        step_stats.append({
            'step_id': sid, 'technique': rs[0]['technique'],
            'candidates': len(rs), 'truth': len(truth),
            'truth_supported': tp, 'false_positive': fp,
            'truth_unknown': unknown,
            'recall': tp / len(truth) if truth else None,
            'precision': tp / (tp + fp) if tp + fp else None,
            'anchor_truth': anchored,
            'anchor_missing_truth': len(truth) - anchored,
        })

    truth_all = sum(s['truth'] for s in step_stats)
    tp_all = sum(s['truth_supported'] for s in step_stats)
    fp_all = sum(s['false_positive'] for s in step_stats)
    unknown_all = sum(s['truth_unknown'] for s in step_stats)
    summary = {
        'run': run.name, 'window': args.window,
        'samples': len(records),
        'candidates_truth': truth_all,
        'candidates_non_truth': len(records) - truth_all,
        'truth_supported': tp_all,
        'false_positive': fp_all,
        'truth_unknown': unknown_all,
        'recall': tp_all / truth_all if truth_all else None,
        'precision': tp_all / (tp_all + fp_all) if tp_all + fp_all else None,
        'steps_full_recall': sum(1 for s in step_stats
                                 if s['truth'] and s['recall'] == 1.0),
        'steps_with_fp': sum(1 for s in step_stats if s['false_positive']),
        'anchor_truth': sum(s['anchor_truth'] for s in step_stats),
        'anchor_missing_truth': sum(s['anchor_missing_truth']
                                    for s in step_stats),
        'step_stats': step_stats,
        'llm': {
            'annotated': len(records),
            'votes': sum(len(r.get('votes') or []) for r in records),
            'invalid_votes': sum(len(r.get('errors') or []) for r in records),
            'abstain': sum(1 for r in records if r['label'] == 'unknown'),
        },
    }
    if args.summary:
        Path(args.summary).write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding='utf-8')
    print(json.dumps({k: summary[k] for k in (
        'samples', 'candidates_truth', 'truth_supported', 'false_positive',
        'truth_unknown', 'recall', 'precision', 'steps_full_recall',
        'steps_with_fp', 'anchor_truth', 'anchor_missing_truth')},
        ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
