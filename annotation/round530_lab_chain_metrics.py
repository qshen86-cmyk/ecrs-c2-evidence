"""Round 530: metrics for the container chain-lab runs.

Each run directory under ``--runs`` is expected to contain:
  steps.csv, chain.json, labels_anchor.jsonl
and optionally labels_llm.jsonl (label file with LLM votes).

Step-level status:
  identified     at least one edge has two independent sources
  silver         no identified edge, but an LLM label supports the step
  candidate      edges exist but neither identified nor LLM-supported
  unidentifiable no flow joins to the step

Also reports chain order, direction correctness, and DNS/reverse-shell
payload recovery.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

ATTACKER = '10.77.250.20'
VICTIM = '10.77.250.10'
DIRECTION = {
    'recon': ATTACKER, 'ssh_brute': ATTACKER, 'c2_connect': ATTACKER,
    'exfil_post': ATTACKER, 'reverse_shell': VICTIM, 'dns_exfil': VICTIM,
    'lateral_ssh': VICTIM, 'tls_c2': VICTIM,
}


def step_num(step_id):
    m = re.search(r'(\d+)', step_id or '')
    return int(m.group(1)) if m else 10 ** 6


def load_jsonl(path):
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def load_steps(path):
    rows = []
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for row in csv.DictReader(fh):
            try:
                rows.append({'step_id': row['step_id'],
                             'technique': row.get('technique', ''),
                             'start': float(row.get('start') or 0)})
            except (ValueError, KeyError):
                continue
    return rows


def analyse_run(run):
    chain = json.loads((run / 'chain.json').read_text(encoding='utf-8'))
    steps = load_steps(run / 'steps.csv')
    labels = load_jsonl(run / 'labels_llm.jsonl') or \
        load_jsonl(run / 'labels_anchor.jsonl')
    by_step = {}
    for e in chain.get('edges', []):
        by_step.setdefault(e['step_id'], []).append(e)

    step_status = {}
    for s in steps:
        sid = s['step_id']
        edges = by_step.get(sid, [])
        if any(e['status'] == 'identified' for e in edges):
            step_status[sid] = 'identified'
        elif any(l.get('label') == 'supports_step' and l.get('step_id') == sid
                 for l in labels):
            step_status[sid] = 'silver'
        elif edges:
            step_status[sid] = 'candidate'
        else:
            step_status[sid] = 'unidentifiable'

    edge_status = Counter(e['status'] for e in chain.get('edges', []))
    anchor_edges = sum(1 for l in labels if l.get('method') == 'anchor')

    llm = {'annotated': 0, 'consensus': 0, 'abstain': 0, 'invalid_votes': 0,
           'votes': 0}
    for l in labels:
        if l.get('method') in ('anchor', 'anchor_only'):
            continue
        llm['annotated'] += 1
        llm['votes'] += len(l.get('votes') or [])
        llm['invalid_votes'] += len(l.get('errors') or [])
        if l.get('label') in ('supports_step', 'not_support'):
            llm['consensus'] += 1
        elif l.get('label') == 'unknown':
            llm['abstain'] += 1

    # Chain order: first observed socket time per step vs script order.
    first = {}
    for s in steps:
        sid = s['step_id']
        times = [e['flow']['time'] for e in by_step.get(sid, [])
                 if e.get('flow') and e['flow'].get('time') is not None]
        first[sid] = min(times) if times else s['start']
    observed = [sid for sid, _ in sorted(first.items(), key=lambda kv: kv[1])]
    expected = [s['step_id'] for s in sorted(steps, key=lambda s: step_num(s['step_id']))]
    order_positions = {sid: i for i, sid in enumerate(observed)}
    inversions = 0
    for i in range(len(expected)):
        for j in range(i + 1, len(expected)):
            if order_positions.get(expected[i], 0) > order_positions.get(
                    expected[j], 0):
                inversions += 1

    # Direction correctness over all edges that have a flow.
    d_ok = d_total = 0
    for e in chain.get('edges', []):
        exp = DIRECTION.get(e.get('technique'))
        f = e.get('flow') or {}
        if exp is None or not f:
            continue
        d_total += 1
        d_ok += int(f.get('src') == exp)

    dns_logs = list(run.glob('dns_sink_*.log'))
    dns_chunks = sum(len(p.read_text(encoding='utf-8', errors='replace')
                         .strip().splitlines()) for p in dns_logs)
    rev = list(run.glob('revshell_*.txt'))
    rev_marker = any('revshell-marker' in p.read_text(
        encoding='utf-8', errors='replace') for p in rev)

    if 'degraded' in run.name:
        scenario = 'degraded'
    elif 'blind' in run.name:
        scenario = 'blind'
    elif run.name.startswith('B'):
        scenario = 'heldout'
    else:
        scenario = 'full'
    return {
        'run': run.name, 'scenario': scenario,
        'steps': len(steps), 'edges': len(chain.get('edges', [])),
        'step_status': dict(Counter(step_status.values())),
        'step_detail': step_status,
        'edge_status': dict(edge_status),
        'anchor_coverage': (sum(1 for v in step_status.values()
                                if v == 'identified') / len(steps)
                            if steps else 0.0),
        'anchor_edges': anchor_edges,
        'llm': llm,
        'order_observed': observed,
        'order_correct': inversions == 0,
        'order_inversions': inversions,
        'direction_correct': d_ok, 'direction_total': d_total,
        'dns_chunks': dns_chunks, 'revshell_marker': rev_marker,
    }


def dataset_rows(run, result):
    """One row per step: the partial-identification step-level dataset."""
    chain = json.loads((run / 'chain.json').read_text(encoding='utf-8'))
    steps = load_steps(run / 'steps.csv')
    by_step = {}
    for e in chain.get('edges', []):
        by_step.setdefault(e['step_id'], []).append(e)
    rank = {sid: i + 1 for i, sid in enumerate(result['order_observed'])}
    rows = []
    for s in sorted(steps, key=lambda s: step_num(s['step_id'])):
        sid = s['step_id']
        flows = []
        for e in by_step.get(sid, []):
            f = e.get('flow') or {}
            flows.append({
                'src': f.get('src'), 'sport': f.get('sport'),
                'dst': f.get('dst'), 'dport': f.get('dport'),
                'proto': f.get('proto'), 'time': f.get('time'),
                'orig_bytes': f.get('orig_bytes'),
                'resp_bytes': f.get('resp_bytes'),
                'orig_pkts': f.get('orig_pkts'),
                'resp_pkts': f.get('resp_pkts'),
                'zeek_uid': f.get('zeek_uid'),
                'sources': e.get('sources'), 'status': e.get('status')})
        status = result['step_detail'].get(sid, 'unidentifiable')
        rows.append({
            'run': result['run'], 'scenario': result['scenario'],
            'step_id': sid, 'technique': s['technique'],
            'expected_rank': step_num(sid),
            'observed_rank': rank.get(sid),
            'status': status,
            'num_flows': len(flows),
            'flows': flows})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--runs', required=True)
    ap.add_argument('--output', default=None)
    ap.add_argument('--markdown', default=None)
    ap.add_argument('--dataset', default=None)
    ap.add_argument('--exclude', default='',
                    help='comma-separated run directory names to skip')
    args = ap.parse_args()
    root = Path(args.runs)
    exclude = {x for x in args.exclude.split(',') if x}
    results = [analyse_run(p) for p in sorted(root.iterdir(), key=lambda p: p.name)
               if p.is_dir() and (p / 'chain.json').exists()
               and p.name not in exclude]

    step_totals = {k: 0 for k in
                   ('identified', 'silver', 'candidate', 'unidentifiable')}
    edge_totals = {'identified': 0, 'candidate': 0, 'unidentifiable': 0}
    for r in results:
        for k in step_totals:
            step_totals[k] += r['step_status'].get(k, 0)
        for k in edge_totals:
            edge_totals[k] += r['edge_status'].get(k, 0)
    steps_total = sum(r['steps'] for r in results)
    edges_total = sum(r['edges'] for r in results)
    totals = step_totals
    llm_ann = sum(r['llm']['annotated'] for r in results)
    llm_con = sum(r['llm']['consensus'] for r in results)
    llm_abs = sum(r['llm']['abstain'] for r in results)
    llm_inv = sum(r['llm']['invalid_votes'] for r in results)
    agg = {
        'runs': len(results),
        'steps': steps_total, 'edges': edges_total,
        'step_status': dict(step_totals),
        'edge_status': dict(edge_totals),
        'anchor_coverage': (step_totals['identified'] / steps_total
                            if steps_total else 0.0),
        'fully_identified_runs': sum(
            1 for r in results if r['anchor_coverage'] == 1.0),
        'order_correct_runs': sum(1 for r in results if r['order_correct']),
        'direction_ok': sum(r['direction_correct'] for r in results),
        'direction_total': sum(r['direction_total'] for r in results),
        'dns_chunks': sum(r['dns_chunks'] for r in results),
        'revshell_markers': sum(1 for r in results if r['revshell_marker']),
        'llm': {'annotated': llm_ann, 'consensus': llm_con,
                'abstain': llm_abs, 'invalid_votes': llm_inv,
                'consensus_rate': (llm_con / llm_ann if llm_ann else None)},
    }
    by_scenario = {}
    for r in results:
        s = by_scenario.setdefault(r['scenario'], {
            'runs': 0, 'steps': 0, 'identified': 0, 'silver': 0,
            'candidate': 0, 'unidentifiable': 0,
            'order_correct_runs': 0, 'direction_ok': 0,
            'direction_total': 0})
        s['runs'] += 1
        s['steps'] += r['steps']
        for k in ('identified', 'silver', 'candidate', 'unidentifiable'):
            s[k] += r['step_status'].get(k, 0)
        s['order_correct_runs'] += int(r['order_correct'])
        s['direction_ok'] += r['direction_correct']
        s['direction_total'] += r['direction_total']
    agg['by_scenario'] = by_scenario

    report = {'aggregate': agg, 'runs': results}
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    if args.dataset:
        run_paths = {p.name: p for p in root.iterdir() if p.is_dir()}
        with open(args.dataset, 'w', encoding='utf-8') as fh:
            for r in results:
                for row in dataset_rows(run_paths[r['run']], r):
                    fh.write(json.dumps(row, ensure_ascii=False) + '\n')

    lines = ['# Container chain-lab metrics (Round 530)', '',
             f'Runs: {agg["runs"]}, steps: {agg["steps"]}, '
             f'edges: {agg["edges"]}', '',
             '| run | scenario | steps | identified | silver | candidate | '
             'unidentifiable | anchor cov. | order | direction |',
             '|---|---|---:|---:|---:|---:|---:|---:|---|---|']
    for r in results:
        st = r['step_status']
        lines.append(
            f'| {r["run"]} | {r["scenario"]} | {r["steps"]} | '
            f'{st.get("identified", 0)} | {st.get("silver", 0)} | '
            f'{st.get("candidate", 0)} | {st.get("unidentifiable", 0)} | '
            f'{r["anchor_coverage"]:.0%} | '
            f'{"ok" if r["order_correct"] else "wrong"} | '
            f'{r["direction_correct"]}/{r["direction_total"]} |')
    lines += ['', '## By scenario', '',
              '| scenario | runs | steps | identified | silver | candidate | '
              'unidentifiable | order | direction |',
              '|---|---:|---:|---:|---:|---:|---:|---|---|']
    for name, s in by_scenario.items():
        lines.append(
            f'| {name} | {s["runs"]} | {s["steps"]} | {s["identified"]} | '
            f'{s["silver"]} | {s["candidate"]} | {s["unidentifiable"]} | '
            f'{s["order_correct_runs"]}/{s["runs"]} | '
            f'{s["direction_ok"]}/{s["direction_total"]} |')
    lines += ['', '## Aggregate', '',
              f'- step-level: {agg["step_status"]}',
              f'- edge-level: {agg["edge_status"]}',
              f'- anchor coverage: {agg["anchor_coverage"]:.1%} '
              f'({agg["fully_identified_runs"]}/{agg["runs"]} runs fully '
              f'identified)',
              f'- chain order: {agg["order_correct_runs"]}/{agg["runs"]} runs',
              f'- direction: {agg["direction_ok"]}/{agg["direction_total"]}',
              f'- DNS chunks recovered: {agg["dns_chunks"]}; reverse-shell '
              f'markers: {agg["revshell_markers"]}']
    lines.append(
        f'- LLM fallback: annotated {llm_ann}, consensus {llm_con}, '
        f'abstain {llm_abs}, invalid votes {llm_inv}'
        if llm_ann else
        '- LLM fallback: not exercised (all steps have deterministic anchors)')
    if args.markdown:
        Path(args.markdown).write_text('\n'.join(lines) + '\n',
                                       encoding='utf-8')
    print(json.dumps(agg, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
