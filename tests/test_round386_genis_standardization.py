from __future__ import annotations
import csv, json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
A=ROOT/'results/round386_genis_standardization_replay_a'
B=ROOT/'results/round386_genis_standardization_replay_b'

def test_genis_round386_replays_are_byte_identical_and_metadata_only():
    ma=json.loads((A/'pipeline_audit.json').read_text(encoding='utf-8'))
    mb=json.loads((B/'pipeline_audit.json').read_text(encoding='utf-8'))
    sa=ma['sources']['genis_round89']; sb=mb['sources']['genis_round89']
    assert sa['canonical_record']==sb['canonical_record']
    assert sa['outputs']==sb['outputs']
    assert sa['baseline_lock_verified'] is True
    assert sa['admission']=={'training_input_approved':False,'blind_test_approved':False,'independent_blind_captures_added':0}
    assert sa['canonical_record']['label_unit']=='scenario'
    assert sa['canonical_record']['packet_projection']=='not_available'
    assert sa['canonical_record']['admission_tier']=='metadata_only'
    assert len(sa['outputs'])==5
    for name,meta in sa['outputs'].items():
        assert (A/'genis_round89'/name).read_bytes()==(B/'genis_round89'/name).read_bytes()
        assert (A/'genis_round89'/name).stat().st_size==meta['bytes']

def test_genis_packet_labels_remain_unknown_and_parents_separate():
    audit=json.loads((A/'genis_round89/audit.json').read_text(encoding='utf-8'))
    assert audit['total_packets']==209996
    assert audit['capture_count']==3
    assert sum(c['packet_count'] for c in audit['captures'])==audit['total_packets']
    assert all(c['packet_labels_assigned'] is False for c in audit['captures'])
    with (A/'genis_round89/scenario_context.csv').open(encoding='utf-8',newline='') as f:
        rows=list(csv.DictReader(f))
    assert len(rows)==3
    assert len({r['parent_capture_id'] for r in rows})==3
    assert all(r['packet_level_truth_available']=='false' for r in rows)
    for filename in ('attack-bruteforce-smb_packets.csv','attack-bruteforce-ssh_packets.csv','benign-admin-activity_packets.csv'):
        with (A/'genis_round89'/filename).open(encoding='utf-8',newline='') as f:
            reader=csv.DictReader(f)
            assert next(reader)['packet_label']=='unknown'

