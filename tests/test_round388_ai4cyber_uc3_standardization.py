import csv, hashlib, json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'results/round388_ai4cyber_uc3_standardization_replay_d/ai4cyber_uc3_round330'
REPLAY_E=ROOT/'results/round388_ai4cyber_uc3_standardization_replay_e/ai4cyber_uc3_round330'

def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()

def test_round388_packet_event_provenance_only():
    audit=json.loads((OUT/'audit.json').read_text(encoding='utf-8'))
    assert audit['status']=='PASS_PACKET_AND_EVENT_PROVENANCE_ONLY'
    assert audit['capture_count']==4 and audit['total_packets']==1_905_334
    with (OUT/'event_provenance.csv').open(encoding='utf-8',newline='') as f:
        assert audit['event_rows']==sum(1 for _ in csv.DictReader(f))==392
    assert audit['admission']['training_input_approved'] is False
    assert audit['admission']['blind_test_approved'] is False
    assert audit['canonical_record']['admission_tier']=='metadata_only'
    assert audit['archive']['archive_members_verified_against_extracted']==7

def test_round388_all_packet_labels_unknown_and_capture_sites_separate():
    for name in ('pfsense_manual_packets.csv','pfsense_shenina_packets.csv','wireshark_manual_packets.csv','wireshark_shenina_packets.csv'):
        with (OUT/name).open(encoding='utf-8',newline='') as f:
            rows=csv.DictReader(f)
            assert next(rows)['packet_label']=='unknown'
    overlap=json.loads((OUT/'capture_overlap.json').read_text(encoding='utf-8'))
    assert [x['exact_frame_digest_multiset_intersection'] for x in overlap]==[455229,3131]
    assert all(x['interpretation'].startswith('shared packet bytes observed') for x in overlap)

def test_round388_two_replays_have_identical_data_outputs():
    names=['capture_overlap.json','captures.json','event_provenance.csv','pfsense_manual_packets.csv','pfsense_shenina_packets.csv','wireshark_manual_packets.csv','wireshark_shenina_packets.csv']
    assert all(sha(OUT/n)==sha(REPLAY_E/n) for n in names)
