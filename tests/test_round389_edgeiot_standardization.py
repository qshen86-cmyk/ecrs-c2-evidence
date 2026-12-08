import gzip, hashlib, json
from pathlib import Path
import pytest
from experiments.round389_edgeiot_standardization import normalize

ROOT=Path(__file__).resolve().parents[1]
A=ROOT/"results/round389_edgeiot_standardization_replay_i/edgeiot_bench58_round177"
B=ROOT/"results/round389_edgeiot_standardization_replay_j/edgeiot_bench58_round177"
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def test_round389_flow_level_reconciliation_and_admission():
    audit=json.loads((A/"audit.json").read_text(encoding="utf-8"))
    assert audit["status"]=="PASS_FLOW_STANDARDIZATION_DIAGNOSTIC_ONLY"
    assert audit["counts"]["flows"]==11413 and audit["counts"]["validated_flow_count"]==11413
    assert audit["counts"]["source_labels"]=={"0":9305,"1":2108}
    assert audit["counts"]["packet_count"]==59723 and audit["counts"]["mapped_packet_count"]==59720
    assert audit["counts"]["unmapped_packet_count"]==3
    assert audit["historical_mapping_reconciliation"]["round177_membership_exact_set_match"] is True
    assert audit["canonical_record"]["observation_unit"]==audit["canonical_record"]["label_unit"]=="flow"
    assert audit["canonical_record"]["admission_tier"]=="flow_diagnostic_only"
    assert audit["admission"]["training_input_approved"] is False
    assert audit["admission"]["blind_test_approved"] is False
    unknown=json.loads((A/"unmapped_packets.json").read_text(encoding="utf-8"))
    assert unknown["packet_label"]=="unknown" and unknown["count"]==3
    with gzip.open(A/"flow_packet_membership.csv.gz","rt",encoding="utf-8") as f:
        assert sum(1 for _ in f)-1==59720

def test_round389_ml_feature_table_verified_as_full_table_subset():
    audit=json.loads((A/"audit.json").read_text(encoding="utf-8"))
    assert audit["archive_validation"]["ml_table_exact_row_aligned_column_subset"] is True
    assert audit["archive_validation"]["embedded_equals_registered_pcap_bytewise"] is True
    assert audit["baseline_lock"]["modified"] is False
    assert audit["baseline_lock"]["training_runs"]==0

def test_round389_replay_outputs_are_deterministic():
    names=["normalized_flows.csv","flow_packet_membership.csv.gz","unmapped_packets.json","audit.json"]
    assert all(sha(A/n)==sha(B/n) for n in names)

def test_round389_refuses_existing_output(tmp_path):
    target=tmp_path/"exists";target.mkdir()
    with pytest.raises(FileExistsError): normalize.run(target)







