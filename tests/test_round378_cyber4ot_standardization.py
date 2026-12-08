import csv, json
from pathlib import Path
from experiments.round378_cyber4ot_standardization.normalize import run

def test_round378_packet_projection_and_capture_context_are_kept_distinct(tmp_path):
    result=run(tmp_path/"normalized")
    assert result["counts"]["packet_blocks"]==42258
    assert result["counts"]["interfaces"]==1
    assert result["counts"]["truncated_records"]==0
    assert result["counts"]["timestamps_monotonic"] is True
    assert result["historical_reconciliation"]["round305_included_tcp_udp_packets"]==3954
    assert result["publisher_context_label"]["packet_level_truth"] is False
    assert result["admission"]["training_input_approved"] is False
    assert result["admission"]["blind_test_approved"] is False
    with (tmp_path/"normalized/capture_context_labels.csv").open(encoding="utf-8",newline="") as f:
        label=list(csv.DictReader(f))
    assert label[0]["label_unit"]=="scenario"
    assert label[0]["source_native_label"]=="normal_activity"
    assert label[0]["packet_labels_assigned"]=="no"
    with (tmp_path/"normalized/normalized_packets.csv").open(encoding="utf-8",newline="") as f:
        reader=csv.DictReader(f); first=next(reader); assert first["packet_ordinal"]=="1"
        last=first; n=1
        for last in reader: n+=1
    assert n==42258 and last["packet_ordinal"]=="42258"
    assert first["captured_frame_bytes"]==first["original_frame_bytes"]

def test_round378_replay_outputs_are_byte_deterministic(tmp_path):
    a=run(tmp_path/"a"); b=run(tmp_path/"b")
    for name in ("normalized_packets.csv","capture_context_labels.csv"):
        assert (tmp_path/"a"/name).read_bytes()==(tmp_path/"b"/name).read_bytes()
        assert a["outputs"][name]["sha256"]==b["outputs"][name]["sha256"]
