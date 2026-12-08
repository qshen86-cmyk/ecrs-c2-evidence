import csv
import gzip
import json
from pathlib import Path

import pytest

from experiments.round161_external_somid_adapter.adapt161 import (
    FLOW_FIELDS,
    MEMBERSHIP_FIELDS,
    adapt_capture,
)


SOMID_ROOT = Path(
    r"C:\Users\ASUS\AppData\Local\Temp\SOMID_SOMEIP_captures\SOMID_SOMEIP_captures"
)


def _capture(name: str) -> Path:
    path = SOMID_ROOT / name
    if not path.exists():
        pytest.skip(f"SOMID fixture is not available: {path}")
    return path


def _rows(path: Path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_somid_adapter_emits_project_flow_schema(tmp_path):
    receipt = adapt_capture(_capture("synth.pcap"), tmp_path / "adapted")
    assert receipt["feature_contract"]["flow_schema_compatible"] is True
    assert receipt["feature_contract"]["train_stability_current_features_compatible"] is True
    assert receipt["feature_contract"]["round122_frozen_temporal_gnn_contract_compatible"] is False
    for profile in ("short", "medium", "long"):
        rows = _rows(tmp_path / "adapted" / f"flows_{profile}.csv")
        assert rows
        assert list(rows[0]) == FLOW_FIELDS
        assert all(int(row["available_ns"]) >= int(row["end_ns"]) for row in rows)


def test_somid_membership_is_packet_grounded_and_someip_counted(tmp_path):
    receipt = adapt_capture(_capture("synth.pcap"), tmp_path / "adapted")
    assert receipt["counts"]["records"] == 882
    assert receipt["counts"]["accepted_transport_packets"] == 882
    assert receipt["counts"]["someip_packets"] == 882
    with gzip.open(tmp_path / "adapted" / "packet_membership.csv.gz", "rt", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
    assert list(rows[0]) == MEMBERSHIP_FIELDS
    assert len(rows) == 882
    assert {row["someip"] for row in rows} == {"True"}
    assert all(row["src_ip"] and row["dst_ip"] for row in rows)
    assert all(int(row["src_port"]) >= 0 and int(row["dst_port"]) >= 0 for row in rows)
    assert {int(row["protocol"]) for row in rows} <= {6, 17}
    assert all(int(row["ip_bytes"]) > 0 for row in rows)


def test_flow_rows_are_reconstructible_from_packet_membership(tmp_path):
    output = tmp_path / "adapted"
    adapt_capture(_capture("synth.pcap"), output)
    with gzip.open(output / "packet_membership.csv.gz", "rt", encoding="utf-8", newline="") as handle:
        membership = list(csv.DictReader(handle))
    for profile in ("short", "medium", "long"):
        flow_field = f"{profile}_flow_id"
        grouped = {}
        for packet in membership:
            grouped.setdefault(int(packet[flow_field]), []).append(packet)
        for flow in _rows(output / f"flows_{profile}.csv"):
            packets = grouped[int(flow["flow_id"])]
            assert int(flow["forward_packets"]) + int(flow["reverse_packets"]) == len(packets)
            assert int(flow["forward_ip_bytes"]) + int(flow["reverse_ip_bytes"]) == sum(
                int(packet["ip_bytes"]) for packet in packets
            )
            assert int(flow["captured_bytes"]) == sum(int(packet["captured_bytes"]) for packet in packets)
            flags = 0
            for packet in packets:
                flags |= int(packet["tcp_flags"])
            assert int(flow["tcp_flags_or"]) == flags


def test_somid_adapter_does_not_consume_labels_or_run_model(tmp_path):
    receipt = adapt_capture(_capture("synth.pcap"), tmp_path / "adapted")
    contract = receipt["feature_contract"]
    assert contract["labels_used_for_scoring"] is False
    assert contract["thresholds_changed"] is False
    assert contract["model_inference_run"] is False
    saved = json.loads((tmp_path / "adapted" / "adapter_receipt.json").read_text(encoding="utf-8"))
    assert saved["round"] == 161
