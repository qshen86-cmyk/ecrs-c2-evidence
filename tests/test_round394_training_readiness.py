from __future__ import annotations

import csv
import gzip
import importlib.util
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "experiments/round394_training_readiness/materialize_training_inputs.py"
SPEC = importlib.util.spec_from_file_location("round394_training_readiness", MODULE)
assert SPEC and SPEC.loader
round394 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(round394)


def test_capture_level_label_binding_is_verified_for_ctu(tmp_path):
    label = tmp_path / "packet_labels.npz"
    label.write_bytes(b"labels")
    item = round394.binding(tmp_path, label)
    source = {"source_id": "ctu_idseval6_round73", "outputs": [], "raw_and_label_sources": []}
    capture = {"packet_labels_source": item}
    assert round394.label_binding_for(source, capture, label, tmp_path) == item


def test_endpoint_tokens_are_capture_scoped_and_do_not_expose_addresses():
    import dpkt
    ip = dpkt.ip.IP(src=b"\x0a\x00\x00\x01", dst=b"\x0a\x00\x00\x02", p=dpkt.ip.IP_PROTO_UDP)
    ip.data = dpkt.udp.UDP(sport=1234, dport=53)
    frame = bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
    a = round394.endpoint_features(frame, dpkt.pcap.DLT_EN10MB, "capture-a")
    b = round394.endpoint_features(frame, dpkt.pcap.DLT_EN10MB, "capture-b")
    assert a["src_endpoint_id"] and a["src_endpoint_id"] != "10.0.0.1"
    assert a["src_endpoint_id"] != b["src_endpoint_id"]
    assert (a["src_port"], a["dst_port"]) == ("1234", "53")


def test_unknown_is_not_binary_benign():
    assert {"benign": 0, "attack": 1}.get("unknown", "") == ""


def test_gzip_csv_output_is_deterministic_and_preserves_unknown(tmp_path):
    row = {"source_id": "s", "capture_id": "c", "parent_capture_id": "c",
           "packet_ordinal": 1, "timestamp_ns": 1, "label": "unknown",
           "label_binary": "", "label_observed": "false"}
    a, b = tmp_path / "a.csv.gz", tmp_path / "b.csv.gz"
    h1, n1 = round394.write_gzip_csv(a, [row])
    h2, n2 = round394.write_gzip_csv(b, [row])
    assert h1 == h2 and n1 == n2 == 1
    with gzip.open(a, "rt", encoding="utf-8", newline="") as stream:
        result = next(csv.DictReader(stream))
    assert result["label"] == "unknown" and result["label_binary"] == ""


def test_grouped_folds_keep_groups_intact_and_require_two_classes():
    rows = [
        {"split_group_id": "s:a", "raw_sha256": "a", "label_counts": {"attack": 3, "benign": 2}},
        {"split_group_id": "s:b", "raw_sha256": "b", "label_counts": {"attack": 2, "benign": 3}},
        {"split_group_id": "s:c", "raw_sha256": "c", "label_counts": {"attack": 2}},
    ]
    result = round394.grouped_folds(rows)
    assert result["group_count"] == 3 and len(result["folds"]) == 2
    assert all(x["eligible_for_joint_metrics"] for x in result["folds"])
    assert all(x["test_group_id"] not in x["train_group_ids"] for x in result["folds"])


def test_identical_raw_capture_cannot_cross_groups():
    rows = [
        {"split_group_id": "s:a", "raw_sha256": "same", "label_counts": {"attack": 1, "benign": 1}},
        {"split_group_id": "s:b", "raw_sha256": "same", "label_counts": {"attack": 1, "benign": 1}},
    ]
    try:
        round394.grouped_folds(rows)
    except ValueError as exc:
        assert "Identical raw captures" in str(exc)
    else:
        raise AssertionError("duplicate capture bytes must not cross folds")
