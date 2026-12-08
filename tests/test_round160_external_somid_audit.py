import json
from pathlib import Path

import dpkt
import pytest

from experiments.round160_external_somid_audit.audit160 import (
    build_admission_recommendation,
    file_role,
    load_synth_labels,
    parse_ip_transport,
    scan_capture,
)


SOMID_ROOT = Path(
    r"C:\Users\ASUS\AppData\Local\Temp\SOMID_SOMEIP_captures\SOMID_SOMEIP_captures"
)


def _somid_capture(relative: str) -> Path:
    path = SOMID_ROOT / relative
    if not path.exists():
        pytest.skip(f"SOMID fixture is not available: {path}")
    return path


def test_v2_unmarked_packets_remain_unknown():
    path = _somid_capture("v2_real.pcap")
    report, rows = scan_capture(path, SOMID_ROOT)
    unmarked = [row for row in rows if not row.get("marker_session")]
    assert report["counts"]["marker_attack_packets"] == 250
    assert report["counts"]["unknown_packets"] == 2712
    assert unmarked
    assert {row["label"] for row in unmarked} == {"unknown"}


def test_v1_runs_unmarked_packets_remain_unknown():
    path = _somid_capture("runs/run_1.pcap")
    _, rows = scan_capture(path, SOMID_ROOT)
    unmarked = [row for row in rows if not row.get("marker_session")]
    assert unmarked
    assert {row["label"] for row in unmarked} == {"unknown"}


def test_runs_a_unmarked_packets_are_benign_under_release_contract():
    path = _somid_capture("runs_a/run_1.pcap")
    _, rows = scan_capture(path, SOMID_ROOT)
    unmarked = [
        row
        for row in rows
        if row.get("decode_status") == "someip" and not row.get("marker_session")
    ]
    assert unmarked
    assert {row["label"] for row in unmarked} == {"benign"}


def test_synth_labels_are_index_aligned_and_reproducible():
    alignment = load_synth_labels(SOMID_ROOT)
    assert alignment["binary_label_reproducible"] is True
    assert alignment["label_count"] == alignment["packet_count"] == 882
    assert alignment["marker_is_diagnostic_only"] is True

    path = _somid_capture("synth.pcap")
    labels = json.loads((SOMID_ROOT / "synth_labels.json").read_text(encoding="utf-8"))
    _, rows = scan_capture(path, SOMID_ROOT, labels)
    assert len(rows) == len(labels)
    assert [row["attack_type"] for row in rows] == labels


def test_marker_complete_aggregate_deduplicates_sha256():
    def report(relative: str, sha: str, packets: int, benign: int, attacks: int) -> dict:
        return {
            "relative_path": relative,
            "sha256": sha,
            "pcap_header": {"complete": True},
            "scan_errors": [],
            "role": {"marker_complete": True},
            "counts": {
                "packets": packets,
                "known_benign_packets": benign,
                "marker_attack_packets": attacks,
            },
        }

    result = build_admission_recommendation(
        [
            report("multi_real.pcap", "same", 100, 90, 10),
            report("multi_real_3.pcap", "same", 100, 90, 10),
            report("native_attack.pcap", "other", 50, 40, 10),
        ],
        {"available": False},
    )
    assert result["marker_complete_capture_count"] == 3
    assert result["marker_complete_unique_capture_count"] == 2
    assert result["deduplicated_complete_capture_packet_count"] == 150
    assert result["marker_complete_known_benign_packets"] == 130
    assert result["marker_complete_attack_marker_packets"] == 20


def test_external_scoring_stays_blocked_without_feature_adapter():
    result = build_admission_recommendation([], {"available": False})
    assert result["strict_external_packet_labels"] is False
    assert result["feature_contract_compatible"] is False
    assert result["scoring_status"].startswith("blocked_")
    assert not any(key in result for key in ("f1", "roc_auc", "false_positive_rate", "recall"))


def test_file_role_distinguishes_v1_and_cross_configuration_runs(tmp_path):
    assert file_role(tmp_path / "runs" / "run_1.pcap", tmp_path)["marker_complete"] is False
    assert file_role(tmp_path / "runs_a" / "run_1.pcap", tmp_path)["marker_complete"] is True


def test_parse_ip_transport_preserves_tcp_flags():
    packet = dpkt.ip.IP(
        src=b"\x0a\x00\x00\x01",
        dst=b"\x0a\x00\x00\x02",
        p=dpkt.ip.IP_PROTO_TCP,
        data=dpkt.tcp.TCP(sport=1234, dport=80, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
    )
    parsed = parse_ip_transport(bytes(packet))
    assert parsed["decode_status"] == "ok"
    assert parsed["transport"] == "tcp"
    assert parsed["tcp_flags"] == dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK
