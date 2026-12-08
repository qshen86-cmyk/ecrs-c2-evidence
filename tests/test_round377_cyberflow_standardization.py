import csv
import gzip
import json
from pathlib import Path

from experiments.round377_cyberflow_standardization.normalize import DEFAULT_OUTPUT, run


def test_round377_reconciles_raw_flow_and_strict_packet_universes(tmp_path):
    result = run(tmp_path / "round377")
    counts = result["counts"]
    assert counts["parent_packets"] == 19_871
    assert counts["publisher_assigned_packets"] == 19_813
    assert counts["raw_labels"] == {"benign": 13_711, "attack": 6_102, "unknown": 58}
    assert counts["strict_exclusions"] == {"non_ip": 58, "non_tcp_udp_protocol_1": 126}
    assert counts["strict_included_labels"] == {"benign": 13_587, "attack": 6_100}
    assert counts["publisher_flow_labels"] == {"benign": 793, "attack": 3_005}
    assert counts["strict_profiles"] == {"short": 3_860, "medium": 3_781, "long": 3_779}


def test_round377_units_unknowns_and_exposure_are_not_collapsed():
    result = json.loads((DEFAULT_OUTPUT / "audit.json").read_text(encoding="utf-8"))
    record = result["canonical_record"]
    assert (record["observation_unit"], record["label_unit"]) == ("flow", "flow")
    assert (record["time_unit"], record["exposure_status"], record["admission_tier"]) == (
        "epoch_microseconds", "exposed", "flow_diagnostic_only")
    assert result["counts"]["unknown_by_packet_type"] == {"EtherType/0x0806": 58}
    assert result["admission"]["training_input_approved"] is False
    assert result["admission"]["blind_test_approved"] is False
    assert result["baseline_lock"]["baseline_modified"] is False


def test_round377_outputs_are_reproducible_and_preserve_lineage(tmp_path):
    result = run(tmp_path / "round377")
    rows = result["output_tables"]
    assert rows["normalized_flows.csv"]["rows"] == rows["flow_label_sidecar.csv"]["rows"] == 3_798
    with gzip.open(DEFAULT_OUTPUT / "packet_flow_lineage.csv.gz", "rt", newline="", encoding="utf-8") as stream:
        ledger = list(csv.DictReader(stream))
    assert len(ledger) == 19_871
    assert [r["packet_ordinal"] for r in ledger] == [str(i) for i in range(1, 19_872)]
    assert sum(r["inherited_flow_label"] == "unknown" for r in ledger) == 58
    assert all(r["native_flow_id"] == "" for r in ledger if r["inherited_flow_label"] == "unknown")
    for name, meta in rows.items():
        assert len(meta["sha256"]) == 64
        assert (tmp_path / "round377" / name).is_file()
