import csv
import json
import pytest
from pathlib import Path
from experiments.round380_ctu_idseval6_standardization import normalize as ctu
from experiments.round379_standardized_pipeline import run_pipeline as pipeline


def test_ctu_labels_keep_background_unknown_and_reject_unseen_codes():
    import numpy as np
    assert ctu.normalize_labels(np.array([0, 1, 2], dtype=np.int8)) == ["unknown", "benign", "attack"]
    with pytest.raises(ValueError, match="Unexpected CTU label"):
        ctu.normalize_labels(np.array([3], dtype=np.int8))
    with pytest.raises(ValueError, match="1D integer"):
        ctu.normalize_labels(np.array([[1.0]]))


def test_ctu_flow_label_projection_is_exact_and_fail_closed():
    import numpy as np
    flows = [
        {"source_class": "background", "detail": "", "packets": 1},
        {"source_class": "benign", "detail": "", "packets": 1},
        {"source_class": "malicious", "detail": "scan", "packets": 1},
    ]
    labels = ctu.validate_flow_labels(
        "unit-test", np.array([0, 1, 2]), np.array([0, 1, 2]), np.array([-1, -1, 0]),
        flows, {"scan": 0},
    )
    assert labels == ["background", "benign", "malicious"]
    with pytest.raises(ValueError, match="Publisher flow label mismatch"):
        ctu.validate_flow_labels("unit-test", np.array([1, 1, 2]), np.array([0, 1, 2]),
                                 np.array([-1, -1, 0]), flows, {"scan": 0})


def test_registry_keeps_ctu_at_exposed_packet_development_tier():
    registry = pipeline.load_json(pipeline.REGISTRY)
    source = registry["sources"]["ctu_idseval6_round73"]
    assert source["expected_admission_tier"] == "development_train"
    assert source["expected_observation_unit"] == source["expected_label_unit"] == "packet"
    assert source["cross_source_pooling"] is False
    assert registry["global_policy"]["blind_test_approved_without_independent_packet_truth"] is False


def test_ctu_full_pipeline_and_two_replays_are_deterministic(tmp_path):
    a = pipeline.run(["ctu_idseval6_round73"], tmp_path / "first")
    b = pipeline.run(["ctu_idseval6_round73"], tmp_path / "second")
    ra, rb = a["sources"]["ctu_idseval6_round73"], b["sources"]["ctu_idseval6_round73"]
    assert ra["canonical_record"]["admission_tier"] == "development_train"
    assert ra["admission"]["training_input_approved"] is False
    assert ra["admission"]["blind_test_approved"] is False
    assert ra["baseline_lock_verified"] is True
    assert a["baseline_anchor"]["sha256"] == ctu.BASELINE_SHA256
    assert ra["counts"] == {
      "unknown":329550,"benign":22840,"attack":205271,"projected_packets":557661,
      "raw_packets":1106116,"excluded_packets":548455,"mapped_unknown":12793,
      "unmapped_unknown":316757,"tcp_packets":529906,"udp_packets":27755,
    }
    assert ra["outputs"] == rb["outputs"]
    csv_meta = ra["outputs"]["captures.json"]
    assert csv_meta["rows"] == 6
    for name in ra["outputs"]:
        if name.endswith(".csv"):
            assert (tmp_path / "first" / "ctu_idseval6_round73" / name).read_bytes() == \
                   (tmp_path / "second" / "ctu_idseval6_round73" / name).read_bytes()
    with (tmp_path / "first/ctu_idseval6_round73/captures.json").open(encoding="utf8") as f:
        captures = json.load(f)
    assert len(captures) == 6
    total_unknown = sum(c["counts"]["unknown"] for c in captures)
    assert total_unknown == 329550
    assert all(c["output"]["rows"] == c["counts"]["projected_packets"] for c in captures)


def test_ctu_csv_retains_unknown_mapping_and_native_clocks(tmp_path):
    audit = ctu.run(tmp_path / "ctu")
    capture = json.loads((tmp_path / "ctu/captures.json").read_text(encoding="utf8"))[0]
    with (tmp_path / "ctu" / capture["output"]["path"]).open(encoding="utf8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows
    assert rows[0]["capture_clock_basis"] in {"relative", "epoch"}
    assert {row["standard_label"] for row in rows} <= {"unknown", "benign", "attack"}
    assert any(row["standard_label"] == "unknown" and row["source_flow_label"] == "background" for row in rows) or capture["counts"]["mapped_unknown"] == 0
    assert audit["admission"]["blind_test_approved"] is False

