import json
from pathlib import Path

from experiments.round155_external_admission.admit155 import run, validate_candidate


def _write(path: Path, content: bytes = b"x") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def _candidate(tmp_path: Path) -> dict:
    raw = tmp_path / "capture.pcap"
    labels = tmp_path / "labels.csv"
    mapping = tmp_path / "mapping.csv"
    for path in (raw, labels, mapping):
        _write(path)
    return {
        "candidate_id": "new-1",
        "source_name": "new-source",
        "parent_capture_id": "new-parent",
        "exposure_status": "unexposed",
        "exposure_evidence": ["provider-release-2026-11"],
        "raw_capture_paths": [str(raw)],
        "packet_label_paths": [str(labels)],
        "packet_mapping_paths": [str(mapping)],
        "label_granularity": "packet",
        "has_positive": True,
        "has_negative": True,
        "two_class_evaluation": True,
        "unknown_policy": "retain_in_denominator",
        "mapping_reproducible": True,
        "feature_contract_compatible": True,
        "duplicate_audit_complete": True,
        "known_benign_packet_count": 1000,
        "target_labels_opened_before_freeze": False,
        "duplicate_of": None,
    }


def test_candidate_gate_accepts_complete_contract(tmp_path):
    result = validate_candidate(_candidate(tmp_path), tmp_path, min_benign=1000)
    assert result["eligible"] is True
    assert result["rejection_reasons"] == []


def test_candidate_gate_rejects_flow_only_and_exposed_data(tmp_path):
    candidate = _candidate(tmp_path)
    candidate["exposure_status"] = "exposed"
    candidate["label_granularity"] = "flow"
    result = validate_candidate(candidate, tmp_path, min_benign=1000)
    assert result["eligible"] is False
    assert "unexposed_source" in result["rejection_reasons"]
    assert "packet_level_two_class_labels" in result["rejection_reasons"]


def test_run_hashes_only_eligible_candidate(tmp_path):
    candidate = _candidate(tmp_path)
    model = tmp_path / "model.json"
    feature = tmp_path / "feature.json"
    threshold = tmp_path / "threshold.json"
    for path in (model, feature, threshold):
        _write(path, b"freeze")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({
        "schema_version": 1,
        "min_benign_packets_for_low_fpr": 1000,
        "model_freeze": {
            "model_manifest": str(model),
            "feature_contract": str(feature),
            "threshold_contract": str(threshold),
            "model_and_threshold_frozen": True,
            "labels_read_after_freeze": True,
            "target_adaptation": False,
        },
        "candidates": [candidate],
    }), encoding="utf-8")
    receipt = run(manifest, tmp_path / "out")
    assert receipt["status"] == "READY_FOR_ONE_TIME_EXTERNAL_SCORING"
    assert receipt["eligible_candidates"] == ["new-1"]
    assert len(receipt["candidates"][0]["artifact_hashes"]) == 3


def test_current_inventory_has_no_eligible_candidate(tmp_path):
    root = Path(__file__).resolve().parents[1]
    manifest = root / "configs" / "round155_external_admission_current_inventory.json"
    out = tmp_path / "out"
    receipt = run(manifest, out)
    assert receipt["status"] == "NO_ELIGIBLE_CANDIDATE"
    assert receipt["eligible_candidates"] == []
    assert len(receipt["candidates"]) == 6
    tuc = next(item for item in receipt["candidates"] if item["candidate_id"] == "TUC-RedTeam30")
    assert tuc["eligible"] is False
    assert "complete_raw_capture" in tuc["rejection_reasons"]
    assert "packet_mapping_exists" in tuc["rejection_reasons"]
    assert "packet_level_two_class_labels" in tuc["rejection_reasons"]
