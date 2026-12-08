import json
from pathlib import Path

from experiments.round155_external_admission.admit155 import run as admit
from experiments.round156_external_scoring_lock.lock156 import ALLOW, NO_ELIGIBLE, run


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
        "candidate_id": "new-156",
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


def _eligible_receipt(tmp_path: Path) -> Path:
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
    admission_dir = tmp_path / "admission"
    receipt = admit(manifest, admission_dir)
    assert receipt["status"] == "READY_FOR_ONE_TIME_EXTERNAL_SCORING"
    return admission_dir / "admission_receipt.json"


def test_current_round155_inventory_is_hard_refused(tmp_path):
    root = Path(__file__).resolve().parents[1]
    receipt = root / "results" / "round155_external_admission_gate_20261121" / "admission_receipt.json"
    result = run(receipt, tmp_path / "lock")
    assert result["status"] == NO_ELIGIBLE
    assert result["decision"] == "REFUSE_EXTERNAL_SCORING"
    assert NO_ELIGIBLE in result["rejection_reasons"]


def test_complete_synthetic_receipt_is_allowed_once(tmp_path):
    receipt = _eligible_receipt(tmp_path)
    result = run(receipt, tmp_path / "lock", candidate_id="new-156")
    assert result["status"] == ALLOW
    assert result["decision"] == "ALLOW_ONE_TIME_EXTERNAL_SCORING"
    assert result["selected_candidate_id"] == "new-156"
    assert result["rejection_reasons"] == []


def test_lock_rejects_target_label_use_even_with_eligible_candidate(tmp_path):
    receipt = _eligible_receipt(tmp_path)
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    payload["target_labels_used_for_admission"] = True
    receipt.write_text(json.dumps(payload), encoding="utf-8")
    result = run(receipt, tmp_path / "lock", candidate_id="new-156")
    assert result["status"] == "REFUSED"
    assert "TARGET_LABELS_USED_BEFORE_SCORE" in result["rejection_reasons"]