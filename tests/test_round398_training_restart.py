from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "experiments/round398_training_restart/check_training_restart.py"
SPEC = importlib.util.spec_from_file_location("round398_restart", MODULE)
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def _fixture(tmp_path: Path):
    data_root = tmp_path / "data"
    data_root.mkdir()
    families = ["family-a", "family-b"]
    contract = {
        "contract_id": "ROUND397-STANDARDIZED-DEVELOPMENT-TRAINING-V1",
        "status": "FROZEN_FOR_EXPLORATORY_DEVELOPMENT_TRAINING",
        "source_profile": {"sha256": "", "profile_status": "PROFILE_PASS",
                           "expected_rows": 6, "expected_captures": 2},
        "primary_common_input": {"fields": gate.EXPECTED_FIELDS},
        "split_and_preprocessing": {"groups": families, "fold_count": 2,
                                     "row_random_split": False},
        "unit_and_labels": {"unknown_and_mixed": "exclude; never coerce to benign"},
    }
    materialized_captures, profile_captures = [], []
    for idx, family in enumerate(families):
        capture_id = f"cap-{idx}"
        relative = f"{capture_id}.csv.gz"
        path = data_root / relative
        payload = f"capture-{idx}".encode()
        with gzip.open(path, "wb") as stream:
            stream.write(payload)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        labels = {"attack": 1, "benign": 1, "unknown": 1}
        materialized_captures.append({
            "capture_id": capture_id, "release_family": family, "rows": 3,
            "label_counts": labels, "materialized_path": relative,
            "materialized_bytes": path.stat().st_size, "materialized_sha256": digest,
            "source_id": "test", "exposure_status": "exposed",
        })
        profile_captures.append({
            "capture_id": capture_id, "release_family": family, "expected_rows": 3,
            "label_counts": labels, "binding": {"sha256": digest}, "errors": [],
            "field_missingness": {field: {"missing": 0} for field in gate.EXPECTED_FIELDS},
        })
    profile = {"status": "PROFILE_PASS", "profiled_rows": 6,
               "capture_count_profiled": 2, "captures": profile_captures}
    profile_path = tmp_path / "profile.json"
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    contract["source_profile"]["sha256"] = gate.sha256(profile_path)
    contract_path = tmp_path / "contract.json"
    contract_path.write_text(json.dumps(contract), encoding="utf-8")
    materialization = {"status": "DEVELOPMENT_INPUTS_MATERIALIZED_CV_READY",
                       "materialized_packet_rows": 6, "captures": materialized_captures}
    materialization_path = tmp_path / "materialization.json"
    materialization_path.write_text(json.dumps(materialization), encoding="utf-8")
    return contract_path, profile_path, materialization_path, data_root, materialization, profile


def test_valid_gate_preserves_unknown_and_disjoins_release_families(tmp_path):
    contract, profile, materialization, data_root, _, _ = _fixture(tmp_path)
    report = gate.verify_inputs(contract, profile, materialization, data_root=data_root)
    assert report["status"] == "PASS"
    assert len(report["folds"]) == 2
    for fold in report["folds"]:
        assert fold["test_release_family"] not in fold["train_release_families"]
        assert fold["test_label_counts"]["unknown"] == 1
        assert fold["eligible_for_binary_metrics"] is True


def test_materialized_hash_mismatch_blocks_gate(tmp_path):
    contract, profile, materialization, data_root, audit, _ = _fixture(tmp_path)
    audit["captures"][0]["materialized_sha256"] = "0" * 64
    materialization.write_text(json.dumps(audit), encoding="utf-8")
    report = gate.verify_inputs(contract, profile, materialization, data_root=data_root)
    assert report["status"] == "BLOCKED"
    assert any(row["error"] == "materialized_file_hash_mismatch"
               for row in report["capture_errors"])


def test_unknown_label_count_is_not_accepted_as_binary_support(tmp_path):
    contract, profile, materialization, data_root, audit, _ = _fixture(tmp_path)
    audit["captures"][0]["label_counts"] = {"attack": 0, "benign": 0, "unknown": 3}
    audit["captures"][0]["rows"] = 3
    audit["materialized_packet_rows"] = 6
    materialization.write_text(json.dumps(audit), encoding="utf-8")
    report = gate.verify_inputs(contract, profile, materialization, data_root=data_root)
    assert report["status"] == "BLOCKED"
    assert any("lacks a binary class" in error for error in report["errors"])


def test_duplicate_capture_ids_block_inventory(tmp_path):
    contract, profile, materialization, data_root, audit, _ = _fixture(tmp_path)
    audit["captures"][1]["capture_id"] = audit["captures"][0]["capture_id"]
    materialization.write_text(json.dumps(audit), encoding="utf-8")
    report = gate.verify_inputs(contract, profile, materialization, data_root=data_root)
    assert "capture_inventory_mismatch" in report["errors"]


def test_row_random_split_contract_is_rejected(tmp_path):
    contract, profile, materialization, data_root, _, _ = _fixture(tmp_path)
    payload = json.loads(contract.read_text(encoding="utf-8"))
    payload["split_and_preprocessing"]["row_random_split"] = True
    contract.write_text(json.dumps(payload), encoding="utf-8")
    report = gate.verify_inputs(contract, profile, materialization, data_root=data_root)
    assert "row_random_split_not_prohibited" in report["errors"]
