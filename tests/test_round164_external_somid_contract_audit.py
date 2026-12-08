import json
from pathlib import Path

from experiments.round164_external_somid_contract_audit.audit164 import audit


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "results" / "round163_external_somid_exact_features_20261121"


def test_round164_blocks_semantic_mismatch_but_accepts_exact_shapes(tmp_path):
    result = audit(INPUT, tmp_path / "audit")
    assert result["status"] == "BLOCKED_EVENT_SEMANTIC_MISMATCH"
    assert result["ready_for_frozen_score"] is False
    assert result["summary"]["shape_and_numeric_contract_pass"] is True
    assert result["summary"]["semantic_contract_pass"] is False
    assert result["summary"]["normalization_manifest_pass"] is True
    assert result["summary"]["model_inference_run"] is False


def test_round164_writes_bound_manifest_and_receipt(tmp_path):
    audit(INPUT, tmp_path / "audit")
    manifest = json.loads((tmp_path / "audit" / "normalization_manifest.json").read_text(encoding="utf-8"))
    receipt = json.loads((tmp_path / "audit" / "contract_audit.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "PASS"
    assert manifest["recipe"] == "canonical_equal_capture_robust_asinh_source_train_only"
    assert len(manifest["folds"]) == 6
    assert receipt["artifacts"]["normalization_manifest.json"]["sha256"]
