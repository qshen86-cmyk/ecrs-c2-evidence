import json
from pathlib import Path

import pytest

from experiments.round379_standardized_pipeline import run_pipeline as pipeline


def test_registry_keeps_source_units_and_admission_separate():
    registry = json.loads(pipeline.REGISTRY.read_text(encoding="utf-8-sig"))
    assert registry["sources"]["cyberflow_round90"]["expected_label_unit"] == "flow"
    assert registry["sources"]["Cyber4OT"]["expected_label_unit"] == "scenario"
    assert all(not item["cross_source_pooling"] for item in registry["sources"].values())
    assert registry["global_policy"]["training_approved_by_standardization"] is False


def test_canonical_record_requires_exact_contract_fields_and_units():
    contract = json.loads((pipeline.ROOT / "experiments/round376_data_standardization_admission/DATA_CONTRACT.json").read_text(encoding="utf-8"))
    registry = json.loads(pipeline.REGISTRY.read_text(encoding="utf-8-sig"))
    with pytest.raises(ValueError, match="Canonical record fields differ"):
        pipeline.validate_record({}, contract, registry["sources"]["Cyber4OT"])
    record = {name: None for name in contract["canonical_fields"]}
    record.update(source_id="Cyber4OT", source_release_id="test", parent_capture_id="test",
                  artifact_id="test", raw_path="test", raw_sha256=None,
                  observation_unit="packet", label_unit="packet", label_semantics="source_native",
                  label_mapping_evidence=None, packet_projection="exact", time_unit="epoch_microseconds",
                  protocol_coverage=[], exposure_status="exposed", parent_independence="unknown",
                  admission_tier="benign_calibration_only", transform_id="test",
                  unknown_policy="retain_unknown; never impute unknown as benign")
    with pytest.raises(ValueError, match="expected_label_unit"):
        pipeline.validate_record(record, contract, registry["sources"]["Cyber4OT"])


def test_runner_fails_closed_for_unregistered_or_duplicate_source(tmp_path):
    with pytest.raises(ValueError, match="Unregistered"):
        pipeline.run(["not-registered"], tmp_path / "out")
    with pytest.raises(ValueError, match="distinct"):
        pipeline.run(["Cyber4OT", "Cyber4OT"], tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_runner_refuses_to_overwrite_existing_output(tmp_path):
    out = tmp_path / "existing"
    out.mkdir()
    with pytest.raises(FileExistsError):
        pipeline.run(["Cyber4OT"], out)


def test_output_inventory_checks_digest_and_size(tmp_path):
    data = tmp_path / "table.csv"
    data.write_text("a\n1\n", encoding="utf-8")
    import hashlib
    digest = hashlib.sha256(data.read_bytes()).hexdigest()
    assert pipeline.output_manifest(tmp_path, {"outputs": {"table.csv": {"bytes": data.stat().st_size, "sha256": digest, "rows": 1}}})["table.csv"]["sha256"] == digest
    with pytest.raises(ValueError, match="digest mismatch"):
        pipeline.output_manifest(tmp_path, {"outputs": {"table.csv": {"sha256": "0" * 64}}})
