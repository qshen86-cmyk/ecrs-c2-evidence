import json
from pathlib import Path

from experiments.round376_data_standardization_admission.audit import PROJECT, classify


def test_contract_keeps_observation_and_label_units_separate():
    contract = json.loads((PROJECT / "experiments/round376_data_standardization_admission/DATA_CONTRACT.json").read_text(encoding="utf-8-sig"))
    fields = contract["canonical_fields"]
    assert fields["observation_unit"]["required"] is True
    assert fields["label_unit"]["required"] is True
    assert "unknown" in fields["observation_unit"]["enum"]
    assert fields["unknown_policy"]["const"].startswith("retain_unknown")


def test_known_calibration_source_cannot_become_blind_test():
    tier, exposure, _, _ = classify("external_public", "cyber4ot_zenodo_13935639")
    assert tier == "benign_calibration_only"
    assert exposure == "exposed"


def test_unreviewed_source_remains_metadata_only():
    tier, exposure, independence, _ = classify("external_public", "not_reviewed")
    assert (tier, exposure, independence) == ("metadata_only", "unknown", "unknown")
