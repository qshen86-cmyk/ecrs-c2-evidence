from __future__ import annotations

import csv
import gzip
import io
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

from experiments.round387_cicids2017_flow_standardization import normalize


def tiny_contract():
    return {"canonical_fields": {
        "source_id": {}, "source_release_id": {}, "parent_capture_id": {}, "artifact_id": {}, "raw_path": {},
        "raw_sha256": {}, "observation_unit": {}, "label_unit": {}, "label_semantics": {},
        "label_mapping_evidence": {}, "packet_projection": {}, "time_unit": {}, "protocol_coverage": {},
        "exposure_status": {}, "parent_independence": {}, "admission_tier": {}, "transform_id": {}, "unknown_policy": {},
    }}


def test_binary_projection_keeps_unknown_and_does_not_treat_it_as_benign():
    assert normalize.binary_label("BENIGN") == "benign"
    assert normalize.binary_label("DoS Hulk") == "attack"
    assert normalize.binary_label("") == "unknown"
    assert normalize.binary_label("-1") == "unknown"


def test_small_archive_standardization_preserves_members_and_replays(tmp_path, monkeypatch):
    root = tmp_path / "project"
    source_dir = root / "data/external_public/cicids"
    source_dir.mkdir(parents=True)
    source = source_dir / "source.zip"
    headers = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Label", "Attempted Category", "Fwd Packet Length Mean"]
    rows = [["1", "a", "1.1.1.1", "1", "2.2.2.2", "2", "6", "t0", "BENIGN", "-1", "12.5"],
            ["2", "b", "1.1.1.2", "3", "2.2.2.3", "4", "17", "t1", "DoS Hulk", "-1", "5"],
            ["3", "c", "1.1.1.3", "5", "2.2.2.4", "6", "6", "t2", "", "-1", "0"]]
    with ZipFile(source, "w", compression=ZIP_DEFLATED) as z:
        for day in normalize.EXPECTED_MEMBERS:
            buf = io.StringIO(newline="")
            writer = csv.writer(buf, lineterminator="\n")
            writer.writerow(headers)
            writer.writerows(rows)
            z.writestr(day, buf.getvalue())
    contract = root / "experiments/round376_data_standardization_admission/DATA_CONTRACT.json"
    baseline = root / "configs/round63_background_covered_relation.json"
    contract.parent.mkdir(parents=True)
    baseline.parent.mkdir(parents=True)
    contract.write_text(json.dumps(tiny_contract()), encoding="utf-8")
    baseline.write_text("baseline", encoding="utf-8")
    monkeypatch.setattr(normalize, "ROOT", root)
    monkeypatch.setattr(normalize, "SOURCE", source)
    monkeypatch.setattr(normalize, "CONTRACT", contract)
    monkeypatch.setattr(normalize, "BASELINE", baseline)
    a, b = root / "out-a", root / "out-b"
    audit_a = normalize.run(a)
    audit_b = normalize.run(b)
    assert audit_a["counts"] == {"flows": 15, "benign": 5, "attack": 5, "unknown": 5}
    assert audit_a["canonical_record"]["parent_capture_id"] is None
    assert audit_a["admission"]["training_input_approved"] is False
    assert len(audit_a["captures"]) == 5
    for capture in audit_a["captures"]:
        assert capture["parent_capture_id"] is None
        path = a / capture["output"]["path"]
        with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        assert [r["label_binary"] for r in rows] == ["benign", "attack", "unknown"]
    for name in [f"{day.removesuffix('.csv')}_flows.csv.gz" for day in normalize.EXPECTED_MEMBERS]:
        assert normalize.digest(a / name) == normalize.digest(b / name)
    assert audit_a["counts"] == audit_b["counts"]
