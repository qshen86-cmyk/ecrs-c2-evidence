from __future__ import annotations

import csv
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from experiments.round379_standardized_pipeline import run_pipeline
from experiments.round381_sappan_standardization import normalize as sappan

ROOT = sappan.ROOT


def test_registry_keeps_sappan_scenario_only_and_separate():
    registry = run_pipeline.load_json(run_pipeline.REGISTRY)
    source = registry["sources"]["sappan_combined_round73"]
    assert source["expected_admission_tier"] == "metadata_only"
    assert source["expected_observation_unit"] == "packet"
    assert source["expected_label_unit"] == "scenario"
    assert source["cross_source_pooling"] is False
    assert registry["global_policy"]["cross_source_concat"] is False


def test_malformed_pcap_is_rejected(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not-a-pcap".ljust(24, b"\0"))
    with pytest.raises(ValueError, match="Unsupported pcap magic"):
        list(sappan.parse_pcap(bad))


def test_publisher_checksum_mismatch_fails_closed(tmp_path, monkeypatch):
    source = sappan.SOURCE
    publisher = json.loads((source / "zenodo_4159878.json").read_text(encoding="utf-8-sig"))
    receipt = json.loads(sappan.RECEIPT.read_text(encoding="utf-8-sig"))
    capture_id = sorted(receipt["cases"])[0]
    clone = tmp_path / "source"
    clone.mkdir()
    for name in ("zenodo_4159878.json", f"{capture_id}.pcap", f"{capture_id}.json"):
        shutil.copy2(source / name, clone / name)
    pcap_name = f"{capture_id}.pcap"
    for row in publisher["files"]:
        if row["key"] == pcap_name:
            row["checksum"] = "md5:" + "0" * 32
    (clone / "zenodo_4159878.json").write_text(json.dumps(publisher), encoding="utf-8")
    monkeypatch.setattr(sappan, "SOURCE", clone)
    with pytest.raises(ValueError, match="Publisher PCAP checksum/size mismatch"):
        sappan.run(tmp_path / "out")


def test_sappan_pipeline_replays_identically_without_packet_labels(tmp_path):
    first_dir, second_dir = tmp_path / "first", tmp_path / "second"
    first = run_pipeline.run(["sappan_combined_round73"], first_dir)
    second = run_pipeline.run(["sappan_combined_round73"], second_dir)
    a = first["sources"]["sappan_combined_round73"]
    b = second["sources"]["sappan_combined_round73"]
    assert first["contract"]["sha256"] == sappan.CONTRACT_SHA256
    assert a["baseline_lock_verified"] is True
    assert a["outputs"] == b["outputs"]
    assert a["canonical_record"]["raw_sha256"] is None  # components are individually publisher-bound
    assert a["canonical_record"]["admission_tier"] == "metadata_only"
    assert a["admission"]["training_input_approved"] is False
    assert a["admission"]["blind_test_approved"] is False
    assert a["outputs"]["scenario_context.csv"]["rows"] == 6
    captures = json.loads((first_dir / "sappan_combined_round73/captures.json").read_text(encoding="utf-8"))
    prior = json.loads(sappan.RECEIPT.read_text(encoding="utf-8-sig"))["cases"]
    assert len(captures["captures"]) == 6
    assert sum(c["packet_count"] for c in captures["captures"]) == sum(v["capture_packets"] for v in prior.values())
    for capture in captures["captures"]:
        output = first_dir / "sappan_combined_round73" / capture["parent_capture_id"]
        csv_path = output.with_suffix(".csv")
        with csv_path.open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        assert len(rows) == capture["packet_count"]
        assert rows and "standard_label" not in rows[0] and "packet_label" not in rows[0]
        assert capture["packet_count"] == prior[capture["parent_capture_id"]]["capture_packets"]
    with (first_dir / "sappan_combined_round73/scenario_context.csv").open(encoding="utf-8", newline="") as stream:
        contexts = list(csv.DictReader(stream))
    assert len(contexts) == 6
    assert all(row["packet_labels_assigned"] == "no" for row in contexts)
    assert all(row["success_failure_is_packet_truth"] == "no" for row in contexts)
    for name in a["outputs"]:
        assert (first_dir / "sappan_combined_round73" / name).read_bytes() == \
               (second_dir / "sappan_combined_round73" / name).read_bytes()
