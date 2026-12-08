from __future__ import annotations
import gzip
import json
import pytest
from experiments.round379_standardized_pipeline import run_pipeline
from experiments.round382_kitsune_standardization import normalize as kitsune


def test_registry_keeps_kitsune_packet_level_and_nonpooling():
    registry=run_pipeline.load_json(run_pipeline.REGISTRY)
    source=registry["sources"]["kitsune_round80"]
    assert source["expected_observation_unit"]=="packet"
    assert source["expected_label_unit"]=="packet"
    assert source["expected_admission_tier"]=="development_train"
    assert source["cross_source_pooling"] is False
    assert registry["global_policy"]["cross_source_concat"] is False


def test_label_reader_requires_exact_ordinals_and_binary_values(tmp_path):
    path=tmp_path/"labels.csv.gz"
    with gzip.open(path,"wt",encoding="utf-8",newline="") as f:
        f.write(",x\n1,0\n2,1\n")
    labels,mapping=kitsune.read_labels(path,2)
    assert labels.tolist()==[0,1]
    assert "one-based ordinal" in mapping
    with pytest.raises(Exception):
        kitsune.read_labels(path,3)


def test_magic_based_pcap_reader_policy_is_explicit_in_adapter():
    source= (kitsune.ROOT/"experiments/round382_kitsune_standardization/normalize.py").read_text(encoding="utf-8")
    assert "magic==bytes.fromhex('0a0d0d0a')" in source
    assert "active_wiretap.retry.pcapng" in source
