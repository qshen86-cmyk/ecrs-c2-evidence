import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def test_round82_83_sources_registered_without_admission_promotion():
    registry = json.loads((ROOT / "experiments/round379_standardized_pipeline/SOURCE_REGISTRY.json").read_text(encoding="utf-8"))
    for round_id in (82, 83):
        source = registry["sources"][f"kitsune_round{round_id}"]
        assert source["expected_admission_tier"] == "development_train"
        assert source["expected_observation_unit"] == "packet"
        assert source["expected_label_unit"] == "packet"
        assert source["cross_source_pooling"] is False
        assert (ROOT / source["adapter"]).is_file()

def test_round82_83_adapters_keep_parent_captures_separate_and_fail_closed():
    expected = {82: ("ssdp_flood", "ssl_renegotiation"), 83: ("arp_mitm", "video_injection")}
    for round_id, captures in expected.items():
        source = ROOT / f"experiments/round{round_id + 301}_kitsune_standardization/normalize.py"
        text = source.read_text(encoding="utf-8")
        for capture in captures:
            assert capture in text
        assert "unknown_not_exposed_by_dpkt_reader" in text
        assert "training_input_approved':False" in text
        assert "blind_test_approved':False" in text
        assert "cross_source_pooling':False" in text
        assert "positional_labels" not in text

