import json
from pathlib import Path

import numpy as np
import pytest

from experiments.round161_external_somid_adapter.adapt161 import adapt_capture
from experiments.round162_external_somid_temporal_inputs.build162 import build_directory


ROUND161 = Path(__file__).resolve().parents[1] / "results" / "round163_external_somid_exact_features_20261121"


def _source(name: str) -> Path:
    path = ROUND161 / name
    if not path.exists():
        pytest.skip(f"Round161 fixture is not available: {path}")
    return path


def test_somid_temporal_inputs_match_round122_shapes_and_are_finite(tmp_path):
    receipt = build_directory(_source("synth"), tmp_path / "temporal")
    assert receipt["tensor_contract"]["round122_tensor_shape_compatible"] is True
    assert receipt["tensor_contract"]["round122_frozen_model_contract_compatible"] is False
    for profile in ("short", "medium", "long"):
        with np.load(tmp_path / "temporal" / f"{profile}_inputs.npz") as data:
            assert data["x"].shape[1:] == (16,)
            assert data["state"].shape[1:] == (144,)
            assert data["hist"].shape[1:] == (16, 16)
            assert data["roles"].shape[1:] == (16, 6)
            assert data["mask"].shape[1:] == (16,)
            assert data["age"].shape[1:] == (16,)
            for key in data.files:
                if np.issubdtype(data[key].dtype, np.number):
                    assert np.isfinite(data[key]).all(), key


def test_somid_temporal_history_is_strictly_past_and_delivery_visible(tmp_path):
    build_directory(_source("synth"), tmp_path / "temporal")
    with np.load(tmp_path / "temporal" / "short_inputs.npz") as data:
        event_bins = data["event_bin"]
        history = data["history_event_id"]
        mask = data["mask"] > 0
        current_bins = np.broadcast_to(event_bins[:, None], history.shape)
        assert np.all(event_bins[history[mask]] < current_bins[mask])
        deadlines = np.broadcast_to(data["query_deadline_ns"][:, None], data["history_available_ns"].shape)
        assert np.all(data["history_available_ns"][mask] <= deadlines[mask])
        assert np.all(data["history_event_id"][~mask] == -1)


def test_somid_temporal_receipt_preserves_label_blind_scope(tmp_path):
    build_directory(_source("synth"), tmp_path / "temporal")
    receipt = json.loads((tmp_path / "temporal" / "receipt.json").read_text(encoding="utf-8"))
    assert receipt["tensor_contract"]["labels_used_for_scoring"] is False
    assert receipt["tensor_contract"]["model_inference_run"] is False
    assert receipt["checks"]["short_long_packet_grounded_pairing"] is True


def test_packet_level_flags_and_original_direction_ports_are_aggregated(tmp_path):
    source = Path(r"C:\Users\ASUS\AppData\Local\Temp\SOMID_SOMEIP_captures\SOMID_SOMEIP_captures\synth.pcap")
    if not source.exists():
        pytest.skip(f"SOMID fixture is not available: {source}")
    adapted = tmp_path / "adapted"
    adapt_capture(source, adapted)
    output = tmp_path / "temporal"
    build_directory(adapted, output)
    with np.load(output / "short_inputs.npz") as data:
        assert data["x"].shape[1] == 16
        assert np.all((data["x"][:, 4:11] >= 0) & (data["x"][:, 4:11] <= 1))
    receipt = json.loads((output / "receipt.json").read_text(encoding="utf-8"))
    assert "exact packet-level aggregation" in receipt["profiles"]["short"]["feature_provenance"]
