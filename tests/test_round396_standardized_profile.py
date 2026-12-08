from __future__ import annotations

import csv
import gzip
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "experiments/round396_training_reset/profile_standardized_inputs.py"
SPEC = importlib.util.spec_from_file_location("round396_profile", SCRIPT)
PROFILE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROFILE)


class StandardizedProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.path = self.root / "capture.csv.gz"
        self.capture = {
            "capture_id": "cap-a", "parent_capture_id": "cap-a", "source_id": "src-a",
            "release_family": "family-a", "rows": 2,
            "label_counts": {"attack": 1, "unknown": 1},
        }
        self.rows = [
            {name: "x" for name in PROFILE.FIELDS},
            {name: "x" for name in PROFILE.FIELDS},
        ]
        for row, label, binary, ordinal in zip(self.rows, ("attack", "unknown"), ("1", ""), ("1", "2")):
            row.update(source_id="src-a", release_family="family-a", parent_capture_id="cap-a",
                       capture_id="cap-a", packet_ordinal=ordinal, timestamp_ns="10",
                       label=label, label_binary=binary, captured_frame_bytes="64")
        self.write()
        self.bind()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self, fields=PROFILE.FIELDS) -> None:
        with gzip.open(self.path, "wt", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(self.rows)

    def bind(self) -> None:
        self.capture["materialized_bytes"] = self.path.stat().st_size
        self.capture["materialized_sha256"] = hashlib.sha256(self.path.read_bytes()).hexdigest()

    def test_valid_profile_counts_missingness_and_keeps_unknown(self) -> None:
        self.rows[0]["src_port"] = ""
        self.write()
        self.bind()
        result = PROFILE.profile_capture(self.path, self.capture)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["label_counts"], {"attack": 1, "unknown": 1})
        self.assertEqual(result["field_missingness"]["src_port"], {"missing": 1, "total": 2, "rate": 0.5})
        self.assertEqual(result["label_field_missingness"]["attack"]["src_port"]["rate"], 1.0)
        self.assertIn("not benign", result["unknown_label_policy"])

    def test_hash_mismatch_is_reported(self) -> None:
        self.capture["materialized_sha256"] = "0" * 64
        self.assertIn("materialized_sha256_mismatch", PROFILE.profile_capture(self.path, self.capture)["errors"])

    def test_schema_mismatch_is_reported(self) -> None:
        self.write(fields=PROFILE.FIELDS[:-1])
        self.bind()
        result = PROFILE.profile_capture(self.path, self.capture)
        self.assertIn("schema_mismatch", result["errors"])

    def test_unknown_cannot_be_mapped_to_benign(self) -> None:
        row = dict(self.rows[1], label_binary="0")
        self.assertEqual(PROFILE.validate_row(row, self.capture), "label_binary_mismatch")

    def test_output_directory_is_never_overwritten(self) -> None:
        output = self.root / "existing"
        output.mkdir()
        (output / "sentinel").write_text("keep", encoding="utf-8")
        with patch("sys.argv", [str(SCRIPT), "--input", str(self.path), "--output", str(output)]):
            with self.assertRaises(FileExistsError):
                PROFILE.main()
        self.assertEqual((output / "sentinel").read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
