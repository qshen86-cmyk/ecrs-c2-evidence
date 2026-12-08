import gzip
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RESULT = ROOT / "results/round13_physical_evidence_graph_v1"


class PhysicalEvidenceGraphRound13Tests(unittest.TestCase):
    def test_audit_records_all_required_layers_and_no_causal_edges(self):
        audit = json.loads((RESULT / "graph_audit.json").read_text(encoding="utf-8"))
        for layer in ("packet_evidence", "flow_record", "communication_instance", "protocol_transaction", "endpoint_activity"):
            self.assertIn(layer, audit["graph_semantics"])
        self.assertGreater(audit["packet_nodes"], 9_000_000)
        self.assertGreater(audit["packet_record_edges"], 28_000_000)
        self.assertEqual(audit["causal_claim_edges"], 0)
        self.assertIn("UNIDENTIFIABLE_PHYSICAL_DEVICE", audit["device_identity_policy"])

    def test_schema_state_vocabulary_and_edge_fields(self):
        schema = json.loads((RESULT / "schema.json").read_text(encoding="utf-8"))
        self.assertIn("CANDIDATE", schema["state_definitions"])
        self.assertIn("UNIDENTIFIABLE", schema["state_definitions"])
        self.assertIn("causal_claim", schema["edge_required"])
        identity = json.loads((RESULT / "device_identity_audit.json").read_text(encoding="utf-8"))
        self.assertEqual(identity["physical_device_nodes"], 0)
        self.assertEqual(identity["status"], "PHYSICAL_DEVICE_IDENTITY_NOT_IDENTIFIED")
        with gzip.open(RESULT / "edges.jsonl.gz", "rt", encoding="utf-8") as f:
            for _ in range(256):
                row = json.loads(next(f))
                for key in schema["edge_required"]:
                    self.assertIn(key, row)
                self.assertIn(row["determinacy_state"], schema["state_definitions"])
                self.assertFalse(row["causal_claim"])

    def test_exact_packet_edges_keep_provenance(self):
        found = 0
        with gzip.open(RESULT / "edges.jsonl.gz", "rt", encoding="utf-8") as f:
            for line in f:
                row = json.loads(line)
                if row["relation"] == "record_from_packets":
                    self.assertEqual(row["determinacy_state"], "OBSERVED_DETERMINATE")
                    self.assertEqual(row["evidence_grade"], "EXACT_PACKET_MEMBERSHIP")
                    self.assertIsNotNone(row["evidence"]["path"])
                    found += 1
                    if found == 16:
                        break
        self.assertEqual(found, 16)


if __name__ == "__main__":
    unittest.main()
