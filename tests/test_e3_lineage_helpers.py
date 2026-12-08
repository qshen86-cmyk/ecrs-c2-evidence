import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _e3_lineage_trust import implant_like, role_for


class LineageHelperTests(unittest.TestCase):
    def test_implant_like_requires_new_exec_and_external(self):
        self.assertTrue(implant_like(
            {'reasons': ['new_exec', 'external_destination', 'c2_repeat']}))
        self.assertFalse(implant_like({'reasons': ['new_exec', 'novel_path']}))
        self.assertFalse(implant_like(
            {'reasons': ['novel_destination', 'external_destination']}))

    def test_implant_role(self):
        row = {'reasons': ['new_exec', 'external_destination'], 'score': 14.0}
        self.assertEqual(role_for('s', {'types': {}}, row, 0.0), 'implant')

    def test_listening_service_is_entry_not_implant(self):
        row = {'reasons': ['new_exec', 'external_destination'], 'score': 12.0}
        ent = {'types': {'EVENT_ACCEPT': 5}}
        self.assertEqual(role_for('s', ent, row, 0.0), 'entry')

    def test_parent_of_implant_is_target(self):
        row = {'reasons': [], 'score': 2.0}
        ent = {'types': {'EVENT_ACCEPT': 3}}
        self.assertEqual(role_for('s', ent, row, 14.0), 'target')


if __name__ == '__main__':
    unittest.main()
