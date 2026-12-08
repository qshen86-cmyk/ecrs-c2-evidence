import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _e3_peer_trust import (
    TOOL_ARTIFACTS, destination_key, is_extended_attack, path_template,
)


class PeerHelperTests(unittest.TestCase):
    def test_home_path_template_removes_user_and_numbers(self):
        self.assertEqual(
            path_template('/home/charles/Sent.lock.1523550238.18406.ta1-cadets'),
            '/home/*/Sent.lock.#.#.ta#-cadets',
        )

    def test_tmp_random_template(self):
        self.assertEqual(path_template('/tmp/tmp.RShE15'), '/tmp/tmp.*')
        self.assertEqual(path_template('/tmp/XIM'), '/tmp/XIM')

    def test_internal_destination_is_subnet_key(self):
        self.assertEqual(destination_key('128.55.12.166'), '128.55.12.0/24')
        self.assertEqual(destination_key('10.0.6.23'), '10.0.6.0/24')

    def test_external_destination_is_ip_key(self):
        self.assertEqual(destination_key('53.158.101.118'), '53.158.101.118')

    def test_report_tool_artifact_is_extended_attack(self):
        self.assertIn('test', TOOL_ARTIFACTS)
        self.assertTrue(is_extended_attack({'exec': 'test', 'dests': {}}))

    def test_primary_entity_is_extended_attack(self):
        self.assertTrue(is_extended_attack(
            {'exec': 'xim', 'dests': {}}, '48289024-3E7E-11E8-A5CB-3FA3753A265A'))

    def test_report_ip_is_extended_attack(self):
        self.assertTrue(is_extended_attack(
            {'exec': 'wget', 'dests': {'192.113.144.28:80'}}))

    def test_benign_service_is_not_extended_attack(self):
        self.assertFalse(is_extended_attack(
            {'exec': 'imapd', 'dests': {'128.55.12.10:25'}},
            '00000000-0000-0000-0000-000000000000'))


if __name__ == '__main__':
    unittest.main()
