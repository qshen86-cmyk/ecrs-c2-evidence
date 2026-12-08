import unittest
from audit_socbed_attackconsole_round9 import parse_console


class AttackConsoleAlignmentTests(unittest.TestCase):
    def test_parser_keeps_controller_event_and_hides_values(self):
        raw = b'2021-06-18T14:48:50.260264+02:00 tbfconsole INFO [event="run_attack" attack="misc_sqlmap" url="secret"] Run attack\n'
        rows = parse_console(raw)
        self.assertEqual(rows[0]['event'], 'run_attack')
        self.assertEqual(rows[0]['attack'], 'misc_sqlmap')
        self.assertEqual(rows[0]['attribute_keys'], ['url'])
        self.assertNotIn('secret', str(rows[0]))

    def test_timezone_is_normalized_to_utc(self):
        raw = b'2021-06-18T14:48:50.260264+02:00 tbfconsole INFO [event="attack_succeeded" attack="x"] ok\n'
        self.assertTrue(parse_console(raw)[0]['timestamp'].startswith('2021-06-18T12:48:50.260264+00:00'))

    def test_unknown_lines_are_excluded(self):
        self.assertEqual(parse_console(b'not a structured event\n'), [])


if __name__ == '__main__':
    unittest.main()
