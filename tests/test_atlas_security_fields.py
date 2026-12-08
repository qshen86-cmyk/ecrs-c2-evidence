import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from atlas_security_fields import parse_fields,unique_field


class AtlasSecurityFieldsTests(unittest.TestCase):
    def test_section_header_never_swallows_next_field(self):
        text='Subject:\r\n\tSecurity ID:\tSYSTEM\r\n\r\nProcess Information:\r\n\tNew Process ID:\t0xa20\r\n'
        self.assertEqual(parse_fields(text),[('Security ID','SYSTEM'),('New Process ID','0xa20')])

    def test_ambiguous_repeated_fields_are_not_silently_joined(self):
        self.assertIsNone(unique_field(parse_fields('Process ID:\t1\nProcess ID:\t2'),'Process ID'))

    def test_windows_paths_and_decimal_pid_are_preserved(self):
        self.assertEqual(parse_fields('Process ID:\t2592\nObject Name:\tC:\\Users\\payload.exe'),
            [('Process ID','2592'),('Object Name','C:\\Users\\payload.exe')])


if __name__=='__main__':unittest.main()
