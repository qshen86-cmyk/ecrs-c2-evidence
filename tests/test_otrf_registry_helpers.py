import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _otrf_instance_registry import coverage, parse_registry, roles_for


def write_jsonl(records):
    handle = tempfile.NamedTemporaryFile(
        mode='w', suffix='.json', delete=False, encoding='utf-8')
    for record in records:
        handle.write(json.dumps(record) + '\n')
    handle.close()
    return Path(handle.name)


PARENT = {'ProcessGuid': '{P}', 'Image': r'C:\Windows\System32\cmd.exe'}
CHILD = {'ProcessGuid': '{C}', 'Image': r'C:\Windows\System32\evil.exe',
         'CommandLine': 'evil.exe -run', 'ParentProcessGuid': '{P}',
         'ParentImage': r'C:\Windows\System32\cmd.exe'}
GRANDCHILD = {'ProcessGuid': '{G}', 'Image': r'C:\Windows\System32\whoami.exe',
              'CommandLine': 'whoami', 'ParentProcessGuid': '{C}',
              'ParentImage': r'C:\Windows\System32\evil.exe'}


class RegistryTests(unittest.TestCase):
    def test_parent_resolved_from_guid(self):
        reg = parse_registry(write_jsonl([PARENT, CHILD]))
        self.assertEqual(reg['{c}']['parent'], r'C:\Windows\System32\cmd.exe')
        self.assertEqual(reg['{p}']['command'], '')

    def test_registry_only_instance_kept(self):
        reg = parse_registry(write_jsonl([PARENT]))
        self.assertIn('{p}', reg)
        self.assertEqual(reg['{p}']['image'], r'C:\Windows\System32\cmd.exe')

    def test_instance_roles(self):
        reg = parse_registry(write_jsonl([PARENT, CHILD, GRANDCHILD]))
        roles = roles_for(reg, ['evil.exe'])
        self.assertEqual(roles['attack'], {'evil.exe'})
        self.assertEqual(roles['entry'], {'cmd.exe'})
        self.assertEqual(roles['execution'], {'whoami.exe'})


class CoverageTests(unittest.TestCase):
    def test_coverage_by_image(self):
        rows = [{'image': r'C:\x\a.exe'}, {'image': r'C:\x\b.exe'}]
        self.assertTrue(coverage(rows, {'b.exe'}, 2))
        self.assertFalse(coverage(rows, {'c.exe'}, 2))


if __name__ == '__main__':
    unittest.main()
