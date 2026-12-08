import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _ait_lds2_entity_trust import decode_hex, parse_line


class AitHelperTests(unittest.TestCase):
    def test_decode_hex_command(self):
        self.assertEqual(decode_hex('636174202F6574632F736861646F77'), 'cat /etc/shadow')

    def test_parse_user_cmd(self):
        line = ('type=USER_CMD msg=audit(1642999086.239:2230): pid=27966 uid=1002 '
                'auid=4294967295 ses=4294967295 '
                'msg=\'cwd="/var/www/uploads" cmd=636174202F6574632F736861646F77 '
                'terminal=pts/1 res=success\'')
        event = parse_line(line)
        self.assertEqual(event['type'], 'USER_CMD')
        self.assertEqual(event['pid'], '27966')
        self.assertEqual(event['cmd'], 'cat /etc/shadow')
        self.assertEqual(event['tty'], 'pts/1')

    def test_parse_syscall(self):
        line = ('type=SYSCALL msg=audit(1642746582.129:529): arch=c000003e syscall=1 '
                'ppid=23661 pid=23662 uid=0 comm="apparmor_parser" '
                'exe="/sbin/apparmor_parser" key=(null)')
        event = parse_line(line)
        self.assertEqual(event['pid'], '23662')
        self.assertEqual(event['ppid'], '23661')
        self.assertEqual(event['exe'], '/sbin/apparmor_parser')


if __name__ == '__main__':
    unittest.main()
