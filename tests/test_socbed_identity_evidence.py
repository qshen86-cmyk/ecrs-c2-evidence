import unittest
from socbed_identity_evidence import resolve_birth, source_record_key


def event(**kw):
    e = dict(host='CLIENT1', guid='g', pid=7, image='a.exe', time='2021-06-18T12:00:01.000Z',
             locator='archive/member:1', channel='Sysmon', record_id=5)
    e.update(kw)
    return e


class IdentityEvidenceTests(unittest.TestCase):
    def test_cross_host_guid_does_not_join(self):
        self.assertEqual(resolve_birth(event(), {('CLIENT2','g'):[event(host='CLIENT2')]})['status'], 'MISSING_BIRTH')

    def test_pid_reuse_does_not_repair_missing_guid(self):
        self.assertEqual(resolve_birth(event(guid='new'), {('CLIENT1','g'):[event()]})['status'], 'MISSING_BIRTH')

    def test_record_number_collision_keeps_distinct_source_lines(self):
        a, b = event(), event(guid='other', locator='archive/member:2')
        self.assertEqual(source_record_key(a), source_record_key(b))
        self.assertNotEqual(a['locator'], b['locator'])

    def test_conflicting_births_remain_ambiguous(self):
        result = resolve_birth(event(), {('CLIENT1','g'):[event(),event(pid=9, locator='archive/member:2')]})
        self.assertEqual(result['status'], 'CONFLICTING_BIRTHS')
        self.assertEqual(len(result['candidate_locators']), 2)

    def test_future_or_wrong_pid_birth_is_not_accepted(self):
        for b in [event(time='2021-06-18T12:00:02.000Z'), event(pid=8), event(image='b.exe')]:
            self.assertEqual(resolve_birth(event(), {('CLIENT1','g'):[b]})['status'], 'INCONSISTENT_BIRTH_REFERENCE')

    def test_unique_consistent_is_source_reference_only(self):
        self.assertEqual(resolve_birth(event(), {('CLIENT1','g'):[event()]})['status'], 'UNIQUE_CONSISTENT_SOURCE_REFERENCE')


if __name__ == '__main__':
    unittest.main()
