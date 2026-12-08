import unittest
from atlas_lifecycle_candidates import candidate_creations, numeric_pid


def event(record, kind, time, pid=None, new_pid=None, image='app.exe'):
    return dict(record=record, event_id=kind, local_time='11/5/2018 '+time,
                pid=pid, new_pid=new_pid, new_image=image)


class LifecycleTests(unittest.TestCase):
    def test_pid_bases(self):
        self.assertEqual(numeric_pid('0xa20'), numeric_pid('2592'))
        self.assertIsNone(numeric_pid(None))

    def test_known_exit_and_reuse(self):
        old = event(1, '4688', '8:00:00 PM', new_pid=7)
        end = event(2, '4689', '8:01:00 PM', pid=7)
        new = event(3, '4688', '8:02:00 PM', new_pid=7)
        target = event(4, '5156', '8:03:00 PM', pid=7)
        self.assertEqual(candidate_creations([old,end,new], target, 7), [new])

    def test_ties_and_multiple_births_stay_ambiguous(self):
        a = event(1, '4688', '8:00:00 PM', new_pid=7)
        b = event(2, '4688', '8:01:00 PM', new_pid=7)
        end = event(3, '4689', '8:01:00 PM', pid=7)
        target = event(4, '5156', '8:01:00 PM', pid=7)
        self.assertEqual(candidate_creations([a,b,end], target, 7), [a,b])

    def test_no_guess_for_missing_birth_or_device_alias(self):
        a = event(1, '4688', '8:00:00 PM', new_pid=7, image='C:\\app.exe')
        target = event(2, '5156', '8:01:00 PM', pid=7)
        self.assertEqual(candidate_creations([a], target, 8), [])
        self.assertEqual(candidate_creations([a], target, 7, '\\device\\disk\\app.exe'), [])


if __name__ == '__main__':
    unittest.main()
