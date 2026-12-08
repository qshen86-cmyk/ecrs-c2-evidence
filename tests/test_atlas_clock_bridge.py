import unittest
from datetime import timedelta
from audit_atlas_cross_source_bridge_round7 import infer_offset, local_to_utc


class ClockBridgeTests(unittest.TestCase):
    def test_display_second_fraction_does_not_create_clock_skew(self):
        for fraction in ('291000000','720000000'):
            offset=infer_offset('11/5/2018 8:15:41 PM','2018-11-06T01:15:41.'+fraction+'Z')
            self.assertEqual(offset,timedelta(hours=5))

    def test_unicode_markers_and_day_boundary(self):
        self.assertEqual(infer_offset('11/5/2018 8:16:03 PM','\u200e2018\u200e-\u200e11\u200e-\u200e06T01:16:03.291Z'),timedelta(hours=5))
        self.assertEqual(local_to_utc('11/5/2018 8:23:36 PM',timedelta(hours=5)).isoformat(),'2018-11-06T01:23:36+00:00')

    def test_inconsistent_clock_bucket_rejected(self):
        with self.assertRaises(ValueError):
            infer_offset('11/5/2018 8:15:41 PM','2018-11-06T01:15:43.720Z')

    def test_earlier_date_has_different_published_offset(self):
        offset=infer_offset('11/2/2018 10:45:46 PM','2018-11-03T02:45:46.308Z')
        self.assertEqual(offset,timedelta(hours=4))
        self.assertEqual(local_to_utc('11/2/2018 10:43:37 PM',offset).isoformat(),'2018-11-03T02:43:37+00:00')


if __name__=='__main__':
    unittest.main()
