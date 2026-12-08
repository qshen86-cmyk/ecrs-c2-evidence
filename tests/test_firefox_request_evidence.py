import unittest
from firefox_request_evidence import explicit_request


class FirefoxEvidenceTests(unittest.TestCase):
    def test_nested_target_url_is_not_actual_target_host(self):
        e=explicit_request('V/nsHttp HttpChannelParent RecvAsyncOpen [this=ab12 uri=https://www.google.com/url?q=http://0xalsaheel.com:9999/UtblFNo]')
        self.assertEqual((e['host'],e['port']),('www.google.com',443))

    def test_direct_request_has_exact_path_and_port(self):
        e=explicit_request('V/nsHttp HttpChannelParent RecvAsyncOpen [this=ab12 uri=http://0xalsaheel.com:9999/a.swf]')
        self.assertEqual((e['host'],e['port'],e['path']),('0xalsaheel.com',9999,'/a.swf'))

    def test_dictionary_and_header_cache_do_not_become_requests(self):
        for s in ('static index 7: :status 200','index 62: location http://0xalsaheel.com:9999/UtblFNo',
                  'Http2Decompressor::OutputHeader location http://0xalsaheel.com:9999/UtblFNo',
                  'Http2Stream Stream ID 0x71 for URI /url?q=http://0xalsaheel.com:9999'):
            self.assertIsNone(explicit_request(s))


if __name__=='__main__':
    unittest.main()
