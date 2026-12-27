import unittest
from Antiddos import TokenBucket, _normalize_ip, parse_ip_or_cidr
from pathlib import Path

class GuardTests(unittest.TestCase):
    def test_token_bucket_limits_burst(self):
        bucket = TokenBucket(cap=2, refill=0.01, max_keys=10)
        self.assertTrue(bucket.consume("client"))
        self.assertTrue(bucket.consume("client"))
        self.assertFalse(bucket.consume("client"))

    def test_ip_normalization(self):
        self.assertEqual(_normalize_ip("::ffff:192.0.2.1"), "192.0.2.1")
        self.assertIsNone(_normalize_ip("not-an-ip"))

    def test_cidr_parser(self):
        self.assertEqual(str(parse_ip_or_cidr("192.0.2.0/24")), "192.0.2.0/24")
        self.assertIsNone(parse_ip_or_cidr("invalid"))

if __name__ == "__main__":
    unittest.main()
