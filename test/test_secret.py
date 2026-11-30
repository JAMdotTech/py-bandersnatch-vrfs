import unittest

from bandersnatch_vrfs import public_from_secret, secret_from_seed


class TestSecret(unittest.TestCase):
    def test_seed_length_must_be_32_bytes(self):
        for seed_length in (0, 8, 31, 33):
            with self.subTest(seed_length=seed_length), self.assertRaisesRegex(ValueError, "32 bytes"):
                secret_from_seed(bytes(seed_length))

    def test_malformed_secret_key_raises_value_error(self):
        for secret in (b"", bytes(32), b"\xff" * 32, bytes(33)):
            with self.subTest(secret=secret), self.assertRaisesRegex(ValueError, "Invalid secret key"):
                public_from_secret(secret)
