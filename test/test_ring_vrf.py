import unittest
from pathlib import Path

from bandersnatch_vrfs import (
    RingContext,
    public_from_secret,
    secret_from_seed,
    thin_vrf_sign,
    thin_vrf_verify,
    vrf_output,
)


class TestBandersnatchDraft35(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ring_data = (
            Path(__file__).resolve().parents[1] / "data/zcash-srs-2-11-uncompressed.bin"
        ).read_bytes()

    def test_thin_known_vector(self):
        # ark-vrf 0.6.0, bandersnatch_sha-512_ell2_thin.json, vector 1.
        seed = b"\x01" + bytes(31)
        secret = bytes.fromhex("c9922b7a9849b9928e15c655dd2f22ceef737cc355024f43d4b04bf4398c270d")
        public = bytes.fromhex("5a538209ff1fc7b1c9c8e1da05b3e169acf10a8b1591b3af029fe4eede0bbc71")
        output = bytes.fromhex("7b89f2aba6af7474694f24f75adf48336e00dcc8f3ac889ef4daa53c859497a6")
        signature = bytes.fromhex(
            "54421f7ffc399872f1cb868efbb7eef4034178f1e369cebfb964ca61e4f3f256"
            "d969c67f8fd97fcc8c0f8b129810ef5427786e319e304a056038caf32286d15e"
            "374e93cc0df1aaa3cbe7a66397213275e852717462f8a9b775ed8bcb68f45b00"
        )
        self.assertEqual(secret_from_seed(seed), secret)
        self.assertEqual(public_from_secret(secret), public)
        self.assertEqual(thin_vrf_sign(secret, b"", b""), signature)
        self.assertEqual(thin_vrf_verify(public, b"", b"", signature), output)
        self.assertEqual(vrf_output(secret, b""), output)

    def test_thin_and_ring_bind_their_inputs(self):
        secrets = [secret_from_seed(i.to_bytes(32, "little")) for i in range(6)]
        publics = [public_from_secret(secret) for secret in secrets]
        index = 3
        context = RingContext(self.ring_data, publics)
        expected_output = vrf_output(secrets[index], b"foo")

        thin = thin_vrf_sign(secrets[index], b"foo", b"thin")
        ring = context.ring_vrf_sign(index, secrets[index], b"foo", b"ring")
        self.assertEqual(len(thin), 96)
        self.assertEqual(len(ring), 784)
        self.assertEqual(len(context.commitment), 144)
        self.assertEqual(thin_vrf_verify(publics[index], b"foo", b"thin", thin), expected_output)
        self.assertEqual(context.ring_vrf_verify(b"foo", b"ring", ring), expected_output)
        with self.assertRaisesRegex(ValueError, "Verification error"):
            thin_vrf_verify(publics[index], b"bar", b"thin", thin)
        with self.assertRaisesRegex(ValueError, "Verification error"):
            context.ring_vrf_verify(b"foo", b"other", ring)
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            thin_vrf_verify(publics[index], b"foo", b"thin", thin + b"\x00")
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            context.ring_vrf_verify(b"foo", b"ring", ring + b"\x00")
        with self.assertRaisesRegex(ValueError, "Invalid public key"):
            thin_vrf_verify(bytes(32), b"foo", b"thin", thin)
