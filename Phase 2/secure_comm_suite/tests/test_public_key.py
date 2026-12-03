import unittest

from Crypto.PublicKey import RSA

from crypto import public_key as pk
from crypto.errors import CryptoError, KeyLoadError


class PublicKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = pk.generate_keypair()
        cls.encrypted_private_pem = pk.export_private(cls.alice, "correct horse 1")

    def test_generates_rsa_2048_with_exponent_65537(self):
        self.assertEqual(self.alice.size_in_bits(), 2048)
        self.assertEqual(self.alice.e, 65537)
        self.assertTrue(self.alice.has_private())

    def test_generation_rejects_undersized_or_invalid_size(self):
        with self.assertRaises(CryptoError):
            pk.generate_keypair(1024)
        with self.assertRaises(CryptoError):
            pk.generate_keypair(2100)

    def test_public_key_export_import_round_trip(self):
        pem = pk.export_public(self.alice)
        self.assertTrue(pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
        imported = pk.import_public(pem)
        self.assertFalse(imported.has_private())
        self.assertEqual(imported, self.alice.publickey())

    def test_public_import_rejects_invalid_private_and_weak_keys(self):
        with self.assertRaises(KeyLoadError):
            pk.import_public(b"not a key")
        with self.assertRaises(KeyLoadError):
            pk.import_public(self.alice.export_key(format="PEM"))
        weak_public_pem = RSA.generate(1024).publickey().export_key(format="PEM")
        with self.assertRaises(KeyLoadError):
            pk.import_public(weak_public_pem)

    def test_public_export_rejects_invalid_key_with_crypto_error(self):
        with self.assertRaises(CryptoError):
            pk.export_public(object())

    def test_private_key_export_is_passphrase_protected(self):
        pem = self.encrypted_private_pem
        self.assertIn(b"ENCRYPTED PRIVATE KEY", pem)
        self.assertNotIn(b"BEGIN RSA PRIVATE KEY", pem)
        imported = pk.import_private(pem, "correct horse 1")
        self.assertTrue(imported.has_private())
        self.assertEqual(imported, self.alice)

    def test_private_import_rejects_wrong_or_empty_passphrase(self):
        with self.assertRaises(KeyLoadError):
            pk.import_private(self.encrypted_private_pem, "wrong password")
        with self.assertRaises(KeyLoadError):
            pk.import_private(self.encrypted_private_pem, "")

    def test_private_import_rejects_unencrypted_or_public_key(self):
        unencrypted_pem = self.alice.export_key(format="PEM")
        with self.assertRaises(KeyLoadError):
            pk.import_private(unencrypted_pem, "any password")

        public_pem = pk.export_public(self.alice)
        with self.assertRaises(KeyLoadError):
            pk.import_private(public_pem, "any password")

    def test_private_export_requires_passphrase_and_private_key(self):
        with self.assertRaises(CryptoError):
            pk.export_private(self.alice, "")
        with self.assertRaises(CryptoError):
            pk.export_private(self.alice.publickey(), "passphrase")


if __name__ == "__main__":
    unittest.main()
