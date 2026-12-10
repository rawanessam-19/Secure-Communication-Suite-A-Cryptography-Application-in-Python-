import unittest

from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import config
from crypto import public_key as pk
from crypto.errors import CryptoError, KeyLoadError, KeyWrapError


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


class KeyWrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bob = pk.generate_keypair()
        cls.eve = pk.generate_keypair()

    def setUp(self):
        self.session_key = get_random_bytes(config.AES_KEY_BYTES)

    def test_wrap_unwrap_round_trip(self):
        wrapped = pk.wrap_session_key(self.session_key, self.bob.publickey())
        self.assertEqual(len(wrapped), 256)  # RSA-2048 modulus size
        self.assertNotIn(self.session_key, wrapped)
        self.assertEqual(pk.unwrap_session_key(wrapped, self.bob), self.session_key)

    def test_all_aes_key_sizes(self):
        for size in (16, 24, 32):
            key = get_random_bytes(size)
            wrapped = pk.wrap_session_key(key, self.bob.publickey())
            self.assertEqual(pk.unwrap_session_key(wrapped, self.bob), key)

    def test_wrapping_is_randomized(self):
        w1 = pk.wrap_session_key(self.session_key, self.bob.publickey())
        w2 = pk.wrap_session_key(self.session_key, self.bob.publickey())
        self.assertNotEqual(w1, w2)
        self.assertEqual(pk.unwrap_session_key(w1, self.bob),
                         pk.unwrap_session_key(w2, self.bob))

    def test_wrap_with_full_keypair_uses_public_part(self):
        wrapped = pk.wrap_session_key(self.session_key, self.bob)
        self.assertEqual(pk.unwrap_session_key(wrapped, self.bob), self.session_key)

    def test_works_with_imported_pem_keys(self):
        # sender only has Bob's exported public key, Bob loads his encrypted private key
        bob_pub = pk.import_public(pk.export_public(self.bob))
        bob_priv = pk.import_private(pk.export_private(self.bob, "bob pass"), "bob pass")
        wrapped = pk.wrap_session_key(self.session_key, bob_pub)
        self.assertEqual(pk.unwrap_session_key(wrapped, bob_priv), self.session_key)

    def test_unwrap_with_wrong_private_key_fails(self):
        wrapped = pk.wrap_session_key(self.session_key, self.bob.publickey())
        with self.assertRaises(KeyWrapError):
            pk.unwrap_session_key(wrapped, self.eve)

    def test_tampered_wrapped_key_fails(self):
        wrapped = bytearray(pk.wrap_session_key(self.session_key, self.bob.publickey()))
        wrapped[100] ^= 0x01
        with self.assertRaises(KeyWrapError):
            pk.unwrap_session_key(bytes(wrapped), self.bob)

    def test_truncated_or_bad_type_wrapped_key_fails(self):
        wrapped = pk.wrap_session_key(self.session_key, self.bob.publickey())
        with self.assertRaises(KeyWrapError):
            pk.unwrap_session_key(wrapped[:-1], self.bob)
        with self.assertRaises(KeyWrapError):
            pk.unwrap_session_key(b"", self.bob)
        with self.assertRaises(KeyWrapError):
            pk.unwrap_session_key("not bytes", self.bob)

    def test_unwrap_requires_private_key(self):
        wrapped = pk.wrap_session_key(self.session_key, self.bob.publickey())
        with self.assertRaises(CryptoError):
            pk.unwrap_session_key(wrapped, self.bob.publickey())
        with self.assertRaises(CryptoError):
            pk.unwrap_session_key(wrapped, object())

    def test_wrap_rejects_invalid_session_key(self):
        for bad in (b"", b"short", get_random_bytes(17), get_random_bytes(64)):
            with self.assertRaises(CryptoError):
                pk.wrap_session_key(bad, self.bob.publickey())
        with self.assertRaises(CryptoError):
            pk.wrap_session_key("0123456789abcdef", self.bob.publickey())

    def test_wrap_rejects_bad_or_weak_recipient_key(self):
        with self.assertRaises(CryptoError):
            pk.wrap_session_key(self.session_key, object())
        weak = RSA.generate(1024).publickey()
        with self.assertRaises(CryptoError):
            pk.wrap_session_key(self.session_key, weak)


class DigitalSignatureTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.alice = pk.generate_keypair()
        cls.bob = pk.generate_keypair()

    def test_sign_and_verify_valid_message(self):
        message = "Transfer $100 to Bob"

        signature = pk.sign_message(message, self.alice)

        self.assertTrue(
            pk.verify_signature(
                message,
                signature,
                self.alice.publickey()
            )
        )

    def test_modified_message_fails(self):
        message = "Transfer $100 to Bob"

        signature = pk.sign_message(message, self.alice)

        modified_message = "Transfer $900 to Bob"

        self.assertFalse(
            pk.verify_signature(
                modified_message,
                signature,
                self.alice.publickey()
            )
        )

    def test_wrong_public_key_fails(self):
        message = "Hello Bob"

        signature = pk.sign_message(message, self.alice)

        self.assertFalse(
            pk.verify_signature(
                message,
                signature,
                self.bob.publickey()
            )
        )

    def test_modified_signature_fails(self):
        message = "Hello Bob"

        signature = bytearray(
            pk.sign_message(message, self.alice)
        )

        signature[0] ^= 1

        self.assertFalse(
            pk.verify_signature(
                message,
                bytes(signature),
                self.alice.publickey()
            )
        )

    def test_public_key_cannot_sign(self):
        with self.assertRaises(CryptoError):
            pk.sign_message(
                "Hello Bob",
                self.alice.publickey()
            )

    def test_invalid_key_type_cannot_sign(self):
        with self.assertRaises(CryptoError):
            pk.sign_message("Hello Bob", object())

    def test_invalid_message_type(self):
        with self.assertRaises(CryptoError):
            pk.sign_message(12345, self.alice)

    def test_invalid_signature_type(self):
        with self.assertRaises(CryptoError):
            pk.verify_signature(
                "Hello Bob",
                "not bytes",
                self.alice.publickey()
            )

    def test_bytes_message(self):
        message = b"Secure communication"

        signature = pk.sign_message(message, self.alice)

        self.assertTrue(
            pk.verify_signature(
                message,
                signature,
                self.alice.publickey()
            )
        )

    def test_signature_length(self):
        message = "Hello Bob"

        signature = pk.sign_message(message, self.alice)

        # RSA-2048 signature must be 256 bytes.
        self.assertEqual(len(signature), 256)

if __name__ == "__main__":
    unittest.main()
