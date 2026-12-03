
import unittest

from crypto import public_key as pk


class DigitalSignatureEdgeCaseTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.alice = pk.generate_keypair()
        cls.bob = pk.generate_keypair()

    def test_same_message_twice_produces_different_valid_signatures(self):
        message = "Same message"

        sig1 = pk.sign_message(message, self.alice)
        sig2 = pk.sign_message(message, self.alice)

        self.assertNotEqual(sig1, sig2)

        self.assertTrue(
            pk.verify_signature(message, sig1, self.alice.publickey())
        )

        self.assertTrue(
            pk.verify_signature(message, sig2, self.alice.publickey())
        )

    def test_empty_message_can_be_signed_and_verified(self):
        message = ""

        signature = pk.sign_message(message, self.alice)

        self.assertTrue(
            pk.verify_signature(message, signature, self.alice.publickey())
        )

    def test_unicode_message_can_be_signed_and_verified(self):
        message = "مرحبا 🔐 — Secure communication"

        signature = pk.sign_message(message, self.alice)

        self.assertTrue(
            pk.verify_signature(message, signature, self.alice.publickey())
        )

    def test_truncated_signature_is_rejected(self):
        message = "Truncated signature test"

        signature = pk.sign_message(message, self.alice)

        self.assertFalse(
            pk.verify_signature(
                message, signature[:-1], self.alice.publickey()
            )
        )

    def test_signature_with_extra_byte_is_rejected(self):
        message = "Extra byte test"

        signature = pk.sign_message(message, self.alice)

        self.assertFalse(
            pk.verify_signature(
                message, signature + b"\x00", self.alice.publickey()
            )
        )

    def test_sign_and_verify_with_imported_pem_keys(self):
        message = "PEM import/export signature test"

        private_pem = pk.export_private(
            self.alice, "edge-test-passphrase"
        )

        public_pem = pk.export_public(self.alice)

        imported_private = pk.import_private(
            private_pem, "edge-test-passphrase"
        )

        imported_public = pk.import_public(public_pem)

        signature = pk.sign_message(message, imported_private)

        self.assertTrue(
            pk.verify_signature(message, signature, imported_public)
        )

    def test_empty_or_random_signature_bytes_are_rejected(self):
        message = "Signature rejection test"

        self.assertFalse(
            pk.verify_signature(
                message, b"", self.alice.publickey()
            )
        )

        self.assertFalse(
            pk.verify_signature(
                message, bytes(256), self.alice.publickey()
            )
        )


if __name__ == "__main__":
    unittest.main()
