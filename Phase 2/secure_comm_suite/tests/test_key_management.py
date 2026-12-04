
import base64
import copy
import unittest

from Crypto.Random import get_random_bytes

from crypto.errors import KeyWrapError
from crypto.public_key import generate_keypair
from crypto.hashing import fingerprint

from key_manager import (
    share_session_key,
    accept_shared_session_key,
    verify_contact_fingerprint,
)


class TestRawanPhase3(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.alice = generate_keypair()
        cls.bob = generate_keypair()
        cls.mallory = generate_keypair()

    def create_envelope(self):
        return share_session_key(
            get_random_bytes(16),
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob",
        )

    def accept_envelope(self, envelope):
        return accept_shared_session_key(
            envelope,
            self.bob,
            self.alice.publickey(),
            fingerprint(self.alice.publickey()),
            "bob",
        )

    # Fingerprint tests

    def test_trusted_fingerprint_matches(self):
        fp = fingerprint(self.alice.publickey())
        self.assertTrue(
            verify_contact_fingerprint(self.alice.publickey(), fp)
        )

    def test_wrong_fingerprint_rejected(self):
        fp = fingerprint(self.alice.publickey())
        self.assertFalse(
            verify_contact_fingerprint(self.mallory.publickey(), fp)
        )

    def test_fingerprint_format(self):
        fp = fingerprint(self.alice.publickey())
        self.assertTrue(
            verify_contact_fingerprint(
                self.alice.publickey(),
                fp.lower(),
            )
        )

    def test_invalid_fingerprint_rejected(self):
        with self.assertRaises(Exception):
            verify_contact_fingerprint(
                self.alice.publickey(),
                "1234",
            )

    # Session-key sharing tests

    def test_session_key_sharing(self):
        session_key = get_random_bytes(16)

        envelope = share_session_key(
            session_key,
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob",
        )

        received_key = accept_shared_session_key(
            envelope,
            self.bob,
            self.alice.publickey(),
            fingerprint(self.alice.publickey()),
            "bob",
        )

        self.assertEqual(session_key, received_key)

    def test_untrusted_sender_rejected(self):
        envelope = self.create_envelope()

        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(
                envelope,
                self.bob,
                self.alice.publickey(),
                fingerprint(self.mallory.publickey()),
                "bob",
            )

    def test_wrong_recipient_rejected(self):
        envelope = self.create_envelope()
        envelope["recipient_id"] = "charlie"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_tampered_envelope_rejected(self):
        envelope = self.create_envelope()
        envelope["recipient_id"] = "mallory"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_wrong_private_key_rejected(self):
        envelope = self.create_envelope()

        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(
                envelope,
                self.mallory,
                self.alice.publickey(),
                fingerprint(self.alice.publickey()),
                "bob",
            )

    def test_invalid_session_key_size(self):
        with self.assertRaises(Exception):
            share_session_key(
                b"short",
                self.bob.publickey(),
                self.alice,
                "alice",
                "bob",
            )

    # Envelope validation tests

    def test_missing_envelope_field_rejected(self):
        envelope = self.create_envelope()
        del envelope["signature"]

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_unexpected_envelope_field_rejected(self):
        envelope = self.create_envelope()
        envelope["extra_field"] = "unexpected"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_unsupported_version_rejected(self):
        envelope = self.create_envelope()
        envelope["version"] = 99

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_boolean_version_rejected(self):
        envelope = self.create_envelope()
        envelope["version"] = True

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_unsupported_wrapping_algorithm_rejected(self):
        envelope = self.create_envelope()
        envelope["algorithm"] = "UNSUPPORTED"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_unsupported_signature_algorithm_rejected(self):
        envelope = self.create_envelope()
        envelope["signature_algorithm"] = "UNSUPPORTED"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_malformed_signature_rejected(self):
        envelope = self.create_envelope()
        envelope["signature"] = "not-valid-base64!"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_malformed_wrapped_key_rejected(self):
        envelope = self.create_envelope()
        envelope["wrapped_session_key"] = "not-valid-base64!"

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_invalid_signature_rejected(self):
        envelope = self.create_envelope()

        signature = bytearray(
            base64.b64decode(envelope["signature"])
        )
        signature[0] ^= 0x01

        envelope["signature"] = base64.b64encode(
            bytes(signature)
        ).decode("ascii")

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_invalid_sender_id_rejected(self):
        envelope = self.create_envelope()
        envelope["sender_id"] = ""

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)

    def test_invalid_recipient_id_rejected(self):
        envelope = self.create_envelope()
        envelope["recipient_id"] = ""

        with self.assertRaises(KeyWrapError):
            self.accept_envelope(envelope)


if __name__ == "__main__":
    unittest.main()
