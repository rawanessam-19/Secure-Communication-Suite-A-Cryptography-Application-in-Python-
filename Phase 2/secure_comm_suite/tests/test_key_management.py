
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

    def test_trusted_fingerprint_matches(self):
        fp = fingerprint(self.alice.publickey())

        self.assertTrue(
            verify_contact_fingerprint(
                self.alice.publickey(), fp
            )
        )

    def test_wrong_fingerprint_rejected(self):
        fp = fingerprint(self.alice.publickey())

        self.assertFalse(
            verify_contact_fingerprint(
                self.mallory.publickey(), fp
            )
        )

    def test_fingerprint_format(self):
        fp = fingerprint(self.alice.publickey())

        self.assertTrue(
            verify_contact_fingerprint(
                self.alice.publickey(),
                fp.lower()
            )
        )

    def test_session_key_sharing(self):
        session_key = get_random_bytes(16)

        envelope = share_session_key(
            session_key,
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob"
        )

        received_key = accept_shared_session_key(
            envelope,
            self.bob,
            self.alice.publickey(),
            fingerprint(self.alice.publickey()),
            "bob"
        )

        self.assertEqual(session_key, received_key)

    def test_untrusted_sender_rejected(self):
        envelope = share_session_key(
            get_random_bytes(16),
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob"
        )

        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(
                envelope,
                self.bob,
                self.alice.publickey(),
                fingerprint(self.mallory.publickey()),
                "bob"
            )

    def test_wrong_recipient_rejected(self):
        envelope = share_session_key(
            get_random_bytes(16),
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob"
        )

        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(
                envelope,
                self.bob,
                self.alice.publickey(),
                fingerprint(self.alice.publickey()),
                "charlie"
            )

    def test_tampered_envelope_rejected(self):
        envelope = share_session_key(
            get_random_bytes(16),
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob"
        )

        envelope["recipient_id"] = "mallory"

        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(
                envelope,
                self.bob,
                self.alice.publickey(),
                fingerprint(self.alice.publickey()),
                "bob"
            )

    def test_wrong_private_key_rejected(self):
        envelope = share_session_key(
            get_random_bytes(16),
            self.bob.publickey(),
            self.alice,
            "alice",
            "bob"
        )

        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(
                envelope,
                self.mallory,
                self.alice.publickey(),
                fingerprint(self.alice.publickey()),
                "bob"
            )

    def test_invalid_session_key_size(self):
        with self.assertRaises(Exception):
            share_session_key(
                b"short",
                self.bob.publickey(),
                self.alice,
                "alice",
                "bob"
            )


if __name__ == "__main__":
    unittest.main()
