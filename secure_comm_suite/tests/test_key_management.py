
import base64
import copy
import unittest

from Crypto.Random import get_random_bytes

from crypto.errors import KeyWrapError
from crypto.public_key import generate_keypair
from crypto.hashing import fingerprint

from keys import key_manager as km
from keys.key_manager import (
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


class ReplayProtectionTests(unittest.TestCase):
    """Key-share envelopes carry a signed timestamp and nonce; old or
    repeated envelopes are refused."""

    @classmethod
    def setUpClass(cls):
        cls.alice = generate_keypair()
        cls.bob = generate_keypair()

    def setUp(self):
        self.now = 1_800_000_000.0
        self.guard = km.ReplayGuard()

    def clock(self):
        return self.now

    def share(self, key=None):
        return share_session_key(key or get_random_bytes(16),
                                 self.bob.publickey(), self.alice,
                                 "alice", "bob", clock=self.clock)

    def accept(self, envelope, guard=None):
        return accept_shared_session_key(
            envelope, self.bob, self.alice.publickey(),
            fingerprint(self.alice.publickey()), "bob",
            replay_guard=guard or self.guard, clock=self.clock)

    def assertRefused(self, envelope, text):
        with self.assertRaises(KeyWrapError) as ctx:
            self.accept(envelope)
        self.assertIn(text, str(ctx.exception))

    def test_envelope_has_timestamp_and_nonce(self):
        envelope = self.share()
        self.assertEqual(envelope["version"], km.ENVELOPE_VERSION)
        self.assertEqual(envelope["timestamp"], int(self.now))
        self.assertEqual(len(base64.b64decode(envelope["nonce"])),
                         km.ENVELOPE_NONCE_SIZE)
        self.assertNotEqual(envelope["nonce"], self.share()["nonce"])

    def test_same_envelope_accepted_only_once(self):
        key = get_random_bytes(16)
        envelope = self.share(key)
        self.assertEqual(self.accept(envelope), key)
        self.assertRefused(copy.deepcopy(envelope), "Replayed")
        self.assertEqual(len(self.guard), 1)

    def test_old_key_replayed_after_rotation_refused(self):
        old = self.share()
        self.accept(old)
        self.now += 30
        self.accept(self.share())            # rotation: new key v2
        self.assertRefused(old, "Replayed")  # attacker resends v1

    def test_expired_envelope_refused(self):
        envelope = self.share()
        self.now += km.MAX_ENVELOPE_AGE
        self.accept(copy.deepcopy(envelope),
                    guard=km.ReplayGuard())   # exactly at the limit: ok
        self.now += 1
        self.assertRefused(envelope, "expired")

    def test_future_envelope_refused(self):
        envelope = self.share()
        self.now -= km.MAX_CLOCK_SKEW + 1
        self.assertRefused(envelope, "future")

    def test_small_clock_difference_allowed(self):
        envelope = self.share()
        self.now -= km.MAX_CLOCK_SKEW
        self.accept(envelope)

    def test_changed_timestamp_or_nonce_breaks_signature(self):
        envelope = self.share()
        envelope["timestamp"] += 1
        self.assertRefused(envelope, "signature")
        envelope = self.share()
        envelope["nonce"] = base64.b64encode(
            get_random_bytes(km.ENVELOPE_NONCE_SIZE)).decode("ascii")
        self.assertRefused(envelope, "signature")

    def test_malformed_timestamp_or_nonce_refused(self):
        for field, value in (("timestamp", "now"), ("timestamp", True),
                             ("timestamp", 1.5), ("timestamp", None),
                             ("nonce", "not base64!"), ("nonce", ""),
                             ("nonce", base64.b64encode(b"short").decode())):
            envelope = self.share()
            envelope[field] = value
            with self.assertRaises(KeyWrapError, msg=f"{field}={value!r}"):
                self.accept(envelope)

    def test_version_1_envelopes_refused(self):
        envelope = self.share()
        envelope["version"] = 1
        self.assertRefused(envelope, "version")

    def test_rejected_envelopes_are_not_remembered(self):
        envelope = self.share()
        envelope["signature"] = base64.b64encode(b"x" * 256).decode()
        with self.assertRaises(KeyWrapError):
            self.accept(envelope)
        self.assertEqual(len(self.guard), 0)

    def test_guard_forgets_entries_older_than_window(self):
        self.accept(self.share())
        self.now += km.MAX_ENVELOPE_AGE + km.MAX_CLOCK_SKEW + 1
        self.accept(self.share())
        self.assertEqual(len(self.guard), 1)

    def test_replay_protection_on_by_default(self):
        envelope = share_session_key(get_random_bytes(16),
                                     self.bob.publickey(), self.alice,
                                     "alice", "bob")
        args = (self.bob, self.alice.publickey(),
                fingerprint(self.alice.publickey()), "bob")
        accept_shared_session_key(envelope, *args)
        with self.assertRaises(KeyWrapError):
            accept_shared_session_key(envelope, *args)


if __name__ == "__main__":
    unittest.main()
