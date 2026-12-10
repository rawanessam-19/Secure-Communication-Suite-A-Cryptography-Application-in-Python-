"""Tests for contact pinning (trust on first use) in key_manager."""

import json
import os
import shutil
import tempfile
import unittest

from Crypto.PublicKey import RSA

from keys import key_manager as km
from crypto.errors import CryptoError, KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, generate_keypair


class ContactPinningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = generate_keypair()
        cls.bob = generate_keypair()
        cls.mallory = generate_keypair()
        cls.bob_pem = export_public(cls.bob)
        cls.mallory_pem = export_public(cls.mallory)
        cls.bob_fp = fingerprint(cls.bob)
        cls.mallory_fp = fingerprint(cls.mallory)

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.path = os.path.join(self.base, "alice", km.CONTACTS_FILE)

    def check(self, contact, key):
        return km.check_contact("alice", contact, key, self.base)

    def read_file(self):
        with open(self.path, encoding="utf-8") as f:
            return json.load(f)

    # ----- trust on first use -------------------------------------------
    def test_first_use_pins_the_key(self):
        result = self.check("bob", self.bob_pem)
        self.assertEqual(result["status"], km.PIN_NEW)
        self.assertEqual(result["fingerprint"], self.bob_fp)
        self.assertFalse(result["verified_in_person"])

        record = self.read_file()["contacts"]["bob"]
        self.assertEqual(record["fingerprint"], self.bob_fp)
        self.assertTrue(record["first_seen"].endswith("Z"))
        self.assertIs(record["verified_in_person"], False)
        self.assertNotIn("PUBLIC KEY", json.dumps(self.read_file()))

    def test_same_key_matches(self):
        first = self.check("bob", self.bob_pem)
        again = self.check("bob", self.bob_pem.decode())        # str PEM
        self.assertEqual(again["status"], km.PIN_MATCH)
        self.assertEqual(again["first_seen"], first["first_seen"])
        self.assertEqual(self.check("bob", self.bob)["status"], km.PIN_MATCH)

    def test_changed_key_raises_and_keeps_old_pin(self):
        self.check("bob", self.bob_pem)
        with self.assertRaises(km.ContactKeyChangedError) as ctx:
            self.check("bob", self.mallory_pem)
        err = ctx.exception
        self.assertEqual(err.contact, "bob")
        self.assertEqual(err.pinned_fingerprint, self.bob_fp)
        self.assertEqual(err.presented_fingerprint, self.mallory_fp)
        self.assertIn("CHANGED", str(err))
        self.assertIsInstance(err, CryptoError)
        # the attacker's key was not pinned
        self.assertEqual(km.get_contact_fingerprint("alice", "bob", self.base),
                         self.bob_fp)
        with self.assertRaises(km.ContactKeyChangedError):
            self.check("bob", self.mallory_pem)

    def test_pins_are_per_contact_and_per_owner(self):
        self.check("bob", self.bob_pem)
        self.assertEqual(self.check("carol", self.mallory_pem)["status"],
                         km.PIN_NEW)
        # another local user has her own contacts.json
        result = km.check_contact("dave", "bob", self.mallory_pem, self.base)
        self.assertEqual(result["status"], km.PIN_NEW)
        self.assertEqual(set(km.list_contacts("alice", self.base)),
                         {"bob", "carol"})

    def test_pins_survive_reload(self):
        self.check("bob", self.bob_pem)
        # new call reads the file again
        self.assertEqual(self.check("bob", self.bob_pem)["status"],
                         km.PIN_MATCH)

    # ----- explicit pinning ---------------------------------------------
    def test_pin_contact_and_replace(self):
        self.assertEqual(km.pin_contact("alice", "bob", self.bob_pem,
                                        self.base), self.bob_fp)
        with self.assertRaises(km.ContactKeyChangedError):
            km.pin_contact("alice", "bob", self.mallory_pem, self.base)

        km.mark_contact_verified("alice", "bob", self.bob_fp, self.base)
        fp = km.pin_contact("alice", "bob", self.mallory_pem, self.base,
                            replace=True)
        self.assertEqual(fp, self.mallory_fp)
        record = km.list_contacts("alice", self.base)["bob"]
        self.assertFalse(record["verified_in_person"])   # reset on replace

    def test_pin_contact_same_key_can_mark_verified(self):
        km.pin_contact("alice", "bob", self.bob_pem, self.base)
        km.pin_contact("alice", "bob", self.bob_pem, self.base,
                       verified_in_person=True)
        self.assertTrue(km.list_contacts("alice", self.base)["bob"]
                        ["verified_in_person"])
        # pinning again without the flag never downgrades it
        km.pin_contact("alice", "bob", self.bob_pem, self.base)
        self.assertTrue(km.list_contacts("alice", self.base)["bob"]
                        ["verified_in_person"])

    # ----- in-person verification ---------------------------------------
    def test_mark_verified_accepts_any_fingerprint_formatting(self):
        self.check("bob", self.bob_pem)
        compact = self.bob_fp.replace(":", "").lower()
        self.assertTrue(km.mark_contact_verified("alice", "bob", compact,
                                                 self.base))
        self.assertTrue(km.list_contacts("alice", self.base)["bob"]
                        ["verified_in_person"])

    def test_mark_verified_mismatch_changes_nothing(self):
        self.check("bob", self.bob_pem)
        self.assertFalse(km.mark_contact_verified("alice", "bob",
                                                  self.mallory_fp, self.base))
        self.assertFalse(km.list_contacts("alice", self.base)["bob"]
                         ["verified_in_person"])

    def test_mark_verified_errors(self):
        with self.assertRaises(CryptoError):
            km.mark_contact_verified("alice", "bob", self.bob_fp, self.base)
        self.check("bob", self.bob_pem)
        with self.assertRaises(CryptoError):
            km.mark_contact_verified("alice", "bob", "not-hex", self.base)

    # ----- lookup / removal ---------------------------------------------
    def test_get_fingerprint_and_remove(self):
        self.assertIsNone(km.get_contact_fingerprint("alice", "bob", self.base))
        self.check("bob", self.bob_pem)
        self.assertTrue(km.remove_contact("alice", "bob", self.base))
        self.assertFalse(km.remove_contact("alice", "bob", self.base))
        self.assertIsNone(km.get_contact_fingerprint("alice", "bob", self.base))
        # after removal the next key is pinned fresh
        self.assertEqual(self.check("bob", self.mallory_pem)["status"],
                         km.PIN_NEW)

    def test_pinned_fingerprint_feeds_accept_shared_session_key(self):
        km.pin_contact("alice", "bob", self.bob_pem, self.base)
        trusted = km.get_contact_fingerprint("alice", "bob", self.base)
        key = km.new_session_key()
        envelope = km.share_session_key(key, self.alice.publickey(), self.bob,
                                        "bob", "alice")
        received = km.accept_shared_session_key(
            envelope, self.alice, self.bob.publickey(), trusted, "alice")
        self.assertEqual(received, key)

    # ----- bad input ------------------------------------------------------
    def test_invalid_keys_rejected_and_not_pinned(self):
        small = RSA.generate(1024)
        for bad in (b"junk", "", None, 42, self.bob.export_key(),
                    export_public(small), "café"):
            with self.assertRaises(KeyLoadError, msg=repr(bad)[:40]):
                self.check("bob", bad)
        self.assertFalse(os.path.exists(self.path))

    def test_invalid_names_rejected(self):
        for name in ("../evil", "a", "bad name", None, "bob\n"):
            with self.assertRaises(CryptoError, msg=repr(name)):
                self.check(name, self.bob_pem)
        with self.assertRaises(CryptoError):
            km.check_contact("../alice", "bob", self.bob_pem, self.base)

    def test_damaged_file_is_an_error_not_a_fresh_start(self):
        self.check("bob", self.bob_pem)
        bad_contents = [
            "{not json",
            json.dumps([1]),
            json.dumps({"version": 2, "contacts": {}}),
            json.dumps({"version": 1, "contacts": {"../x": {}}}),
            json.dumps({"version": 1, "contacts": {"bob": {
                "fingerprint": "zz", "first_seen": "x",
                "verified_in_person": False}}}),
            json.dumps({"version": 1, "contacts": {"bob": {
                "fingerprint": self.bob_fp, "first_seen": "x",
                "verified_in_person": "yes"}}}),
        ]
        for content in bad_contents:
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(content)
            with self.assertRaises(KeyLoadError, msg=content[:40]):
                self.check("bob", self.mallory_pem)


if __name__ == "__main__":
    unittest.main()
