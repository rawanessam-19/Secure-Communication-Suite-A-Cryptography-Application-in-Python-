"""Tests for PBKDF2-HMAC-SHA256 password hashing and salts."""

import base64
import hashlib
import json
import unittest

import authentication as auth
import config
from crypto.errors import CryptoError

PASSWORD = "Alice#Pass2026"


class PasswordHashingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = auth.create_password_record(PASSWORD)

    # ---- known PBKDF2-HMAC-SHA256 test vectors --------------------------
    def test_known_test_vectors(self):
        self.assertEqual(
            auth.hash_password("password", b"salt", 1).hex(),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        self.assertEqual(
            auth.hash_password("password", b"salt", 4096).hex(),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")

    def test_default_uses_600000_iterations_and_32_bytes(self):
        salt = auth.generate_salt()
        expected = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, 600_000, 32)
        self.assertEqual(auth.hash_password(PASSWORD, salt), expected)

    # ---- salt generation ------------------------------------------------
    def test_salt_is_16_random_bytes(self):
        a, b = auth.generate_salt(), auth.generate_salt()
        self.assertEqual(len(a), 16)
        self.assertNotEqual(a, b)

    def test_salt_rejects_short_size(self):
        with self.assertRaises(CryptoError):
            auth.generate_salt(8)

    # ---- stored record --------------------------------------------------
    def test_record_format(self):
        r = self.record
        self.assertEqual(set(r), {"salt", "password_hash", "iterations"})
        self.assertEqual(r["iterations"], config.PBKDF2_ITERATIONS)
        self.assertEqual(len(base64.b64decode(r["salt"])), 16)
        self.assertEqual(len(base64.b64decode(r["password_hash"])), 32)

    def test_record_never_contains_plaintext_password(self):
        self.assertNotIn(PASSWORD, json.dumps(self.record))

    def test_same_password_gives_different_salt_and_hash(self):
        other = auth.create_password_record(PASSWORD)
        self.assertNotEqual(other["salt"], self.record["salt"])
        self.assertNotEqual(other["password_hash"], self.record["password_hash"])

    # ---- verification ---------------------------------------------------
    def test_correct_password_verifies(self):
        self.assertTrue(auth.verify_password(PASSWORD, self.record))

    def test_wrong_password_fails(self):
        self.assertFalse(auth.verify_password("Alice#Pass2027", self.record))
        self.assertFalse(auth.verify_password("alice#pass2026", self.record))
        self.assertFalse(auth.verify_password("", self.record))

    def test_tampered_hash_fails(self):
        raw = bytearray(base64.b64decode(self.record["password_hash"]))
        raw[0] ^= 1
        tampered = dict(self.record, password_hash=base64.b64encode(raw).decode())
        self.assertFalse(auth.verify_password(PASSWORD, tampered))

    def test_malformed_or_weakened_record_raises(self):
        bad_records = [
            "not a dict",
            {k: v for k, v in self.record.items() if k != "salt"},
            dict(self.record, salt="!!not base64!!"),
            dict(self.record, salt=base64.b64encode(b"short").decode()),
            dict(self.record, iterations=1000),
        ]
        for bad in bad_records:
            with self.assertRaises(CryptoError):
                auth.verify_password(PASSWORD, bad)

    # ---- input validation -----------------------------------------------
    def test_hash_password_rejects_invalid_input(self):
        salt = auth.generate_salt()
        for args in [("", salt), (None, salt), (PASSWORD, b""),
                     (PASSWORD, "salt"), ("x" * 2000, salt)]:
            with self.assertRaises(CryptoError):
                auth.hash_password(*args)
        with self.assertRaises(CryptoError):
            auth.hash_password(PASSWORD, salt, 0)


if __name__ == "__main__":
    unittest.main()
