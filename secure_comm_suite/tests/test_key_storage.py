"""Tests for Ahmed's Phase 3 part: key storage, loading and private-key protection."""

import os
import shutil
import stat
import tempfile
import unittest

from Crypto.PublicKey import RSA

from keys import key_manager as km
from crypto.errors import CryptoError, KeyLoadError
from crypto.public_key import (
    generate_keypair,
    import_public,
    unwrap_session_key,
    wrap_session_key,
)

PASSWORD = "Alice#Pass2026"


class KeyStorageTests(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)

    def _path(self, username, name):
        return os.path.join(self.base, username, name)

    # ----- create / load -------------------------------------------------
    def test_create_identity_writes_both_files(self):
        public_pem = km.create_identity("alice", PASSWORD, self.base)
        self.assertTrue(public_pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
        self.assertTrue(os.path.isfile(self._path("alice", km.PRIVATE_KEY_FILE)))
        self.assertTrue(os.path.isfile(self._path("alice", km.PUBLIC_KEY_FILE)))
        self.assertTrue(km.identity_exists("alice", self.base))
        self.assertFalse(km.identity_exists("bob", self.base))

    def test_private_key_file_is_encrypted(self):
        km.create_identity("alice", PASSWORD, self.base)
        with open(self._path("alice", km.PRIVATE_KEY_FILE), "rb") as f:
            data = f.read()
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", data)
        self.assertNotIn(b"BEGIN RSA PRIVATE KEY", data)
        self.assertNotIn(PASSWORD.encode(), data)

    def test_load_identity_round_trip(self):
        public_pem = km.create_identity("alice", PASSWORD, self.base)
        key = km.load_identity("alice", PASSWORD, self.base)
        self.assertTrue(key.has_private())
        self.assertEqual(key.size_in_bits(), 2048)
        self.assertEqual(key.publickey(), import_public(public_pem))
        self.assertEqual(km.load_public_key("alice", self.base), key.publickey())

    def test_loaded_key_works_for_session_keys(self):
        km.create_identity("bob", PASSWORD, self.base)
        bob_public = km.load_public_key("bob", self.base)
        wrapped = wrap_session_key(b"k" * 16, bob_public)
        bob_private = km.load_identity("bob", PASSWORD, self.base)
        self.assertEqual(unwrap_session_key(wrapped, bob_private), b"k" * 16)

    # ----- private-key protection ----------------------------------------
    def test_wrong_or_empty_password_rejected(self):
        km.create_identity("alice", PASSWORD, self.base)
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", "wrong password", self.base)
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", "", self.base)

    def test_create_requires_password(self):
        with self.assertRaises(CryptoError):
            km.create_identity("alice", "", self.base)
        self.assertFalse(km.identity_exists("alice", self.base))

    def test_unencrypted_private_key_file_rejected(self):
        km.create_identity("alice", PASSWORD, self.base)
        plain = RSA.generate(2048).export_key(format="PEM")
        with open(self._path("alice", km.PRIVATE_KEY_FILE), "wb") as f:
            f.write(plain)
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", PASSWORD, self.base)

    def test_corrupted_private_key_file_rejected(self):
        km.create_identity("alice", PASSWORD, self.base)
        path = self._path("alice", km.PRIVATE_KEY_FILE)
        with open(path, "rb") as f:
            data = bytearray(f.read())
        data[len(data) // 2] ^= 0x01
        with open(path, "wb") as f:
            f.write(data)
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", PASSWORD, self.base)

    def test_swapped_public_key_detected(self):
        km.create_identity("alice", PASSWORD, self.base)
        km.save_public_key(generate_keypair(), self._path("alice", km.PUBLIC_KEY_FILE))
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", PASSWORD, self.base)

    def test_missing_empty_or_huge_files_rejected(self):
        with self.assertRaises(KeyLoadError):
            km.load_identity("nobody", PASSWORD, self.base)
        km.create_identity("alice", PASSWORD, self.base)
        path = self._path("alice", km.PRIVATE_KEY_FILE)
        open(path, "wb").close()
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", PASSWORD, self.base)
        with open(path, "wb") as f:
            f.write(b"A" * (km.MAX_KEY_FILE_SIZE + 1))
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", PASSWORD, self.base)

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_private_key_is_owner_only(self):
        km.create_identity("alice", PASSWORD, self.base)
        mode = stat.S_IMODE(os.stat(self._path("alice", km.PRIVATE_KEY_FILE)).st_mode)
        self.assertEqual(mode, 0o600)

    # ----- overwrite / password change -----------------------------------
    def test_existing_identity_not_overwritten(self):
        km.create_identity("alice", PASSWORD, self.base)
        first = km.load_public_key("alice", self.base)
        with self.assertRaises(CryptoError):
            km.create_identity("alice", "other password", self.base)
        self.assertEqual(km.load_public_key("alice", self.base), first)
        km.load_identity("alice", PASSWORD, self.base)   # old password still works

    def test_overwrite_flag_creates_new_key(self):
        km.create_identity("alice", PASSWORD, self.base)
        first = km.load_public_key("alice", self.base)
        km.create_identity("alice", "New#Pass2026", self.base, overwrite=True)
        self.assertNotEqual(km.load_public_key("alice", self.base), first)

    def test_change_password(self):
        km.create_identity("alice", PASSWORD, self.base)
        before = km.load_public_key("alice", self.base)
        km.change_identity_password("alice", PASSWORD, "New#Pass2026", self.base)
        with self.assertRaises(KeyLoadError):
            km.load_identity("alice", PASSWORD, self.base)
        key = km.load_identity("alice", "New#Pass2026", self.base)
        self.assertEqual(key.publickey(), before)   # same key pair, fingerprint unchanged

    def test_change_password_needs_old_password(self):
        km.create_identity("alice", PASSWORD, self.base)
        with self.assertRaises(KeyLoadError):
            km.change_identity_password("alice", "wrong", "New#Pass2026", self.base)
        km.load_identity("alice", PASSWORD, self.base)

    # ----- usernames and generic key files -------------------------------
    def test_invalid_usernames_rejected(self):
        for bad in ("../bob", "al", "a" * 21, "bob/x", "bob\\x", "", None, "bo b"):
            with self.assertRaises(CryptoError):
                km.create_identity(bad, PASSWORD, self.base)
        self.assertEqual(os.listdir(self.base), [])

    def test_server_key_save_and_load(self):
        server = generate_keypair()
        path = os.path.join(self.base, "server_data", "server_key.pem")
        km.save_private_key(server, path, "server passphrase")
        self.assertEqual(km.load_private_key(path, "server passphrase"), server)
        with self.assertRaises(CryptoError):
            km.save_private_key(server, path, "server passphrase")   # no silent overwrite
        with self.assertRaises(KeyLoadError):
            km.load_private_key(path, "wrong")

    def test_no_temp_files_left_behind(self):
        km.create_identity("alice", PASSWORD, self.base)
        files = os.listdir(os.path.join(self.base, "alice"))
        self.assertEqual(sorted(files), [km.PRIVATE_KEY_FILE, km.PUBLIC_KEY_FILE])


if __name__ == "__main__":
    unittest.main()
