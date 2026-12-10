"""Tests for the server key pair (server_data/server_key.pem) in key_manager."""

import os
import shutil
import tempfile
import threading
import unittest

from Crypto.PublicKey import RSA

from keys import key_manager as km
from crypto.errors import CryptoError, KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import (
    export_private,
    unwrap_session_key,
    wrap_session_key,
)

PASSPHRASE = "Server#Pass2026"


class ServerKeyTests(unittest.TestCase):
    def setUp(self):
        self.base = os.path.join(tempfile.mkdtemp(), "server_data")
        self.addCleanup(shutil.rmtree, os.path.dirname(self.base),
                        ignore_errors=True)
        self.path = os.path.join(self.base, km.SERVER_KEY_FILE)

    def test_first_start_creates_encrypted_key(self):
        self.assertFalse(km.server_key_exists(self.base))
        key, created = km.load_or_create_server_key(PASSPHRASE, self.base)
        self.assertTrue(created)
        self.assertTrue(key.has_private())
        self.assertEqual(key.size_in_bits(), 2048)
        self.assertTrue(km.server_key_exists(self.base))

        with open(self.path, "rb") as f:
            pem = f.read()
        self.assertIn(b"ENCRYPTED PRIVATE KEY", pem)
        self.assertNotIn(b"BEGIN RSA PRIVATE KEY", pem)

    def test_later_starts_load_the_same_key(self):
        key, _ = km.load_or_create_server_key(PASSPHRASE, self.base)
        again, created = km.load_or_create_server_key(PASSPHRASE, self.base)
        self.assertFalse(created)
        self.assertEqual(fingerprint(again), fingerprint(key))
        self.assertEqual(again, key)

    def test_loaded_key_unwraps_channel_key(self):
        key, _ = km.load_or_create_server_key(PASSPHRASE, self.base)
        k_ch = km.new_session_key()
        wrapped = wrap_session_key(k_ch, key.publickey())   # client side
        loaded = km.load_server_key(PASSPHRASE, self.base)  # after restart
        self.assertEqual(unwrap_session_key(wrapped, loaded), k_ch)

    def test_wrong_passphrase_never_replaces_key(self):
        key, _ = km.load_or_create_server_key(PASSPHRASE, self.base)
        with open(self.path, "rb") as f:
            before = f.read()
        with self.assertRaises(KeyLoadError):
            km.load_or_create_server_key("Wrong#Pass2026", self.base)
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(km.load_server_key(PASSPHRASE, self.base), key)

    def test_damaged_file_is_an_error(self):
        km.create_server_key(PASSPHRASE, self.base)
        for content in (b"", b"garbage", b"x" * (km.MAX_KEY_FILE_SIZE + 1)):
            with open(self.path, "wb") as f:
                f.write(content)
            with self.assertRaises(KeyLoadError):
                km.load_or_create_server_key(PASSPHRASE, self.base)

    def test_missing_file_on_load(self):
        with self.assertRaises(KeyLoadError):
            km.load_server_key(PASSPHRASE, self.base)

    def test_create_refuses_to_overwrite(self):
        key = km.create_server_key(PASSPHRASE, self.base)
        with self.assertRaises(CryptoError):
            km.create_server_key(PASSPHRASE, self.base)
        self.assertEqual(km.load_server_key(PASSPHRASE, self.base), key)

        new = km.create_server_key(PASSPHRASE, self.base, overwrite=True)
        self.assertNotEqual(fingerprint(new), fingerprint(key))
        self.assertEqual(km.load_server_key(PASSPHRASE, self.base), new)

    def test_weak_passphrase_rejected(self):
        for bad in ("", "short", None, 12345678):
            with self.assertRaises(CryptoError, msg=repr(bad)):
                km.create_server_key(bad, self.base)
        self.assertFalse(km.server_key_exists(self.base))

    def test_short_key_on_disk_rejected(self):
        os.makedirs(self.base)
        small = RSA.generate(1024)
        with open(self.path, "wb") as f:
            f.write(export_private(small, PASSPHRASE))
        with self.assertRaises(KeyLoadError):
            km.load_server_key(PASSPHRASE, self.base)

    def test_concurrent_first_start_creates_one_key(self):
        results = []

        def start():
            results.append(km.load_or_create_server_key(PASSPHRASE,
                                                        self.base))

        threads = [threading.Thread(target=start) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(created for _, created in results), 1)
        self.assertEqual(len({fingerprint(k) for k, _ in results}), 1)


if __name__ == "__main__":
    unittest.main()
