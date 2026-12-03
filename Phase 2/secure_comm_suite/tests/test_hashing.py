import os
import re
import tempfile
import unittest

from crypto import hashing as h
from crypto import public_key as pk
from crypto.errors import CryptoError

ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class HashingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = pk.generate_keypair()
        cls.bob = pk.generate_keypair()

    def _temp_file(self, data: bytes) -> str:
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        self.addCleanup(os.remove, path)
        return path

    def test_known_test_vectors(self):
        self.assertEqual(h.sha256_hex(b"abc"), ABC_DIGEST)
        self.assertEqual(h.sha256_hex(b""), EMPTY_DIGEST)

    def test_raw_digest_matches_hex(self):
        raw = h.sha256(b"abc")
        self.assertEqual(len(raw), 32)
        self.assertEqual(raw.hex(), ABC_DIGEST)

    def test_str_input_is_utf8_encoded(self):
        self.assertEqual(h.sha256_hex("abc"), ABC_DIGEST)

    def test_invalid_data_type_raises(self):
        with self.assertRaises(CryptoError):
            h.sha256(12345)

    def test_file_hash_matches_in_memory_hash(self):
        data = os.urandom(200_000)  # larger than one 64 KiB chunk
        path = self._temp_file(data)
        self.assertEqual(h.sha256_file(path), h.sha256_hex(data))

    def test_empty_file(self):
        self.assertEqual(h.sha256_file(self._temp_file(b"")), EMPTY_DIGEST)

    def test_missing_file_raises(self):
        with self.assertRaises(CryptoError):
            h.sha256_file("this_file_does_not_exist.bin")

    def test_verify_digest_accepts_correct_digest(self):
        self.assertTrue(h.verify_digest(b"abc", ABC_DIGEST))
        self.assertTrue(h.verify_digest(b"abc", ABC_DIGEST.upper()))
        self.assertTrue(h.verify_digest(b"abc", "  " + ABC_DIGEST + "\n"))

    def test_verify_digest_detects_modification(self):
        self.assertFalse(h.verify_digest(b"abd", ABC_DIGEST))
        self.assertFalse(h.verify_digest(b"abc", EMPTY_DIGEST))
        self.assertFalse(h.verify_digest(b"abc", "not hex"))
        self.assertFalse(h.verify_digest(b"abc", ABC_DIGEST[:-2]))

    def test_verify_digest_rejects_non_string_expected(self):
        with self.assertRaises(CryptoError):
            h.verify_digest(b"abc", None)

    def test_fingerprint_format(self):
        fp = h.fingerprint(self.alice.publickey())
        self.assertRegex(fp, r"^([0-9A-F]{4}:){15}[0-9A-F]{4}$")

    def test_fingerprint_same_for_private_and_public_key(self):
        self.assertEqual(h.fingerprint(self.alice), h.fingerprint(self.alice.publickey()))

    def test_fingerprint_differs_between_keys(self):
        self.assertNotEqual(h.fingerprint(self.alice), h.fingerprint(self.bob))

    def test_fingerprint_rejects_non_key(self):
        with self.assertRaises(CryptoError):
            h.fingerprint(object())

    def test_verify_file_digest_match_and_modified(self):
        data = os.urandom(100_000)
        path = self._temp_file(data)
        self.assertTrue(h.verify_file_digest(path, h.sha256_hex(data)))
        modified = bytes([data[0] ^ 1]) + data[1:]
        self.assertFalse(h.verify_file_digest(path, h.sha256_hex(modified)))
        self.assertFalse(h.verify_file_digest(path, "not hex"))

    def test_verify_file_digest_missing_file_raises(self):
        with self.assertRaises(CryptoError):
            h.verify_file_digest("this_file_does_not_exist.bin", EMPTY_DIGEST)


if __name__ == "__main__":
    unittest.main()
