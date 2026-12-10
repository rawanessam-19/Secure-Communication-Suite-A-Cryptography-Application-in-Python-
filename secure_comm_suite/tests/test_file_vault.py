
import os
import tempfile
import unittest

from storage.file_vault import (
    encrypt_file,
    decrypt_file,
    VaultError,
)


class FileVaultTests(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.source = os.path.join(
            self.temp.name, "original.txt"
        )

        self.vault = os.path.join(
            self.temp.name, "original.scvault"
        )

        self.output = os.path.join(
            self.temp.name, "restored.txt"
        )

        self.data = b"Secure Communication Suite test data"

        with open(self.source, "wb") as f:
            f.write(self.data)

    def test_encrypt_decrypt_round_trip(self):

        encrypt_file(
            self.source,
            self.vault,
            "StrongPassword123",
        )

        decrypt_file(
            self.vault,
            self.output,
            "StrongPassword123",
        )

        with open(self.output, "rb") as f:
            self.assertEqual(f.read(), self.data)

    def test_wrong_password(self):

        encrypt_file(
            self.source,
            self.vault,
            "StrongPassword123",
        )

        with self.assertRaises(VaultError):
            decrypt_file(
                self.vault,
                self.output,
                "WrongPassword123",
            )

        self.assertFalse(os.path.exists(self.output))

    def test_tampered_file(self):

        encrypt_file(
            self.source,
            self.vault,
            "StrongPassword123",
        )

        with open(self.vault, "rb") as f:
            data = bytearray(f.read())

        data[-1] ^= 1

        with open(self.vault, "wb") as f:
            f.write(data)

        with self.assertRaises(VaultError):
            decrypt_file(
                self.vault,
                self.output,
                "StrongPassword123",
            )

    def test_invalid_vault(self):

        with open(self.vault, "wb") as f:
            f.write(b"invalid data")

        with self.assertRaises(VaultError):
            decrypt_file(
                self.vault,
                self.output,
                "StrongPassword123",
            )


if __name__ == "__main__":
    unittest.main()
