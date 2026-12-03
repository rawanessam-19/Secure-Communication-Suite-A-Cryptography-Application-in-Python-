"""SHA-256 message/file hashing, digest verification and key fingerprints."""

import hashlib
import hmac

from Crypto.PublicKey import RSA

import config
from crypto.errors import CryptoError

CHUNK_SIZE = 64 * 1024


def _to_bytes(data) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise CryptoError("data must be bytes or str")


def sha256(data) -> bytes:
    """Return the raw SHA-256 digest of data."""
    return hashlib.new(config.HASH_NAME, _to_bytes(data)).digest()


def sha256_hex(data) -> str:
    """Return the SHA-256 digest of data as lowercase hex."""
    return hashlib.new(config.HASH_NAME, _to_bytes(data)).hexdigest()


def sha256_file(path) -> str:
    """Hash a file in 64 KiB chunks and return the hex digest."""
    h = hashlib.new(config.HASH_NAME)
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
                h.update(chunk)
    except OSError as exc:
        raise CryptoError("could not read file for hashing") from exc
    return h.hexdigest()


def verify_digest(data, expected_hex) -> bool:
    """Recompute the digest of data and compare in constant time."""
    if not isinstance(expected_hex, str):
        raise CryptoError("expected digest must be a hex string")
    try:
        expected = bytes.fromhex(expected_hex.strip())
    except ValueError:
        return False
    return hmac.compare_digest(sha256(data), expected)


def fingerprint(public_key) -> str:
    """SHA-256 of the DER public key as 16 colon-separated groups of 4 hex chars."""
    if not isinstance(public_key, RSA.RsaKey):
        raise CryptoError("expected an RSA key")
    der = public_key.publickey().export_key(format="DER")
    h = hashlib.new(config.HASH_NAME, der).hexdigest().upper()
    return ":".join(h[i:i + 4] for i in range(0, len(h), 4))

def verify_file_digest(path, expected_hex) -> bool:
    """Hash a file in chunks and compare with the expected hex digest in constant time."""
    if not isinstance(expected_hex, str):
        raise CryptoError("expected digest must be a hex string")
    try:
        expected = bytes.fromhex(expected_hex.strip())
    except ValueError:
        return False
    actual = bytes.fromhex(sha256_file(path))
    return hmac.compare_digest(actual, expected)
