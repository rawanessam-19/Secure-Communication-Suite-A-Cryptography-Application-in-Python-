"""RSA-2048 key-pair generation, PEM import/export and session-key wrapping."""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

import config
from crypto.errors import CryptoError, KeyLoadError, KeyWrapError

# AES accepts 128, 192 or 256-bit keys; we use 128 (config.AES_KEY_BYTES)
SESSION_KEY_SIZES = (16, 24, 32)


def generate_keypair(bits: int = config.RSA_BITS):
    """Generate an RSA key pair with public exponent 65537."""
    if bits < 2048 or bits % 256:
        raise CryptoError("RSA key size must be at least 2048 and a multiple of 256")
    try:
        return RSA.generate(bits, e=config.RSA_PUBLIC_EXPONENT)
    except (ValueError, TypeError) as exc:
        raise CryptoError("RSA key-pair generation failed") from exc


def export_public(key) -> bytes:
    """Export an RSA public key as PEM SubjectPublicKeyInfo.

    A private key object is accepted, but only its public portion is written.
    """
    if not isinstance(key, RSA.RsaKey):
        raise CryptoError("expected an RSA key")
    try:
        return key.publickey().export_key(format="PEM")
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not export public key") from exc


def import_public(pem: bytes):
    """Import an RSA public PEM key and reject private-key material."""
    try:
        key = RSA.import_key(pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise KeyLoadError("invalid public key") from exc
    if key.has_private():
        raise KeyLoadError("expected a public key, got a private key")
    if key.size_in_bits() < config.RSA_BITS:
        raise KeyLoadError("public key is shorter than 2048 bits")
    return key


def export_private(key, passphrase: str) -> bytes:
    """Export an RSA private key as encrypted PKCS#8 PEM.

    PyCryptodome's scryptAndAES128-CBC protection derives an encryption key
    from the passphrase. Unencrypted private-key export is not supported.
    """
    if not isinstance(key, RSA.RsaKey) or not key.has_private():
        raise CryptoError("a private RSA key is required for export")
    if not isinstance(passphrase, str) or not passphrase:
        raise CryptoError("a non-empty passphrase is required to export a private key")
    try:
        return key.export_key(
            format="PEM",
            passphrase=passphrase,
            pkcs=8,
            protection="scryptAndAES128-CBC",
        )
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not export private key") from exc


def import_private(pem: bytes, passphrase: str):
    """Import a passphrase-protected RSA private PEM key."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    if not isinstance(pem, (bytes, bytearray)):
        raise KeyLoadError("invalid private key data")
    if b"ENCRYPTED" not in pem.upper():
        raise KeyLoadError("refusing to load an unencrypted private key")
    if not isinstance(passphrase, str) or not passphrase:
        raise KeyLoadError("a non-empty passphrase is required to import a private key")
    try:
        key = RSA.import_key(bytes(pem), passphrase=passphrase)
    except (ValueError, IndexError, TypeError) as exc:
        raise KeyLoadError("wrong passphrase or corrupted private key") from exc
    if not key.has_private():
        raise KeyLoadError("file does not contain a private key")
    return key


def _oaep(key):
    # OAEP with SHA-256 (and MGF1-SHA256), not the textbook/PKCS#1 v1.5 padding
    return PKCS1_OAEP.new(key, hashAlgo=SHA256)


def wrap_session_key(session_key: bytes, recipient_public_key) -> bytes:
    """Encrypt (wrap) an AES session key with the recipient's RSA public key.

    Uses RSA-OAEP with SHA-256. The output is always the size of the RSA
    modulus (256 bytes for RSA-2048) and is different on every call because
    OAEP padding is randomized.
    """
    if not isinstance(recipient_public_key, RSA.RsaKey):
        raise CryptoError("expected an RSA public key")
    if recipient_public_key.size_in_bits() < config.RSA_BITS:
        raise CryptoError("recipient key is shorter than 2048 bits")
    if not isinstance(session_key, (bytes, bytearray)):
        raise CryptoError("session key must be bytes")
    if len(session_key) not in SESSION_KEY_SIZES:
        raise CryptoError("session key must be 16, 24 or 32 bytes")

    try:
        # only the public part is needed, even if a full key pair is passed
        return _oaep(recipient_public_key.publickey()).encrypt(bytes(session_key))
    except (ValueError, TypeError) as exc:
        raise CryptoError("could not wrap session key") from exc


def unwrap_session_key(wrapped_key: bytes, private_key) -> bytes:
    """Decrypt (unwrap) a session key produced by wrap_session_key.

    Raises KeyWrapError if the data was tampered with, truncated, or was
    wrapped for a different key pair.
    """
    if not isinstance(private_key, RSA.RsaKey) or not private_key.has_private():
        raise CryptoError("a private RSA key is required to unwrap")
    if not isinstance(wrapped_key, (bytes, bytearray)):
        raise KeyWrapError("wrapped key must be bytes")
    if len(wrapped_key) != private_key.size_in_bytes():
        raise KeyWrapError("wrapped key has the wrong length")

    try:
        session_key = _oaep(private_key).decrypt(bytes(wrapped_key))
    except (ValueError, TypeError) as exc:
        # keep the message generic, don't tell the caller why padding failed
        raise KeyWrapError("could not unwrap session key") from exc

    if len(session_key) not in SESSION_KEY_SIZES:
        raise KeyWrapError("unwrapped data is not a valid AES key")
    return session_key
