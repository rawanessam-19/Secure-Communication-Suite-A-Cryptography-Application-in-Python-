"""RSA-2048 key-pair generation and PEM import/export."""

from Crypto.PublicKey import RSA

import config
from crypto.errors import CryptoError, KeyLoadError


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
