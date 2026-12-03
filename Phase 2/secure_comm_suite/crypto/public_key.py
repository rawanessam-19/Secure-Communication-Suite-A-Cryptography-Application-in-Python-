
"""RSA-2048 key-pair generation, PEM import/export,
RSA-PSS digital signatures and RSA-OAEP session-key wrapping.
"""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

import config
from crypto.errors import CryptoError, KeyLoadError, KeyWrapError


# Valid AES session-key sizes in bytes
SESSION_KEY_SIZES = (16, 24, 32)


# ============================================================
# Helper function
# ============================================================

def _to_bytes(data) -> bytes:
    """Convert a string or bytes-like object into bytes."""
    if isinstance(data, str):
        return data.encode("utf-8")

    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)

    raise CryptoError("data must be bytes or str")


# ============================================================
# RSA KEY GENERATION
# ============================================================

def generate_keypair(bits: int = config.RSA_BITS):
    """Generate an RSA key pair with public exponent 65537."""

    if bits < 2048 or bits % 256:
        raise CryptoError(
            "RSA key size must be at least 2048 and a multiple of 256"
        )

    try:
        return RSA.generate(bits, e=config.RSA_PUBLIC_EXPONENT)

    except (ValueError, TypeError) as exc:
        raise CryptoError("RSA key-pair generation failed") from exc


# ============================================================
# PUBLIC KEY EXPORT / IMPORT
# ============================================================

def export_public(key) -> bytes:
    """Export an RSA public key as PEM SubjectPublicKeyInfo."""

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


# ============================================================
# PRIVATE KEY EXPORT / IMPORT
# ============================================================

def export_private(key, passphrase: str) -> bytes:
    """Export an RSA private key as encrypted PKCS#8 PEM."""

    if not isinstance(key, RSA.RsaKey) or not key.has_private():
        raise CryptoError("a private RSA key is required for export")

    if not isinstance(passphrase, str) or not passphrase:
        raise CryptoError(
            "a non-empty passphrase is required to export a private key"
        )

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
        raise KeyLoadError(
            "a non-empty passphrase is required to import a private key"
        )

    try:
        key = RSA.import_key(bytes(pem), passphrase=passphrase)

    except (ValueError, IndexError, TypeError) as exc:
        raise KeyLoadError(
            "wrong passphrase or corrupted private key"
        ) from exc

    if not key.has_private():
        raise KeyLoadError("file does not contain a private key")

    return key


# ============================================================
# RSA DIGITAL SIGNATURES (RAWAN'S IMPLEMENTATION)
# ============================================================

def sign_message(message, private_key) -> bytes:
    """
    Sign a message using RSA-PSS with SHA-256.

    Args:
        message: Message as str or bytes.
        private_key: Sender's RSA private key.

    Returns:
        Digital signature as bytes.

    Raises:
        CryptoError: If the key or message is invalid.
    """

    # A private key is mandatory for signing.
    if not isinstance(private_key, RSA.RsaKey):
        raise CryptoError("expected an RSA private key")

    if not private_key.has_private():
        raise CryptoError("a private RSA key is required for signing")

    if private_key.size_in_bits() < config.RSA_BITS:
        raise CryptoError("RSA key must be at least 2048 bits")

    message_bytes = _to_bytes(message)

    try:
        # Calculate SHA-256 hash of the message.
        message_hash = SHA256.new(message_bytes)

        # Create RSA-PSS signer.
        signer = pss.new(
            private_key,
            salt_bytes=SHA256.digest_size
        )

        # Generate the digital signature.
        signature = signer.sign(message_hash)

        return signature

    except (ValueError, TypeError) as exc:
        raise CryptoError("could not sign message") from exc


def verify_signature(message, signature, public_key) -> bool:
    """
    Verify an RSA-PSS digital signature using SHA-256.

    Args:
        message: Original message as str or bytes.
        signature: Digital signature generated by sign_message().
        public_key: Sender's RSA public key.

    Returns:
        True if the signature is valid.
        False if the signature or message has been modified.

    Raises:
        CryptoError: If the key, message or signature type is invalid.
    """

    if not isinstance(public_key, RSA.RsaKey):
        raise CryptoError("expected an RSA public key")

    if public_key.size_in_bits() < config.RSA_BITS:
        raise CryptoError("RSA key must be at least 2048 bits")

    message_bytes = _to_bytes(message)

    if not isinstance(signature, (bytes, bytearray)):
        raise CryptoError("signature must be bytes")

    try:
        # Calculate SHA-256 hash of the received message.
        message_hash = SHA256.new(message_bytes)

        # Create RSA-PSS verifier using the sender's public key.
        verifier = pss.new(
            public_key.publickey(),
            salt_bytes=SHA256.digest_size
        )

        # Verify the signature.
        verifier.verify(message_hash, bytes(signature))

        return True

    except (ValueError, TypeError):
        # Invalid signature, modified message or wrong public key.
        return False


# ============================================================
# RSA-OAEP SESSION KEY WRAPPING (AHMED'S IMPLEMENTATION)
# ============================================================

def _oaep(key):
    """Create RSA-OAEP using SHA-256."""
    return PKCS1_OAEP.new(key, hashAlgo=SHA256)


def wrap_session_key(session_key: bytes, recipient_public_key) -> bytes:
    """Encrypt an AES session key using the recipient's RSA public key."""

    if not isinstance(recipient_public_key, RSA.RsaKey):
        raise CryptoError("expected an RSA public key")

    if recipient_public_key.size_in_bits() < config.RSA_BITS:
        raise CryptoError("recipient key is shorter than 2048 bits")

    if not isinstance(session_key, (bytes, bytearray)):
        raise CryptoError("session key must be bytes")

    if len(session_key) not in SESSION_KEY_SIZES:
        raise CryptoError("session key must be 16, 24 or 32 bytes")

    try:
        return _oaep(
            recipient_public_key.publickey()
        ).encrypt(bytes(session_key))

    except (ValueError, TypeError) as exc:
        raise CryptoError("could not wrap session key") from exc


def unwrap_session_key(wrapped_key: bytes, private_key) -> bytes:
    """Decrypt an RSA-OAEP wrapped AES session key."""

    if not isinstance(private_key, RSA.RsaKey) or not private_key.has_private():
        raise CryptoError("a private RSA key is required to unwrap")

    if not isinstance(wrapped_key, (bytes, bytearray)):
        raise KeyWrapError("wrapped key must be bytes")

    if len(wrapped_key) != private_key.size_in_bytes():
        raise KeyWrapError("wrapped key has the wrong length")

    try:
        session_key = _oaep(private_key).decrypt(bytes(wrapped_key))

    except (ValueError, TypeError) as exc:
        raise KeyWrapError("could not unwrap session key") from exc

    if len(session_key) not in SESSION_KEY_SIZES:
        raise KeyWrapError("unwrapped data is not a valid AES key")

    return session_key
