from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

import config
from crypto.errors import CryptoError, KeyLoadError, KeyWrapError


SESSION_KEY_SIZES = (16, 24, 32)


def _to_bytes(data) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")

    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)

    raise CryptoError("data must be bytes or str")


def generate_keypair(bits: int = config.RSA_BITS):

    if bits < 2048 or bits % 256:
        raise CryptoError(
            "RSA key size must be at least 2048 and a multiple of 256"
        )

    try:
        return RSA.generate(bits, e=config.RSA_PUBLIC_EXPONENT)

    except (ValueError, TypeError) as exc:
        raise CryptoError("RSA key-pair generation failed") from exc


def export_public(key) -> bytes:

    if not isinstance(key, RSA.RsaKey):
        raise CryptoError("expected an RSA key")

    try:
        return key.publickey().export_key(format="PEM")

    except (ValueError, TypeError) as exc:
        raise CryptoError("could not export public key") from exc


def import_public(pem: bytes):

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


def sign_message(message, private_key) -> bytes:

    if not isinstance(private_key, RSA.RsaKey):
        raise CryptoError("expected an RSA private key")

    if not private_key.has_private():
        raise CryptoError("a private RSA key is required for signing")

    if private_key.size_in_bits() < config.RSA_BITS:
        raise CryptoError("RSA key must be at least 2048 bits")

    message_bytes = _to_bytes(message)

    try:
        message_hash = SHA256.new(message_bytes)

        signer = pss.new(
            private_key,
            salt_bytes=SHA256.digest_size
        )

        signature = signer.sign(message_hash)

        return signature

    except (ValueError, TypeError) as exc:
        raise CryptoError("could not sign message") from exc


def verify_signature(message, signature, public_key) -> bool:

    if not isinstance(public_key, RSA.RsaKey):
        raise CryptoError("expected an RSA public key")

    if public_key.size_in_bits() < config.RSA_BITS:
        raise CryptoError("RSA key must be at least 2048 bits")

    message_bytes = _to_bytes(message)

    if not isinstance(signature, (bytes, bytearray)):
        raise CryptoError("signature must be bytes")

    try:
        message_hash = SHA256.new(message_bytes)

        verifier = pss.new(
            public_key.publickey(),
            salt_bytes=SHA256.digest_size
        )

        verifier.verify(message_hash, bytes(signature))

        return True

    except (ValueError, TypeError):
        return False


def _oaep(key):
    return PKCS1_OAEP.new(key, hashAlgo=SHA256)


def wrap_session_key(session_key: bytes, recipient_public_key) -> bytes:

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
