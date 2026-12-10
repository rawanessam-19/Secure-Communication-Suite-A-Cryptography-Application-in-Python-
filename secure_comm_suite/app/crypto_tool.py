"""Helpers for the GUI's Encrypt / Decrypt page.

The page lets a user try AES-128-EAX by hand: make a key, encrypt a
message, see the nonce, ciphertext and tag, decrypt them again, and see
what happens when one bit is changed. All of the logic lives here, so it
can be unit-tested without Tkinter. The GUI only moves text in and out.

Keys are shown as 32 hex characters. Nonce, ciphertext and tag are shown
as Base64, the same encoding the rest of the suite uses on the wire.
"""

import base64
import binascii

from crypto.block_cipher import (
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    IntegrityError,
    decrypt,
    encrypt,
    generate_key,
)

MAX_MESSAGE_BYTES = 64 * 1024


class CryptoToolError(ValueError):
    """A problem with the user's input, worded for display in the GUI."""


def new_key_hex():
    """Return a fresh random AES-128 key as 32 hex characters."""
    return generate_key().hex()


def parse_key(key_text):
    """Turn the key field into 16 bytes, or raise CryptoToolError."""
    cleaned = "".join((key_text or "").split())
    if not cleaned:
        raise CryptoToolError("Enter a key or press Generate key.")
    try:
        key = bytes.fromhex(cleaned)
    except ValueError:
        raise CryptoToolError(
            "The key must be written in hex (0-9 and a-f)."
        ) from None
    if len(key) != KEY_SIZE:
        raise CryptoToolError(
            f"The key must be {KEY_SIZE * 2} hex characters "
            f"({KEY_SIZE * 8} bits). It has {len(cleaned)}."
        )
    return key


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(text, name):
    cleaned = "".join((text or "").split())
    if not cleaned:
        raise CryptoToolError(f"The {name} field is empty.")
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise CryptoToolError(f"The {name} is not valid Base64.") from None


def encrypt_text(key_text, message, aad=""):
    """Encrypt a message. Returns {"nonce", "ciphertext", "tag"} in Base64."""
    key = parse_key(key_text)
    if message is None or message == "":
        raise CryptoToolError("Type a message to encrypt.")
    data = message.encode("utf-8")
    if len(data) > MAX_MESSAGE_BYTES:
        raise CryptoToolError(
            f"The message is too long (limit {MAX_MESSAGE_BYTES // 1024} KB)."
        )
    nonce, ciphertext, tag = encrypt(key, data, (aad or "").encode("utf-8"))
    return {"nonce": _b64(nonce), "ciphertext": _b64(ciphertext), "tag": _b64(tag)}


def decrypt_text(key_text, nonce_text, ciphertext_text, tag_text, aad=""):
    """Check the tag and return the message, or raise CryptoToolError."""
    key = parse_key(key_text)
    nonce = _unb64(nonce_text, "nonce")
    ciphertext = _unb64(ciphertext_text, "ciphertext")
    tag = _unb64(tag_text, "tag")
    if len(nonce) != NONCE_SIZE:
        raise CryptoToolError(f"The nonce must be {NONCE_SIZE} bytes.")
    if len(tag) != TAG_SIZE:
        raise CryptoToolError(f"The tag must be {TAG_SIZE} bytes.")
    try:
        data = decrypt(key, nonce, ciphertext, tag, (aad or "").encode("utf-8"))
    except IntegrityError:
        raise CryptoToolError(
            "Authentication failed. The key or associated data is wrong, "
            "or the nonce, ciphertext or tag was changed. Nothing was decrypted."
        ) from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise CryptoToolError("Decrypted data is not UTF-8 text.") from None


def flip_bit(ciphertext_text, bit=0):
    """Return the ciphertext with one bit flipped, to show tamper detection."""
    data = bytearray(_unb64(ciphertext_text, "ciphertext"))
    if not data:
        raise CryptoToolError("There is no ciphertext to change.")
    data[(bit // 8) % len(data)] ^= 1 << (bit % 8)
    return _b64(bytes(data))
