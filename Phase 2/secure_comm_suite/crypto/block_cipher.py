import base64

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_SIZE = 16    # AES-128
NONCE_SIZE = 16  # fresh for every encryption
TAG_SIZE = 16    # 128-bit MAC


class IntegrityError(Exception):
    """Raised when the tag check fails (data tampered or wrong key)."""
    pass


def _check_key(key):  # Make sure the key is 16 bytes
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-128 key must be {KEY_SIZE} bytes, got {len(key)}")


def _to_bytes(data, name):  # Accept str (UTF-8) or bytes
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError(f"{name} must be bytes or str")


def generate_key():  # Return a new random 128-bit (16-byte) AES key
    return get_random_bytes(KEY_SIZE)


def encrypt(key, plaintext, aad=b""):  # Returns (nonce, ciphertext, tag)
    _check_key(key)
    plaintext = _to_bytes(plaintext, "plaintext")
    aad = _to_bytes(aad, "aad")

    # New cipher object for every message => fresh random nonce
    cipher = AES.new(key, AES.MODE_EAX, nonce=get_random_bytes(NONCE_SIZE), mac_len=TAG_SIZE)
    if aad:
        cipher.update(aad)  # authenticate header fields
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def decrypt(key, nonce, ciphertext, tag, aad=b""):  # Returns plaintext or raises IntegrityError
    _check_key(key)
    aad = _to_bytes(aad, "aad")

    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce, mac_len=TAG_SIZE)
    if aad:
        cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise IntegrityError("Message authentication failed") from None


def encrypt_message(key, message, aad=b""):  # Encrypt a text message and return a JSON-ready dict
    nonce, ciphertext, tag = encrypt(key, message, aad)
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return {"nonce": b64(nonce), "ciphertext": b64(ciphertext), "tag": b64(tag)}


def decrypt_message(key, packet, aad=b""):  # Reverse of encrypt_message, returns the text
    try:
        nonce = base64.b64decode(packet["nonce"], validate=True)
        ciphertext = base64.b64decode(packet["ciphertext"], validate=True)
        tag = base64.b64decode(packet["tag"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Malformed encrypted packet: {exc}") from None
    return decrypt(key, nonce, ciphertext, tag, aad).decode("utf-8")