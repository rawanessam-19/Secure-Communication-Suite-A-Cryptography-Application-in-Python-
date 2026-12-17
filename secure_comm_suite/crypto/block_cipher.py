import base64

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 16


class IntegrityError(Exception):
    pass


def _check_key(key):
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-128 key must be {KEY_SIZE} bytes, got {len(key)}")


def _to_bytes(data, name):
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError(f"{name} must be bytes or str")


def generate_key():
    return get_random_bytes(KEY_SIZE)


def encrypt(key, plaintext, aad=b""):
    _check_key(key)
    plaintext = _to_bytes(plaintext, "plaintext")
    aad = _to_bytes(aad, "aad")

    cipher = AES.new(key, AES.MODE_EAX, nonce=get_random_bytes(NONCE_SIZE), mac_len=TAG_SIZE)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def decrypt(key, nonce, ciphertext, tag, aad=b""):
    _check_key(key)
    aad = _to_bytes(aad, "aad")

    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce, mac_len=TAG_SIZE)
    if aad:
        cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise IntegrityError("Message authentication failed") from None


def encrypt_message(key, message, aad=b""):
    nonce, ciphertext, tag = encrypt(key, message, aad)
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return {"nonce": b64(nonce), "ciphertext": b64(ciphertext), "tag": b64(tag)}


def decrypt_message(key, packet, aad=b""):
    try:
        nonce = base64.b64decode(packet["nonce"], validate=True)
        ciphertext = base64.b64decode(packet["ciphertext"], validate=True)
        tag = base64.b64decode(packet["tag"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Malformed encrypted packet: {exc}") from None
    return decrypt(key, nonce, ciphertext, tag, aad).decode("utf-8")