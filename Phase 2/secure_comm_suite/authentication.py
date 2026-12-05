"""
Password hashing with PBKDF2-HMAC-SHA256 and salt generation
"""

import base64
import binascii
import hashlib
import hmac
import secrets

import config
from crypto.errors import CryptoError

MAX_PASSWORD_LENGTH = 1024   # refuse absurdly long input (denial of service)


def generate_salt(size=config.SALT_BYTES):
    """Return a new random salt (at least 16 bytes) from the OS CSPRNG."""
    if type(size) is not int or size < config.SALT_BYTES:
        raise CryptoError(f"salt must be at least {config.SALT_BYTES} bytes")
    return secrets.token_bytes(size)


def hash_password(password, salt, iterations=config.PBKDF2_ITERATIONS):
    """Derive a 32-byte hash from the password with PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or not password:
        raise CryptoError("password must be a non-empty string")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise CryptoError("password is too long")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise CryptoError("salt must be non-empty bytes")
    if type(iterations) is not int or iterations < 1:
        raise CryptoError("iterations must be a positive integer")
    return hashlib.pbkdf2_hmac(
        config.HASH_NAME,
        password.encode("utf-8"),
        bytes(salt),
        iterations,
        dklen=config.PASSWORD_HASH_BYTES,
    )


def create_password_record(password):
    """Hash a new password with a fresh salt; return the record to store."""
    salt = generate_salt()
    password_hash = hash_password(password, salt)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "password_hash": base64.b64encode(password_hash).decode("ascii"),
        "iterations": config.PBKDF2_ITERATIONS,
    }


def _decode_b64(value, field_name):
    if not isinstance(value, str) or not value:
        raise CryptoError(f"invalid {field_name}")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CryptoError(f"malformed {field_name}") from exc


def verify_password(password, record):
    """Return True only if the password matches the stored record.

    A wrong password returns False. A malformed or weakened record
    (bad Base64, wrong sizes, too few iterations) raises CryptoError.
    """
    if not isinstance(record, dict):
        raise CryptoError("invalid password record")
    salt = _decode_b64(record.get("salt"), "salt")
    stored_hash = _decode_b64(record.get("password_hash"), "password hash")
    iterations = record.get("iterations")
    if len(salt) < config.SALT_BYTES or len(stored_hash) != config.PASSWORD_HASH_BYTES:
        raise CryptoError("invalid password record")
    if type(iterations) is not int or iterations < config.PBKDF2_ITERATIONS:
        raise CryptoError("password record uses too few iterations")
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        return False
    candidate = hash_password(password, salt, iterations)
    return hmac.compare_digest(candidate, stored_hash)

def dummy_verify(password):
    """Run PBKDF2 once on a random salt so a login for an unknown user
    takes as long as a real one. Always returns False."""
    if isinstance(password, str) and 0 < len(password) <= MAX_PASSWORD_LENGTH:
        hash_password(password, generate_salt())
    return False
