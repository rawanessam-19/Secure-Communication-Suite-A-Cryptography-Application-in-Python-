
"""Password-protected local file vault."""

import os

from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

from crypto.block_cipher import encrypt, decrypt, KEY_SIZE
from crypto.block_cipher import IntegrityError


MAGIC = b"SCVLT01\0"
SALT_SIZE = 16
ITERATIONS = 600_000


class VaultError(Exception):
    """Invalid, damaged or inaccessible vault file."""


def _derive(password, salt):

    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required")

    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=KEY_SIZE,
        count=ITERATIONS,
        hmac_hash_module=SHA256,
    )


def encrypt_file(source_path, vault_path, password):

    with open(source_path, "rb") as stream:
        plaintext = stream.read()

    salt = os.urandom(SALT_SIZE)
    key = _derive(password, salt)

    nonce, ciphertext, tag = encrypt(
        key,
        plaintext,
        aad=MAGIC + salt,
    )

    temporary = vault_path + ".tmp"

    try:
        with open(temporary, "wb") as stream:
            stream.write(
                MAGIC + salt + nonce + tag + ciphertext
            )

        os.replace(temporary, vault_path)

    finally:
        if os.path.exists(temporary):
            os.remove(temporary)

    return vault_path


def decrypt_file(vault_path, output_path, password):

    with open(vault_path, "rb") as stream:
        data = stream.read()

    minimum = len(MAGIC) + SALT_SIZE + 16 + 16

    if len(data) < minimum or not data.startswith(MAGIC):
        raise VaultError("Invalid vault file")

    offset = len(MAGIC)

    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    nonce = data[offset:offset + 16]
    offset += 16

    tag = data[offset:offset + 16]
    offset += 16

    ciphertext = data[offset:]

    key = _derive(password, salt)

    try:
        plaintext = decrypt(
            key,
            nonce,
            ciphertext,
            tag,
            aad=MAGIC + salt,
        )

    except (IntegrityError, ValueError) as exc:
        raise VaultError(
            "Incorrect password or modified vault file"
        ) from exc

    temporary = output_path + ".tmp"

    try:
        with open(temporary, "wb") as stream:
            stream.write(plaintext)

        os.replace(temporary, output_path)

    finally:
        if os.path.exists(temporary):
            os.remove(temporary)

    return output_path
