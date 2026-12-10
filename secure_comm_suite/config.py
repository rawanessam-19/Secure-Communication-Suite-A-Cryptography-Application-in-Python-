"""Cryptographic parameters selected in the Phase 1 system design."""

AES_KEY_BYTES = 16
RSA_BITS = 2048
RSA_PUBLIC_EXPONENT = 65537
HASH_NAME = "sha256"

PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
PASSWORD_HASH_BYTES = 32
