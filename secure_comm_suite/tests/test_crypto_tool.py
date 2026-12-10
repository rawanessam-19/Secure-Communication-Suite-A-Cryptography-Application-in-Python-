"""Tests for the Encrypt / Decrypt page helpers (no Tkinter needed)."""

import base64

import pytest

from app.crypto_tool import (
    CryptoToolError,
    decrypt_text,
    encrypt_text,
    flip_bit,
    new_key_hex,
    parse_key,
)

MESSAGE = "Meet at 5 PM. مرحبا"


@pytest.fixture
def key():
    return new_key_hex()


def test_new_key_is_128_bits_and_random():
    first, second = new_key_hex(), new_key_hex()
    assert len(first) == 32 and len(parse_key(first)) == 16
    assert first != second


def test_round_trip(key):
    packet = encrypt_text(key, MESSAGE)
    assert decrypt_text(key, packet["nonce"], packet["ciphertext"], packet["tag"]) == MESSAGE


def test_round_trip_with_associated_data(key):
    packet = encrypt_text(key, MESSAGE, aad="alice|bob")
    assert decrypt_text(key, *packet.values(), aad="alice|bob") == MESSAGE


def test_ciphertext_hides_message_and_nonce_is_fresh(key):
    one = encrypt_text(key, MESSAGE)
    two = encrypt_text(key, MESSAGE)
    assert MESSAGE.encode() not in base64.b64decode(one["ciphertext"])
    assert one["nonce"] != two["nonce"]
    assert one["ciphertext"] != two["ciphertext"]


def test_sizes(key):
    packet = encrypt_text(key, MESSAGE)
    assert len(base64.b64decode(packet["nonce"])) == 16
    assert len(base64.b64decode(packet["tag"])) == 16
    assert len(base64.b64decode(packet["ciphertext"])) == len(MESSAGE.encode())


def test_key_accepts_spaces_and_uppercase(key):
    spaced = " ".join(key[i:i + 4] for i in range(0, 32, 4)).upper()
    packet = encrypt_text(spaced, MESSAGE)
    assert decrypt_text(key, *packet.values()) == MESSAGE


@pytest.mark.parametrize("bad, words", [
    ("", "Enter a key"),
    ("zz" * 16, "hex"),
    ("00" * 15, "32 hex characters"),
    ("00" * 32, "32 hex characters"),
])
def test_bad_keys_are_rejected(bad, words):
    with pytest.raises(CryptoToolError, match=words):
        parse_key(bad)


def test_empty_message_is_rejected(key):
    with pytest.raises(CryptoToolError, match="Type a message"):
        encrypt_text(key, "")


def test_too_long_message_is_rejected(key):
    with pytest.raises(CryptoToolError, match="too long"):
        encrypt_text(key, "a" * (64 * 1024 + 1))


def test_flipped_bit_is_detected(key):
    packet = encrypt_text(key, MESSAGE)
    tampered = flip_bit(packet["ciphertext"])
    assert tampered != packet["ciphertext"]
    with pytest.raises(CryptoToolError, match="Authentication failed"):
        decrypt_text(key, packet["nonce"], tampered, packet["tag"])


@pytest.mark.parametrize("field", ["nonce", "tag"])
def test_changed_nonce_or_tag_is_detected(key, field):
    packet = encrypt_text(key, MESSAGE)
    raw = bytearray(base64.b64decode(packet[field]))
    raw[0] ^= 1
    packet[field] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(CryptoToolError, match="Authentication failed"):
        decrypt_text(key, packet["nonce"], packet["ciphertext"], packet["tag"])


def test_wrong_key_is_detected(key):
    packet = encrypt_text(key, MESSAGE)
    with pytest.raises(CryptoToolError, match="Authentication failed"):
        decrypt_text(new_key_hex(), *packet.values())


def test_wrong_associated_data_is_detected(key):
    packet = encrypt_text(key, MESSAGE, aad="alice|bob")
    with pytest.raises(CryptoToolError, match="Authentication failed"):
        decrypt_text(key, *packet.values(), aad="alice|eve")


@pytest.mark.parametrize("nonce, ct, tag, words", [
    ("", "AA==", "AA==", "nonce field is empty"),
    ("not base64!", "AA==", "AA==", "nonce is not valid Base64"),
    ("AAAA", "AA==", "A" * 22 + "==", "nonce must be 16 bytes"),
    ("A" * 22 + "==", "AA==", "AAAA", "tag must be 16 bytes"),
])
def test_malformed_fields_are_rejected(key, nonce, ct, tag, words):
    with pytest.raises(CryptoToolError, match=words):
        decrypt_text(key, nonce, ct, tag)


def test_flip_bit_needs_ciphertext():
    with pytest.raises(CryptoToolError):
        flip_bit("")
