import pytest

from crypto.block_cipher import (
    IntegrityError,
    decrypt,
    decrypt_message,
    encrypt,
    encrypt_message,
    generate_key,
)

MESSAGE = "Hello Bob, meet at 5 PM. مرحبا".encode("utf-8")
AAD = b"alice|bob|seq=7"


def flip_first_bit(data):
    return bytes([data[0] ^ 1]) + data[1:]


@pytest.fixture
def key():
    return generate_key()


@pytest.fixture
def encrypted(key):
    return encrypt(key, MESSAGE, AAD)


def test_generate_key_is_16_bytes():
    assert isinstance(generate_key(), bytes)
    assert len(generate_key()) == 16


def test_generate_key_is_random():
    assert generate_key() != generate_key()


def test_round_trip(key, encrypted):
    nonce, ciphertext, tag = encrypted
    assert len(nonce) == 16
    assert len(tag) == 16
    assert ciphertext != MESSAGE
    assert decrypt(key, nonce, ciphertext, tag, AAD) == MESSAGE


def test_round_trip_without_aad(key):
    assert decrypt(key, *encrypt(key, b"no header")) == b"no header"


def test_str_plaintext_is_utf8_encoded(key):
    assert decrypt(key, *encrypt(key, "text")) == b"text"


def test_empty_message(key):
    assert decrypt(key, *encrypt(key, b"")) == b""


def test_same_message_gives_different_ciphertext(key, encrypted):
    nonce2, ciphertext2, _ = encrypt(key, MESSAGE, AAD)
    assert nonce2 != encrypted[0]
    assert ciphertext2 != encrypted[1]


def test_modified_ciphertext_rejected(key, encrypted):
    nonce, ciphertext, tag = encrypted
    with pytest.raises(IntegrityError):
        decrypt(key, nonce, flip_first_bit(ciphertext), tag, AAD)


def test_modified_tag_rejected(key, encrypted):
    nonce, ciphertext, tag = encrypted
    with pytest.raises(IntegrityError):
        decrypt(key, nonce, ciphertext, flip_first_bit(tag), AAD)


def test_modified_nonce_rejected(key, encrypted):
    nonce, ciphertext, tag = encrypted
    with pytest.raises(IntegrityError):
        decrypt(key, flip_first_bit(nonce), ciphertext, tag, AAD)


def test_modified_aad_rejected(key, encrypted):
    with pytest.raises(IntegrityError):
        decrypt(key, *encrypted, b"alice|eve|seq=7")


def test_wrong_key_rejected(encrypted):
    with pytest.raises(IntegrityError):
        decrypt(generate_key(), *encrypted, AAD)


@pytest.mark.parametrize("bad_key", [b"short", b"x" * 24, b"x" * 32])
def test_wrong_key_length_rejected(bad_key):
    with pytest.raises(ValueError):
        encrypt(bad_key, b"data")


def test_non_bytes_key_rejected():
    with pytest.raises(TypeError):
        encrypt("not bytes key!!!", b"data")


def test_message_round_trip(key):
    packet = encrypt_message(key, "Secret text message", AAD)
    assert set(packet) == {"nonce", "ciphertext", "tag"}
    assert all(isinstance(v, str) for v in packet.values())   # JSON-ready
    assert decrypt_message(key, packet, AAD) == "Secret text message"


def test_message_tampered_rejected(key):
    packet = encrypt_message(key, "Secret text message")
    other = encrypt_message(key, "Different message!!")
    packet["ciphertext"] = other["ciphertext"]
    with pytest.raises(IntegrityError):
        decrypt_message(key, packet)


def test_message_malformed_rejected(key):
    with pytest.raises(ValueError):
        decrypt_message(key, {"nonce": "abc"})          # missing fields
    with pytest.raises(ValueError):
        decrypt_message(key, {"nonce": "!!", "ciphertext": "!!", "tag": "!!"})