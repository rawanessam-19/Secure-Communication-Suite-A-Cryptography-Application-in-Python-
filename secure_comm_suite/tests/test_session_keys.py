import threading

import pytest

from crypto.block_cipher import IntegrityError, decrypt, encrypt
from crypto.public_key import generate_keypair
from keys.key_manager import (
    MAX_MESSAGES_PER_KEY,
    SESSION_KEY_SIZE,
    SessionKeyError,
    SessionKeyManager,
    accept_shared_session_key,
    new_session_key,
    share_session_key,
)
from crypto.hashing import fingerprint


@pytest.fixture
def km():
    return SessionKeyManager()


def test_new_key_is_16_random_bytes():
    keys = {new_session_key() for _ in range(100)}
    assert len(keys) == 100
    assert all(isinstance(k, bytes) and len(k) == SESSION_KEY_SIZE for k in keys)


def test_key_works_with_block_cipher(km):
    key = km.create_session_key("bob")
    nonce, ct, tag = encrypt(key, b"hi bob")
    assert decrypt(km.get_session_key("bob"), nonce, ct, tag) == b"hi bob"


def test_one_key_per_partner(km):
    assert km.create_session_key("bob") != km.create_session_key("carol")
    assert len(km) == 2


def test_install_received_key(km):
    key = new_session_key()
    km.install_session_key("alice", key)
    assert km.get_session_key("alice") == key


def test_install_rejects_wrong_size(km):
    with pytest.raises(ValueError):
        km.install_session_key("alice", b"short")
    with pytest.raises(TypeError):
        km.install_session_key("alice", "not bytes 123456")


def test_unknown_partner_raises(km):
    with pytest.raises(SessionKeyError):
        km.get_session_key("nobody")


def test_info_has_no_key_material(km):
    km.create_session_key("bob")
    info = km.get_key_info("bob")
    assert info["version"] == 1 and info["messages"] == 0
    assert "key" not in info
    assert "bob" in repr(km)


def test_manual_rotation_gives_new_key(km):
    old = km.create_session_key("bob")
    new, packet = km.rotate_session_key("bob")
    assert new != old and packet is None
    assert km.get_session_key("bob") == new
    assert km.get_key_info("bob")["version"] == 2
    assert km.get_key_info("bob")["messages"] == 0


def test_rotation_calls_share_function(km):
    km.create_session_key("bob")
    calls = []
    share = lambda partner, key: calls.append((partner, key)) or {"type": "KEY_SHARE"}
    new, packet = km.rotate_session_key("bob", share=share)
    assert packet == {"type": "KEY_SHARE"}
    assert calls == [("bob", new)]


def test_rotate_without_session_raises(km):
    with pytest.raises(SessionKeyError):
        km.rotate_session_key("bob")


def test_old_key_cannot_decrypt_new_messages(km):
    old = km.create_session_key("bob")
    new, _ = km.rotate_session_key("bob")
    nonce, ct, tag = encrypt(new, b"after rotation")
    with pytest.raises(IntegrityError):
        decrypt(old, nonce, ct, tag)


def test_rotation_needed_after_limit():
    km = SessionKeyManager(max_messages=3)
    km.create_session_key("bob")
    assert [km.record_message("bob") for _ in range(3)] == [False, False, True]
    assert km.needs_rotation("bob")
    km.rotate_session_key("bob")
    assert not km.needs_rotation("bob")


def test_default_limit_is_1000():
    assert MAX_MESSAGES_PER_KEY == 1000


def test_destroy_one_key(km):
    km.create_session_key("bob")
    km.create_session_key("carol")
    assert km.destroy_session_key("bob") is True
    assert km.destroy_session_key("bob") is False
    assert not km.has_session_key("bob") and km.has_session_key("carol")


def test_destroy_all_on_logout(km):
    for name in ("bob", "carol", "dave"):
        km.create_session_key(name)
    assert km.destroy_session_keys() == 3
    assert len(km) == 0
    with pytest.raises(SessionKeyError):
        km.get_session_key("bob")


def test_destroyed_key_is_zeroed(km):
    km.create_session_key("bob")
    buffer = km._keys["bob"].key
    km.destroy_session_keys()
    assert buffer == bytearray(SESSION_KEY_SIZE)


def test_rotation_zeroes_old_key(km):
    km.create_session_key("bob")
    buffer = km._keys["bob"].key
    km.rotate_session_key("bob")
    assert buffer == bytearray(SESSION_KEY_SIZE)


def test_thread_safe_counting(km):
    km.create_session_key("bob")
    workers = [threading.Thread(target=lambda: [km.record_message("bob")
                                                for _ in range(100)])
               for _ in range(5)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert km.get_key_info("bob")["messages"] == 500


def test_partners_lists_current_keys_sorted(km):
    assert km.partners() == []
    km.create_session_key("carol")
    km.create_session_key("bob")
    km.create_session_key("bob")
    assert km.partners() == ["bob", "carol"]
    assert km.get_key_info("bob")["version"] == 2
    km.destroy_session_key("carol")
    assert km.partners() == ["bob"]
    km.destroy_session_keys()
    assert km.partners() == []


def test_rotation_shares_key_with_partner():
    alice, bob = generate_keypair(), generate_keypair()
    alice_km, bob_km = SessionKeyManager(), SessionKeyManager()
    alice_km.create_session_key("bob")

    share = lambda partner, key: share_session_key(
        key, bob.publickey(), alice, "alice", partner)
    new_key, envelope = alice_km.rotate_session_key("bob", share=share)

    received = accept_shared_session_key(
        envelope, bob, alice.publickey(), fingerprint(alice.publickey()), "bob")
    bob_km.install_session_key("alice", received)
    assert bob_km.get_session_key("alice") == new_key
