import copy

from crypto.public_key import generate_keypair
from crypto.message_signing import sign_chat_message, verify_chat_message


def _signed_message():
    key = generate_keypair()
    item = {
        "sender": "alice", "recipient": "bob", "message_id": "msg-1",
        "body": "hello", "reply_to": None,
    }
    item.update(sign_chat_message("alice", "bob", "msg-1", "hello", key, None))
    return key, item


def test_valid_message_signature_verifies():
    key, item = _signed_message()
    assert verify_chat_message(item, key.publickey()) is True


def test_tampered_message_fails_hash_check():
    key, item = _signed_message()
    item["body"] = "tampered"
    assert verify_chat_message(item, key.publickey()) is False


def test_invalid_signature_fails():
    key, item = _signed_message()
    item["signature"] = "AAAA"
    assert verify_chat_message(item, key.publickey()) is False


def test_wrong_public_key_fails():
    key, item = _signed_message()
    other = generate_keypair()
    assert verify_chat_message(item, other.publickey()) is False


def test_reply_target_is_authenticated():
    key = generate_keypair()
    item = {"sender": "alice", "recipient": "bob", "message_id": "msg-2",
            "body": "reply", "reply_to": "original"}
    item.update(sign_chat_message("alice", "bob", "msg-2", "reply", key, "original"))
    assert verify_chat_message(item, key.publickey()) is True
    item["reply_to"] = "different"
    assert verify_chat_message(item, key.publickey()) is False
