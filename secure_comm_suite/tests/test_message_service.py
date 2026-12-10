"""Tests for message_service.py (Phase 4, Mohammed).

Unit tests for the end-to-end encryption workflow (AES-128-EAX + RSA-OAEP
key exchange + SHA-256), and an end-to-end test over real TCP:
SessionController -> ServerTransport -> RelayServer -> MessageStore.
"""

import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest

from auth import authentication as auth
from app.controller import SessionController
from auth.auth_client import AuthClient
from crypto.block_cipher import encrypt
from crypto.public_key import generate_keypair, import_public
from keys.key_manager import SessionKeyManager, pin_contact
from app.message_service import (
    ENVELOPE_PREFIX, MAX_TEXT_BYTES, STATUS_ENCRYPTED, STATUS_FAILED,
    STATUS_PLAINTEXT, MessageService, UntrustedContactError,
    associated_data, get_trusted_public_key, is_encrypted, parse_envelope,
)
from storage.message_store import MessageStore
from net.network_client import ServerTransport
from net.network_server import RelayServer

TEXT = "Meet at 5 PM. مرحبا"


class Keys:
    alice = generate_keypair()
    bob = generate_keypair()
    eve = generate_keypair()


def service(name, key, max_messages=1000):
    return MessageService(name, key, SessionKeyManager(max_messages))


def item(text, message_id="m1", sender="alice", recipient="bob", reply_to=None):
    return {"sender": sender, "recipient": recipient, "message_id": message_id,
            "text": text, "reply_to": reply_to}


def tamper(envelope_text, **changes):
    env = parse_envelope(envelope_text)
    env.update(changes)
    return ENVELOPE_PREFIX + json.dumps(env)


class EncryptDecryptTests(unittest.TestCase):
    def setUp(self):
        self.alice = service("alice", Keys.alice)
        self.bob = service("bob", Keys.bob)
        self.text = self.alice.encrypt_text("bob", TEXT, "m1", Keys.bob.publickey())

    def test_recipient_decrypts(self):
        out = self.bob.decrypt_item(item(self.text))
        self.assertEqual(out["body"], TEXT)
        self.assertEqual(out["encryption_status"], STATUS_ENCRYPTED)

    def test_sender_can_read_own_history(self):
        fresh_alice = service("alice", Keys.alice)       # e.g. after a new login
        self.assertEqual(fresh_alice.decrypt_item(item(self.text))["body"], TEXT)

    def test_server_sees_no_plaintext(self):
        self.assertTrue(is_encrypted(self.text))
        self.assertNotIn("Meet", self.text)
        self.assertNotIn("5 PM", self.text)

    def test_same_text_gives_different_ciphertext(self):
        again = self.alice.encrypt_text("bob", TEXT, "m2", Keys.bob.publickey())
        self.assertNotEqual(parse_envelope(self.text)["ct"], parse_envelope(again)["ct"])
        self.assertNotEqual(parse_envelope(self.text)["nonce"], parse_envelope(again)["nonce"])

    def test_third_party_cannot_decrypt(self):
        eve = service("eve", Keys.eve)
        self.assertEqual(eve.decrypt_item(item(self.text))["encryption_status"], STATUS_FAILED)
        eve_as_bob = service("bob", Keys.eve)            # right name, wrong key
        self.assertEqual(eve_as_bob.decrypt_item(item(self.text))["encryption_status"], STATUS_FAILED)

    def test_tampered_ciphertext_rejected(self):
        env = parse_envelope(self.text)
        ct = bytearray(__import__("base64").b64decode(env["ct"]))
        ct[0] ^= 1
        bad = tamper(self.text, ct=__import__("base64").b64encode(bytes(ct)).decode())
        out = self.bob.decrypt_item(item(bad))
        self.assertEqual(out["encryption_status"], STATUS_FAILED)
        self.assertNotIn("Meet", out["body"])

    def test_header_is_authenticated(self):
        for changed in (item(self.text, message_id="m9"),
                        item(self.text, sender="carol"),
                        item(self.text, reply_to="other"),
                        item(self.text, recipient="bobby")):
            self.assertEqual(self.bob.decrypt_item(changed)["encryption_status"],
                             STATUS_FAILED)

    def test_inner_sha256_checked(self):
        # Valid AES-EAX encryption whose inner digest is wrong.
        key = self.alice._session_keys.get_session_key("bob")
        inner = json.dumps({"body": TEXT, "sha256": "0" * 64}).encode()
        nonce, ct, tag = encrypt(key, inner, associated_data("alice", "bob", "m1"))
        b64 = lambda b: __import__("base64").b64encode(b).decode()
        bad = tamper(self.text, nonce=b64(nonce), ct=b64(ct), tag=b64(tag))
        with self.assertRaisesRegex(Exception, "SHA-256"):
            self.bob.decrypt_text("alice", "bob", "m1", bad)

    def test_malformed_envelopes_do_not_crash(self):
        for bad in (ENVELOPE_PREFIX + "{", ENVELOPE_PREFIX + "[]",
                    tamper(self.text, v=99), tamper(self.text, keys={}),
                    tamper(self.text, nonce="%%%")):
            self.assertEqual(self.bob.decrypt_item(item(bad))["encryption_status"],
                             STATUS_FAILED)

    def test_old_plaintext_messages_still_show(self):
        out = self.bob.decrypt_item(item("hello from before encryption"))
        self.assertEqual(out["body"], "hello from before encryption")
        self.assertEqual(out["encryption_status"], STATUS_PLAINTEXT)

    def test_deleted_message_passes_through(self):
        out = self.bob.decrypt_item(dict(item(""), deleted_at="2026-12-10"))
        self.assertEqual(out["body"], "")

    def test_empty_and_too_long_rejected(self):
        with self.assertRaises(ValueError):
            self.alice.encrypt_text("bob", "", "m3", Keys.bob.publickey())
        with self.assertRaises(ValueError):
            self.alice.encrypt_text("bob", "x" * (MAX_TEXT_BYTES + 1), "m3",
                                    Keys.bob.publickey())

    def test_longest_message_fits_server_limit(self):
        text = self.alice.encrypt_text("bob", "x" * MAX_TEXT_BYTES, "m4",
                                       Keys.bob.publickey())
        self.assertLessEqual(len(text.encode()), 16384)


class SessionKeyTests(unittest.TestCase):
    def test_conversation_key_reused_then_rotated(self):
        alice = service("alice", Keys.alice, max_messages=3)
        bob = service("bob", Keys.bob)
        texts = [alice.encrypt_text("bob", f"msg {i}", f"m{i}", Keys.bob.publickey())
                 for i in range(5)]
        wrapped = [parse_envelope(t)["keys"]["bob"] for t in texts]
        self.assertEqual(len(set(wrapped[:3])), 1)        # same K_AB
        self.assertNotEqual(wrapped[2], wrapped[3])       # rotated at the limit
        self.assertEqual(alice._session_keys.get_key_info("bob")["version"], 2)
        for i, t in enumerate(texts):                     # all still readable
            self.assertEqual(bob.decrypt_item(item(t, f"m{i}"))["body"], f"msg {i}")

    def test_destroy_wipes_cached_keys(self):
        alice, bob = service("alice", Keys.alice), service("bob", Keys.bob)
        bob.decrypt_item(item(alice.encrypt_text("bob", TEXT, "m1", Keys.bob.publickey())))
        cached = list(bob._unwrapped.values())
        self.assertTrue(cached)
        bob.destroy()
        self.assertTrue(all(k == bytearray(len(k)) for k in cached))
        self.assertEqual(len(bob._unwrapped), 0)


class FakeDirectory:
    def __init__(self, keys):
        self.keys = keys

    def get_public_key(self, username):
        pem = self.keys[username].publickey().export_key().decode()
        return {"username": username, "public_key": pem, "fingerprint": "x"}


class TrustedKeyTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def test_requires_pinned_contact(self):
        with self.assertRaises(UntrustedContactError):
            get_trusted_public_key("alice", "bob", FakeDirectory({"bob": Keys.bob}), self.dir)

    def test_accepts_matching_key(self):
        pin_contact("alice", "bob", Keys.bob.publickey(), self.dir)
        key = get_trusted_public_key("alice", "bob", FakeDirectory({"bob": Keys.bob}), self.dir)
        self.assertEqual(key, Keys.bob.publickey())

    def test_rejects_substituted_key(self):
        pin_contact("alice", "bob", Keys.bob.publickey(), self.dir)
        with self.assertRaises(UntrustedContactError):
            get_trusted_public_key("alice", "bob", FakeDirectory({"bob": Keys.eve}), self.dir)


class EndToEndOverTcpTests(unittest.TestCase):
    """Two real clients exchange a message through the real relay server."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        service_ = auth.AuthService(os.path.join(self.dir, "users.json"))
        self.db = os.path.join(self.dir, "messages.sqlite3")
        self.server = RelayServer(service_, "127.0.0.1", 0, logger=lambda *_: None,
                                  message_store=MessageStore(self.db)).start()
        self.addCleanup(self.server.stop)
        self.client_dir = os.path.join(self.dir, "client_data")

    def client(self, name, password):
        transport = ServerTransport("127.0.0.1", self.server.port)
        self.addCleanup(transport.close)
        auth_client = AuthClient(transport, self.client_dir)
        auth_client.register(name, password, password)
        controller = SessionController(auth_client)
        controller.login(name, password)
        self.addCleanup(controller.logout)
        return controller, transport

    def pin(self, owner, contact, transport):
        pem = transport.get_public_key(contact)["public_key"]
        pin_contact(owner, contact, import_public(pem.encode()), self.client_dir)

    def test_message_is_end_to_end_encrypted(self):
        alice, alice_t = self.client("alice", "Alice#Pass2026")
        bob, bob_t = self.client("bob", "Bob#Pass2026x")

        with self.assertRaises(UntrustedContactError):     # not pinned yet
            alice.send_message("bob", TEXT)

        self.pin("alice", "bob", alice_t)
        self.pin("bob", "alice", bob_t)
        sent = alice.send_message("bob", TEXT)
        self.assertEqual(sent["body"], TEXT)
        self.assertEqual(sent["verification_status"], "Verified")

        # The server database holds only ciphertext.
        with sqlite3.connect(self.db) as db:
            stored = [row[0] for row in db.execute("SELECT body FROM messages")]
        self.assertEqual(len(stored), 1)
        self.assertTrue(is_encrypted(stored[0]))
        self.assertNotIn("Meet", stored[0])

        # Bob receives it live: signature verified, then decrypted.
        deadline = time.monotonic() + 5
        packet = None
        while time.monotonic() < deadline and packet is None:
            try:
                candidate = bob_t.inbound.get(timeout=0.2)
                if candidate.get("type") == "CHAT":
                    packet = candidate
            except Exception:
                pass
        self.assertIsNotNone(packet, "Bob did not receive the message")
        packet.update(sender=packet.get("from"), recipient="bob",
                      body=packet.get("text", ""))
        packet["verification_status"] = bob.verify_message(packet)
        opened = bob.open_message(packet)
        self.assertEqual(packet["verification_status"], "Verified")
        self.assertEqual(opened["body"], TEXT)
        self.assertEqual(opened["encryption_status"], STATUS_ENCRYPTED)

        # Both sides can read the stored history.
        for controller, peer in ((bob, "alice"), (alice, "bob")):
            history = controller.get_conversation_history(peer)
            self.assertEqual(history[-1]["body"], TEXT)
            self.assertEqual(history[-1]["verification_status"], "Verified")
            self.assertEqual(history[-1]["encryption_status"], STATUS_ENCRYPTED)

        # Logout destroys the conversation keys and the decryption cache.
        service_ = alice.message_service
        alice.logout()
        self.assertIsNone(alice.message_service)
        self.assertEqual(len(service_._unwrapped), 0)


if __name__ == "__main__":
    unittest.main()
