import os
import queue
import shutil
import socket
import struct
import tempfile
import threading
import time
import unittest

from auth import authentication as auth
from auth.auth_client import AccountLockedError, AuthClient, AuthClientError
from net.network_client import (NetworkClient, encode_frame, recv_frame,
                            send_frame)
from net.network_server import RelayServer
from crypto.message_signing import sign_chat_message
from crypto.public_key import generate_keypair
from storage.message_store import MessageStore

PASSWORD = "Alice#Pass2026"
BOB_PASSWORD = "Bob#Pass2026x"


def wait_until(condition, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


def signed_chat(session, sender, recipient, body, message_id, reply_to=None):
    return {
        "type": "CHAT", "to": recipient, "text": body,
        "message_id": message_id, "reply_to": reply_to,
        "token": session.token,
        **sign_chat_message(sender, recipient, message_id, body,
                            session.private_key, reply_to),
    }

class ServerTestCase(unittest.TestCase):
    max_clients = 50

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.service = auth.AuthService(
            os.path.join(self.dir, "server_data", "users.json"),
            max_failed_attempts=2)
        self.log = []
        test_message_store = MessageStore(
            os.path.join(self.dir, "server_data", "messages.sqlite3")
        )
        self.server = RelayServer(self.service, "127.0.0.1", 0,
                                  max_clients=self.max_clients,
                                  logger=self.log.append,
                                  message_store=test_message_store).start()
        self.addCleanup(self.server.stop)
        self.client_dir = os.path.join(self.dir, "client_data")

    def connect(self, **kw):
        c = NetworkClient("127.0.0.1", self.server.port, **kw).connect()
        self.addCleanup(c.close)
        return c

    def auth_client(self):
        return AuthClient(self.connect(), self.client_dir)

    def raw_socket(self):
        s = socket.create_connection(("127.0.0.1", self.server.port),
                                     timeout=3)
        self.addCleanup(s.close)
        return s


class AuthOverTcpTests(ServerTestCase):
    def test_register_login_logout(self):
        client = self.auth_client()
        fp = client.register("alice", PASSWORD, PASSWORD)
        self.assertTrue(self.service.user_exists("alice"))

        session = client.login("alice", PASSWORD)
        self.assertEqual(session.fingerprint, fp)
        self.assertEqual(self.service.active_sessions("alice"), 1)

        client.logout(session)
        self.assertEqual(self.service.active_sessions("alice"), 0)

    def test_wrong_password_gets_generic_message(self):
        client = self.auth_client()
        client.register("alice", PASSWORD, PASSWORD)
        with self.assertRaisesRegex(AuthClientError,
                                    auth.GENERIC_LOGIN_ERROR):
            client.login("alice", "Wrong#Pass2026")

    def test_lockout_over_tcp(self):
        client = self.auth_client()
        client.register("alice", PASSWORD, PASSWORD)
        for _ in range(2):
            with self.assertRaises(AuthClientError):
                client.login("alice", "Wrong#Pass2026")
        with self.assertRaises(AccountLockedError) as ctx:
            client.login("alice", PASSWORD)
        self.assertGreater(ctx.exception.seconds_left, 0)

    def test_username_taken(self):
        self.auth_client().register("alice", PASSWORD, PASSWORD)
        other_dir = os.path.join(self.dir, "other_pc")
        with self.assertRaisesRegex(AuthClientError, "taken"):
            AuthClient(self.connect(), other_dir).register(
                "alice", PASSWORD, PASSWORD)

    def test_two_clients_at_once(self):
        alice = self.auth_client()
        alice.register("alice", PASSWORD, PASSWORD)
        bob = self.auth_client()
        bob.register("bob", BOB_PASSWORD, BOB_PASSWORD)
        results, errors = {}, []

        def login(client, name, pw):
            try:
                results[name] = client.login(name, pw)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=login, args=a) for a in
                   ((alice, "alice", PASSWORD), (bob, "bob", BOB_PASSWORD))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.service.active_sessions(), 2)

    def test_disconnect_ends_the_session(self):
        net = self.connect()
        client = AuthClient(net, self.client_dir)
        client.register("alice", PASSWORD, PASSWORD)
        client.login("alice", PASSWORD)
        self.assertEqual(self.service.active_sessions("alice"), 1)
        net.close()
        self.assertTrue(wait_until(
            lambda: self.service.active_sessions("alice") == 0))

    def test_server_down_message(self):
        net = self.connect()
        self.server.stop()
        self.assertTrue(wait_until(lambda: not net.connected))
        with self.assertRaisesRegex(AuthClientError, "Could not reach"):
            AuthClient(net, self.client_dir).login("alice", PASSWORD)


class BadInputTests(ServerTestCase):
    def test_unsupported_type(self):
        reply = self.connect().request({"type": "UNKNOWN_REQUEST"})
        self.assertEqual(reply["code"], "unsupported")

    def test_malformed_auth_request(self):
        reply = self.connect().request({"type": "LOGIN", "username": 5})
        self.assertEqual(reply, {"type": "ERROR", "code": "bad_request",
                                 "message": "Malformed request"})

    def test_bad_json_answered_and_connection_kept(self):
        s = self.raw_socket()
        body = b"{not json"
        s.sendall(struct.pack(">I", len(body)) + body)
        self.assertEqual(recv_frame(s)["code"], "bad_request")
        send_frame(s, {"type": "PING"})
        self.assertEqual(recv_frame(s)["code"], "unsupported")

    def test_oversized_frame_answered_then_closed(self):
        s = self.raw_socket()
        s.sendall(struct.pack(">I", 1024 ** 3))
        self.assertEqual(recv_frame(s)["code"], "frame_too_large")
        with self.assertRaises(ConnectionError):
            recv_frame(s)
        self.assertTrue(wait_until(lambda: not self.server.clients))

    def test_client_vanishing_mid_frame(self):
        s = self.raw_socket()
        s.sendall(encode_frame({"type": "LOGIN", "username": "a"})[:6])
        s.close()
        self.assertTrue(wait_until(lambda: not self.server.clients))

    def test_idle_client_is_kept(self):
        self.server.timeout = 0.2
        net = self.connect()
        time.sleep(0.6)
        self.assertTrue(net.connected)
        self.assertEqual(net.request({"type": "PING"})["code"],
                         "unsupported")


class ServerLifecycleTests(ServerTestCase):
    max_clients = 1

    def test_server_full(self):
        self.connect()
        self.assertTrue(wait_until(lambda: len(self.server.clients) == 1))
        lost = queue.Queue()
        second = NetworkClient("127.0.0.1", self.server.port)
        self.addCleanup(second.close)
        second.on_disconnect(lost.put)
        second.connect()
        self.assertEqual(second.inbound.get(timeout=3)["code"], "server_full")
        lost.get(timeout=3)

    def test_stop_disconnects_clients(self):
        lost = queue.Queue()
        net = self.connect()
        net.on_disconnect(lost.put)
        self.assertTrue(wait_until(lambda: len(self.server.clients) == 1))
        self.server.stop()
        lost.get(timeout=3)
        self.assertEqual(self.server.clients, set())
        self.assertIn("stopped", self.log)

    def test_port_in_use(self):
        with self.assertRaises(OSError):
            RelayServer(self.service, "127.0.0.1", self.server.port).start()


class ChatReplyAndReactionTests(ServerTestCase):
    def test_authenticated_public_key_lookup(self):
        alice = self.auth_client()
        alice.register("alice", PASSWORD, PASSWORD)
        alice_session = alice.login("alice", PASSWORD)
        bob = AuthClient(self.connect(), os.path.join(self.dir, "bob_client"))
        bob.register("bob", BOB_PASSWORD, BOB_PASSWORD)
        bob.login("bob", BOB_PASSWORD)
        reply = alice.transport.request({"type": "GET_PUBKEY", "username": "bob",
                                         "token": alice.login("alice", PASSWORD).token})
        self.assertEqual(reply["type"], "PUBKEY")
        self.assertEqual(reply["username"], "bob")
        self.assertTrue(reply["public_key"].startswith("-----BEGIN PUBLIC KEY-----"))
        self.assertEqual(len(reply["fingerprint"].replace(":", "")), 64)

    def test_replies_and_reactions_work_over_tcp_and_persist(self):
        alice = self.auth_client()
        alice.register("alice", PASSWORD, PASSWORD)
        alice_session = alice.login("alice", PASSWORD)

        bob_dir = os.path.join(self.dir, "bob_client")
        bob = AuthClient(self.connect(), bob_dir)
        bob.register("bob", BOB_PASSWORD, BOB_PASSWORD)
        bob_session = bob.login("bob", BOB_PASSWORD)

        original = alice.transport.request(signed_chat(
            alice_session, "alice", "bob", "Original message",
            "original-message"))
        self.assertEqual(original["type"], "CHAT_ACCEPTED")

        reply = bob.transport.request(signed_chat(
            bob_session, "bob", "alice", "This is a reply",
            "reply-message", "original-message"))
        self.assertEqual(reply["type"], "CHAT_ACCEPTED")

        reaction = bob.transport.request({
            "type": "REACT", "message_id": "original-message",
            "emoji": "👍", "token": bob_session.token
        })
        self.assertEqual(reaction["type"], "REACTION_UPDATED")

        history = alice.transport.request({
            "type": "GET_HISTORY", "username": "bob",
            "token": alice_session.token
        })
        messages = history["messages"]
        self.assertEqual(messages[1]["reply_to"], "original-message")
        self.assertEqual(messages[0]["reactions"][0]["emoji"], "👍")

    def test_reply_to_message_outside_conversation_is_rejected(self):
        alice = self.auth_client()
        alice.register("alice", PASSWORD, PASSWORD)
        alice_session = alice.login("alice", PASSWORD)
        bob = AuthClient(self.connect(), os.path.join(self.dir, "bob"))
        bob.register("bob", BOB_PASSWORD, BOB_PASSWORD)
        bob.login("bob", BOB_PASSWORD)
        charlie = AuthClient(self.connect(), os.path.join(self.dir, "charlie"))
        charlie.register("charlie", "Charlie#Pass2026", "Charlie#Pass2026")
        charlie_session = charlie.login("charlie", "Charlie#Pass2026")

        charlie.transport.request(signed_chat(
            charlie_session, "charlie", "bob", "Not in Alice conversation",
            "charlie-message"))
        rejected = alice.transport.request(signed_chat(
            alice_session, "alice", "bob", "Invalid reply",
            "bad-reply", "charlie-message"))
        self.assertEqual(rejected["type"], "ERROR")
        self.assertEqual(rejected["code"], "bad_request")

    def test_server_verifies_signed_chat_before_storage(self):
        alice = self.auth_client()
        alice.register("alice", PASSWORD, PASSWORD)
        session = alice.login("alice", PASSWORD)
        bob = AuthClient(self.connect(), os.path.join(self.dir, "bob"))
        bob.register("bob", BOB_PASSWORD, BOB_PASSWORD)
        bob.login("bob", BOB_PASSWORD)
        charlie = AuthClient(self.connect(), os.path.join(self.dir, "charlie"))
        charlie.register("charlie", "Charlie#Pass2026", "Charlie#Pass2026")
        charlie.login("charlie", "Charlie#Pass2026")

        valid = signed_chat(session, "alice", "bob", "original body", "sig-1")
        self.assertEqual(alice.transport.request(valid)["type"], "CHAT_ACCEPTED")

        body_changed = signed_chat(session, "alice", "bob", "another body", "sig-2")
        body_changed["text"] = "tampered body"
        wrong_recipient = signed_chat(session, "alice", "bob", "recipient test", "sig-3")
        wrong_recipient["to"] = "charlie"
        wrong_sender = signed_chat(session, "alice", "bob", "key test", "sig-4")
        wrong_key = generate_keypair()
        wrong_sender.update(sign_chat_message("alice", "bob", "sig-4", "key test", wrong_key))
        for packet in (body_changed, wrong_recipient, wrong_sender):
            reply = alice.transport.request(packet)
            self.assertEqual(reply["code"], "bad_signature")

        collision = signed_chat(session, "alice", "bob", "different", "sig-1")
        reply = alice.transport.request(collision)
        self.assertEqual(reply["code"], "bad_signature")
        history = alice.transport.request({"type": "GET_HISTORY", "username": "bob",
                                           "token": session.token})
        self.assertEqual([m["message_id"] for m in history["messages"]], ["sig-1"])


if __name__ == "__main__":
    unittest.main()
