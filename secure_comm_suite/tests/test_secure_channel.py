"""Tests for secure_channel.py (CSE461, Phase 4; SDD 4.6, Tables 12-13, 16).

Part 1: SEC record layer (encryption, tampering, replay, reflection).
Part 2: handshake and server-key pinning over a socket pair.
Part 3: the whole system over TCP, with an "attacker" proxy in the middle
        that records, replays and tampers with frames (demo steps 7 and 9).
"""

import base64
import json
import os
import queue
import shutil
import socket
import tempfile
import threading
import time
import unittest

from auth import authentication as auth
from auth.auth_client import AuthClient, AuthClientError
from crypto.errors import KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, generate_keypair
from net.network_client import (NetworkClient, ServerTransport, encode_frame,
                            recv_frame, send_frame)
from net.network_server import RelayServer
from net.secure_channel import (CLIENT_TO_SERVER, SERVER_TO_CLIENT, ChannelError,
                            ClientChannel, KnownServers, SecureChannel,
                            ServerChannel, ServerKeyChangedError)

PASSWORD = "Alice#Pass2026"
SERVER_KEY = generate_keypair()            # generated once for all tests
OTHER_KEY = generate_keypair()             # e.g. an attacker's server


def wait_until(condition, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


def channel_pair(key=b"k" * 16):
    client = SecureChannel(CLIENT_TO_SERVER, SERVER_TO_CLIENT)
    server = SecureChannel(SERVER_TO_CLIENT, CLIENT_TO_SERVER)
    client._set_key(key)
    server._set_key(key)
    return client, server


# ==========================================================================
# Part 1 - record layer
# ==========================================================================
class RecordLayerTests(unittest.TestCase):
    def setUp(self):
        self.client, self.server = channel_pair()

    def test_round_trip(self):
        msg = {"type": "LOGIN", "username": "alice", "password": PASSWORD}
        frame = self.client.wrap(msg)
        self.assertEqual(set(frame), {"type", "seq", "nonce", "ct", "tag"})
        self.assertEqual(frame["type"], "SEC")
        self.assertNotIn(PASSWORD, json.dumps(frame))
        self.assertNotIn("alice", json.dumps(frame))
        self.assertEqual(self.server.unwrap(frame), msg)

    def test_sequence_numbers_count_up(self):
        seqs = [self.client.wrap({"type": "PING"})["seq"] for _ in range(3)]
        self.assertEqual(seqs, [1, 2, 3])

    def test_both_directions(self):
        reply = self.server.wrap({"type": "AUTH_OK", "token": "t"})
        self.assertEqual(self.client.unwrap(reply)["token"], "t")

    def test_replay_rejected(self):
        frame = self.client.wrap({"type": "LOGIN"})
        self.server.unwrap(frame)
        with self.assertRaisesRegex(ChannelError, "replayed"):
            self.server.unwrap(frame)

    def test_older_frame_rejected(self):
        first = self.client.wrap({"type": "A"})
        second = self.client.wrap({"type": "B"})
        self.server.unwrap(second)
        with self.assertRaisesRegex(ChannelError, "replayed or old"):
            self.server.unwrap(first)

    def test_tampered_ciphertext_rejected(self):
        frame = self.client.wrap({"type": "LOGIN", "username": "alice"})
        ct = bytearray(base64.b64decode(frame["ct"]))
        ct[0] ^= 1                                  # flip one bit
        frame["ct"] = base64.b64encode(ct).decode()
        with self.assertRaisesRegex(ChannelError, "integrity"):
            self.server.unwrap(frame)

    def test_changed_sequence_number_rejected(self):
        frame = self.client.wrap({"type": "LOGIN"})
        frame["seq"] = 99                           # seq is in the AAD
        with self.assertRaisesRegex(ChannelError, "integrity"):
            self.server.unwrap(frame)

    def test_reflected_frame_rejected(self):
        frame = self.client.wrap({"type": "LOGOUT"})
        with self.assertRaisesRegex(ChannelError, "integrity"):
            self.client.unwrap(frame)               # sent back to sender

    def test_failed_frame_does_not_advance_counter(self):
        forged = self.client.wrap({"type": "X"})
        forged["seq"] = 50
        with self.assertRaises(ChannelError):
            self.server.unwrap(forged)
        good = self.client.wrap({"type": "Y"})      # seq 2 < 50: still OK
        self.assertEqual(self.server.unwrap(good)["type"], "Y")

    def test_wrong_key_rejected(self):
        other, _ = channel_pair(b"x" * 16)
        with self.assertRaises(ChannelError):
            self.server.unwrap(other.wrap({"type": "LOGIN"}))

    def test_plain_frame_after_handshake_rejected(self):
        with self.assertRaisesRegex(ChannelError, "unencrypted LOGIN"):
            self.server.unwrap({"type": "LOGIN", "username": "alice"})

    def test_malformed_sec_frames_rejected(self):
        good = self.client.wrap({"type": "PING"})
        bad = [dict(good, extra=1),
               {k: v for k, v in good.items() if k != "tag"},
               dict(good, seq="1"), dict(good, seq=0), dict(good, seq=True),
               dict(good, nonce="***"), dict(good, ct=5)]
        for frame in bad:
            with self.assertRaises(ChannelError):
                self.server.unwrap(frame)

    def test_not_established(self):
        fresh = SecureChannel(CLIENT_TO_SERVER, SERVER_TO_CLIENT)
        with self.assertRaises(ChannelError):
            fresh.wrap({"type": "PING"})

    def test_destroy_wipes_key(self):
        key_buffer = self.client._key
        self.client.destroy()
        self.assertEqual(bytes(key_buffer), bytes(16))
        self.assertFalse(self.client.established)
        with self.assertRaises(ChannelError):
            self.client.wrap({"type": "PING"})


# ==========================================================================
# Part 2 - handshake and pinning
# ==========================================================================
class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.known = KnownServers(self.dir)

    def run_handshake(self, client_channel, server_side):
        """server_side(sock) runs in a thread; returns its exception."""
        a, b = socket.socketpair()
        a.settimeout(3)
        b.settimeout(3)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        result = queue.Queue()

        def server():
            try:
                server_side(b)
                result.put(None)
            except Exception as exc:
                result.put(exc)
            finally:
                b.close()

        t = threading.Thread(target=server)
        t.start()
        try:
            client_channel.handshake(a)
        finally:
            a.close()
            t.join(5)
        return result.get_nowait()

    def test_handshake_agrees_on_a_key_and_pins(self):
        server = ServerChannel(SERVER_KEY)
        client = ClientChannel("srv:5050", self.known)
        self.assertIsNone(self.run_handshake(client, server.handshake))
        self.assertEqual(bytes(client._key), bytes(server._key))
        self.assertEqual(client.pin_status, "new")
        self.assertEqual(self.known.get("srv:5050"), fingerprint(SERVER_KEY))

        again = ClientChannel("srv:5050", self.known)
        self.run_handshake(again, ServerChannel(SERVER_KEY).handshake)
        self.assertEqual(again.pin_status, "match")
        self.assertNotEqual(bytes(again._key), bytes(client._key))  # fresh

    def test_changed_server_key_is_refused_before_sending(self):
        self.run_handshake(ClientChannel("srv:5050", self.known),
                           ServerChannel(SERVER_KEY).handshake)
        seen = []

        def impostor(sock):                      # a different server key
            seen.append(recv_frame(sock))        # HELLO
            send_frame(sock, {"type": "SERVER_HELLO", "version": 1,
                              "server_public_key":
                                  export_public(OTHER_KEY).decode()})
            try:
                seen.append(recv_frame(sock))    # CHANNEL_KEY must not come
            except ConnectionError:
                pass

        with self.assertRaises(ServerKeyChangedError) as ctx:
            self.run_handshake(ClientChannel("srv:5050", self.known),
                               impostor)
        self.assertEqual([f["type"] for f in seen], ["HELLO"])
        self.assertIn("WARNING", str(ctx.exception))
        self.assertIsInstance(ctx.exception, AuthClientError)   # GUI shows it
        self.assertEqual(self.known.get("srv:5050"),           # pin kept
                         fingerprint(SERVER_KEY))

    def test_expected_fingerprint(self):
        fp = fingerprint(SERVER_KEY)
        ok = ClientChannel("srv", expected_fingerprint=fp.replace(":", ""))
        self.run_handshake(ok, ServerChannel(SERVER_KEY).handshake)
        self.assertEqual(ok.pin_status, "expected")
        bad = ClientChannel("srv", expected_fingerprint=fp)
        with self.assertRaises(ServerKeyChangedError):
            self.run_handshake(bad, ServerChannel(OTHER_KEY).handshake)

    def test_server_without_private_key_cannot_confirm(self):
        """A man-in-the-middle can replay the real server's public key but
        cannot unwrap K_ch, so it cannot produce CHANNEL_OK."""
        def mitm(sock):
            recv_frame(sock)
            send_frame(sock, {"type": "SERVER_HELLO", "version": 1,
                              "server_public_key":
                                  export_public(SERVER_KEY).decode()})
            recv_frame(sock)                     # CHANNEL_KEY: unreadable
            fake, _ = channel_pair(os.urandom(16))
            fake._send_dir = SERVER_TO_CLIENT
            send_frame(sock, fake.wrap({"type": "CHANNEL_OK"}))

        with self.assertRaisesRegex(ChannelError, "integrity"):
            self.run_handshake(ClientChannel("srv", self.known), mitm)

    def test_bad_version(self):
        def old_server(sock):
            recv_frame(sock)
            send_frame(sock, {"type": "SERVER_HELLO", "version": 99,
                              "server_public_key":
                                  export_public(SERVER_KEY).decode()})
        with self.assertRaisesRegex(ChannelError, "version"):
            self.run_handshake(ClientChannel("srv", self.known), old_server)

    def test_server_refuses_client_without_hello(self):
        def plain_client_server_side(sock):
            ServerChannel(SERVER_KEY).handshake(sock)

        class PlainClient:
            def handshake(self, sock):
                send_frame(sock, {"type": "LOGIN", "username": "alice"})
                time.sleep(0.1)

        error = self.run_handshake(PlainClient(), plain_client_server_side)
        self.assertIsInstance(error, ChannelError)

    def test_damaged_known_servers_file_is_an_error(self):
        with open(self.known.path, "w") as f:
            f.write("{broken")
        with self.assertRaises(KeyLoadError):
            self.run_handshake(ClientChannel("srv", self.known),
                               ServerChannel(SERVER_KEY).handshake)

    def test_forget_allows_new_key(self):
        self.known.check("srv", fingerprint(SERVER_KEY))
        self.known.forget("srv")
        self.assertEqual(self.known.check("srv", fingerprint(OTHER_KEY)),
                         "new")


# ==========================================================================
# Part 3 - whole system over TCP, with an attacker in the middle
# ==========================================================================
def _hang_up(sock):
    """shutdown() before close(): close() alone does not tell the peer
    while another thread is still blocked reading the same socket."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


class AttackerProxy:
    """Sits between client and server and forwards every frame, like an
    attacker on the LAN. It records what it sees and can replay or tamper
    with one client->server frame (number `target`, counting from 0)."""

    def __init__(self, server_port, action=None, target=None):
        self.server_port = server_port
        self.action = action               # None, "replay" or "tamper"
        self.target = target
        self.captured = bytearray()        # everything on the wire
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            client, _ = self.listener.accept()
        except OSError:
            return
        server = socket.create_connection(("127.0.0.1", self.server_port))
        threading.Thread(target=self._client_to_server,
                         args=(client, server), daemon=True).start()
        self._server_to_client(server, client)

    def _client_to_server(self, client, server):
        n = 0
        try:
            while True:
                frame = recv_frame(client)
                data = encode_frame(frame)
                self.captured += data
                if n == self.target and self.action == "tamper":
                    ct = bytearray(base64.b64decode(frame["ct"]))
                    ct[-1] ^= 1
                    frame["ct"] = base64.b64encode(ct).decode()
                    data = encode_frame(frame)
                server.sendall(data)
                if n == self.target and self.action == "replay":
                    server.sendall(data)          # the same frame again
                n += 1
        except (ConnectionError, OSError):
            pass
        finally:
            _hang_up(server)

    def _server_to_client(self, server, client):
        try:
            while True:
                data = server.recv(65536)
                if not data:
                    break
                self.captured += data
                client.sendall(data)
        except OSError:
            pass
        finally:
            _hang_up(client)

    def close(self):
        self.listener.close()


class SystemTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.service = auth.AuthService(
            os.path.join(self.dir, "server_data", "users.json"))
        self.log = []
        self.server = RelayServer(
            self.service, "127.0.0.1", 0, logger=self.log.append,
            channel_factory=lambda: ServerChannel(SERVER_KEY)).start()
        self.addCleanup(self.server.stop)
        self.client_dir = os.path.join(self.dir, "client_data")
        self.known = KnownServers(self.client_dir)

    def secure_client(self, port=None):
        port = port or self.server.port
        t = ServerTransport(
            "127.0.0.1", port, timeout=3,
            channel_factory=lambda: ClientChannel(f"127.0.0.1:{port}",
                                                  self.known))
        self.addCleanup(t.close)
        return t

    def test_register_and_login_through_the_channel(self):
        client = AuthClient(self.secure_client(), self.client_dir)
        client.register("alice", PASSWORD, PASSWORD)
        self.assertEqual(client.login("alice", PASSWORD).username, "alice")
        self.assertTrue(any(line.startswith("secured") for line in self.log))

    def test_eavesdropper_sees_no_password_or_names(self):
        """Demo step 7: Wireshark shows only SEC frames with ciphertext."""
        proxy = AttackerProxy(self.server.port)
        self.addCleanup(proxy.close)
        client = AuthClient(self.secure_client(proxy.port), self.client_dir)
        client.register("alice", PASSWORD, PASSWORD)
        session = client.login("alice", PASSWORD)
        wire = bytes(proxy.captured)
        self.assertIn(b'"type":"SEC"', wire)
        for secret in (PASSWORD.encode(), b"alice", b"LOGIN", b"REGISTER",
                       b"AUTH_OK", session.token.encode()):
            self.assertNotIn(secret, wire)

    def test_replayed_frame_closes_the_connection(self):
        """Demo step 9: a captured frame sent again is rejected."""
        proxy = AttackerProxy(self.server.port, "replay", target=2)
        self.addCleanup(proxy.close)          # frames: HELLO, KEY, request
        t = self.secure_client(proxy.port)
        lost = queue.Queue()
        t.on_disconnect(lost.put)
        t.request({"type": "PING"})
        lost.get(timeout=5)
        self.assertTrue(wait_until(lambda: any(
            "channel check failed" in line for line in self.log)))

    def test_tampered_frame_closes_the_connection(self):
        proxy = AttackerProxy(self.server.port, "tamper", target=2)
        self.addCleanup(proxy.close)
        t = self.secure_client(proxy.port)
        with self.assertRaises(ConnectionError):
            t.request({"type": "PING"})
        self.assertTrue(wait_until(lambda: any(
            "channel check failed" in line for line in self.log)))

    def test_client_without_channel_is_refused(self):
        plain = NetworkClient("127.0.0.1", self.server.port, timeout=3)
        self.addCleanup(plain.close)
        plain.connect()
        self.assertEqual(plain.request({"type": "LOGIN"})["code"],
                         "handshake_failed")
        self.assertTrue(wait_until(lambda: not self.service.active_sessions()
                                   and not self.server.clients))

    def test_login_window_gets_the_server_key_warning(self):
        self.known.check(f"127.0.0.1:{self.server.port}",
                         fingerprint(OTHER_KEY))     # pinned a different key
        client = AuthClient(self.secure_client(), self.client_dir)
        with self.assertRaisesRegex(AuthClientError, "WARNING"):
            client.login("alice", PASSWORD)

    def test_channel_key_wiped_on_disconnect(self):
        channels = []

        def factory():
            channels.append(ClientChannel("s", self.known))
            return channels[-1]

        t = ServerTransport("127.0.0.1", self.server.port, timeout=3,
                            channel_factory=factory)
        t.request({"type": "PING"})
        key_buffer = channels[0]._key
        t.close()
        self.assertEqual(bytes(key_buffer), bytes(16))


if __name__ == "__main__":
    unittest.main()
