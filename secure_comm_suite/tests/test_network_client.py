"""Tests for network_client.py (CSE461, Phase 4).

Part 1: framing (SDD 4.6).
Part 2: NetworkClient against a small fake server on 127.0.0.1.
Part 4: messaging (send_packet, get_public_key, token, NetworkSender).
Real sockets are used, so partial reads, closed connections and timeouts
behave exactly as on the network.
"""

import json
import queue
import socket
import struct
import threading
import time
import unittest

from auth.auth_client import AuthClient, AuthClientError
from net.network_client import (MAX_FRAME_BYTES, NetworkClient, NetworkSender,
                            ProtocolError, ServerRequestError,
                            ServerTransport, encode_frame, recv_frame,
                            send_frame)


class FramingTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.b.settimeout(2)

    def raw(self, data):
        self.a.sendall(data)

    # ---- normal operation (SRS 4.3, 5.3: no data loss) -------------------
    def test_round_trip(self):
        msg = {"type": "CHAT", "from": "alice", "to": "bob", "seq": 7,
               "nonce": "MZ0pW8eL==", "ciphertext": "bU1oQ3J5", "tag": "c2Vj"}
        send_frame(self.a, msg)
        self.assertEqual(recv_frame(self.b), msg)

    def test_header_is_4_byte_big_endian_length(self):
        frame = encode_frame({"type": "LOGOUT"})
        (length,) = struct.unpack(">I", frame[:4])
        self.assertEqual(length, len(frame) - 4)
        self.assertEqual(json.loads(frame[4:]), {"type": "LOGOUT"})

    def test_unicode_text(self):
        msg = {"type": "CHAT", "text": "مرحبا 👋"}
        send_frame(self.a, msg)
        self.assertEqual(recv_frame(self.b), msg)

    def test_many_frames_in_order(self):
        for i in range(200):
            send_frame(self.a, {"type": "CHAT", "seq": i})
        for i in range(200):
            self.assertEqual(recv_frame(self.b)["seq"], i)

    def test_frame_split_into_single_bytes(self):
        frame = encode_frame({"type": "LOGIN", "username": "alice"})

        def trickle():
            for byte in frame:
                self.a.sendall(bytes([byte]))

        t = threading.Thread(target=trickle)
        t.start()
        self.assertEqual(recv_frame(self.b)["username"], "alice")
        t.join()

    def test_two_frames_in_one_write(self):
        self.raw(encode_frame({"type": "A"}) + encode_frame({"type": "B"}))
        self.assertEqual(recv_frame(self.b)["type"], "A")
        self.assertEqual(recv_frame(self.b)["type"], "B")

    def test_large_frame_near_limit(self):
        payload = "x" * (MAX_FRAME_BYTES - 100)
        t = threading.Thread(target=send_frame,
                             args=(self.a, {"type": "FILE_CHUNK",
                                            "ciphertext": payload}))
        t.start()
        self.assertEqual(len(recv_frame(self.b)["ciphertext"]), len(payload))
        t.join()

    # ---- sending invalid messages (SRS 8) --------------------------------
    def test_send_refuses_non_dict(self):
        with self.assertRaises(TypeError):
            encode_frame(["LOGIN"])

    def test_send_refuses_missing_type(self):
        for msg in ({}, {"type": ""}, {"type": 5}):
            with self.assertRaises(ValueError):
                encode_frame(msg)

    def test_send_refuses_raw_bytes(self):
        with self.assertRaises(ValueError):      # must be Base64 first
            encode_frame({"type": "CHAT", "ciphertext": b"\x00\x01"})

    def test_send_refuses_oversized(self):
        with self.assertRaises(ValueError):
            encode_frame({"type": "CHAT", "ciphertext": "x" * MAX_FRAME_BYTES})

    # ---- receiving invalid frames (SDD Table 16, SRS 5.3) ---------------
    def test_oversized_length_rejected_before_reading_body(self):
        self.raw(struct.pack(">I", 1024 ** 3))   # claims 1 GB, sends nothing
        with self.assertRaisesRegex(ProtocolError, "limit"):
            recv_frame(self.b)

    def test_empty_frame_rejected(self):
        self.raw(struct.pack(">I", 0))
        with self.assertRaises(ProtocolError):
            recv_frame(self.b)

    def test_bad_json_rejected(self):
        body = b"{not json"
        self.raw(struct.pack(">I", len(body)) + body)
        with self.assertRaises(ProtocolError):
            recv_frame(self.b)

    def test_bad_utf8_rejected(self):
        body = b"\xff\xfe\xfd"
        self.raw(struct.pack(">I", len(body)) + body)
        with self.assertRaises(ProtocolError):
            recv_frame(self.b)

    def test_non_object_and_missing_type_rejected(self):
        for body in (b"[1,2]", b'"LOGIN"', b'{"user":"a"}', b'{"type":3}'):
            self.raw(struct.pack(">I", len(body)) + body)
            with self.assertRaises(ProtocolError):
                recv_frame(self.b)

    # ---- connection problems (SRS 5.3, UC-07) ---------------------------
    def test_peer_closed(self):
        self.a.close()
        with self.assertRaises(ConnectionError):
            recv_frame(self.b)

    def test_peer_closed_mid_frame(self):
        self.raw(encode_frame({"type": "CHAT", "text": "hello"})[:7])
        self.a.close()
        with self.assertRaisesRegex(ConnectionError, "middle"):
            recv_frame(self.b)

    def test_idle_timeout_is_timeout(self):
        self.b.settimeout(0.2)
        with self.assertRaises(TimeoutError):
            recv_frame(self.b)
        # the stream is still usable afterwards
        send_frame(self.a, {"type": "PING"})
        self.assertEqual(recv_frame(self.b)["type"], "PING")

    def test_stall_mid_frame_is_connection_error(self):
        self.b.settimeout(0.2)
        self.raw(encode_frame({"type": "CHAT", "text": "hello"})[:7])
        with self.assertRaisesRegex(ConnectionError, "middle"):
            recv_frame(self.b)


# ==========================================================================
# Part 2 - NetworkClient
# ==========================================================================
class FakeServer:
    """Accepts one client and runs handler(conn, server) in a thread.
    Every frame it receives is also kept in self.received."""

    def __init__(self, handler):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.handler = handler
        self.received = []
        self.conn = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.conn, _ = self.listener.accept()
            self.conn.settimeout(5)
            self.handler(self.conn, self)
        except OSError:
            pass

    def recv(self):
        frame = recv_frame(self.conn)
        self.received.append(frame)
        return frame

    def close(self):
        for s in (self.conn, self.listener):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self.thread.join(timeout=2)


def reply_to_each(make_reply):
    """Handler: answer every request with make_reply(request)."""
    def handler(conn, server):
        while True:
            try:
                req = server.recv()
            except (ConnectionError, OSError, ProtocolError):
                return
            reply = make_reply(req)
            if reply is not None:
                send_frame(conn, reply)
    return handler


class NetworkClientTests(unittest.TestCase):
    def start(self, handler, **client_args):
        self.server = FakeServer(handler)
        self.addCleanup(self.server.close)
        self.client = NetworkClient("127.0.0.1", self.server.port,
                                    **client_args)
        self.addCleanup(self.client.close)
        self.lost = queue.Queue()
        self.client.on_disconnect(self.lost.put)
        return self.client.connect()

    # ---- request / reply -------------------------------------------------
    def test_request_gets_reply(self):
        c = self.start(reply_to_each(
            lambda r: {"type": "AUTH_OK", "token": "t-" + r["username"]}))
        reply = c.request({"type": "LOGIN", "username": "alice",
                           "password": "x"})
        self.assertEqual(reply, {"type": "AUTH_OK", "token": "t-alice"})
        self.assertEqual(self.server.received[0]["type"], "LOGIN")

    def test_many_requests_in_a_row(self):
        c = self.start(reply_to_each(
            lambda r: {"type": "PUBKEY", "n": r["n"]}))
        for i in range(100):
            self.assertEqual(c.request({"type": "GET_PUBKEY", "n": i})["n"],
                             i)

    def test_requests_from_several_threads_get_their_own_reply(self):
        c = self.start(reply_to_each(
            lambda r: {"type": "PUBKEY", "n": r["n"]}))
        errors = []

        def worker(base):
            for i in range(base, base + 30):
                if c.request({"type": "GET_PUBKEY", "n": i})["n"] != i:
                    errors.append(i)

        threads = [threading.Thread(target=worker, args=(k * 100,))
                   for k in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    # ---- pushed messages go to the inbound queue -------------------------
    def test_pushed_message_goes_to_inbound(self):
        def handler(conn, server):
            send_frame(conn, {"type": "CHAT", "from": "bob", "seq": 1})
            server.recv()
        c = self.start(handler)
        self.assertEqual(c.inbound.get(timeout=2)["from"], "bob")

    def test_push_before_reply_is_not_taken_as_reply(self):
        def handler(conn, server):
            server.recv()
            send_frame(conn, {"type": "KEY_SHARE", "from": "bob"})
            send_frame(conn, {"type": "AUTH_OK", "token": "t"})
        c = self.start(handler)
        self.assertEqual(c.request({"type": "LOGIN"})["type"], "AUTH_OK")
        self.assertEqual(c.inbound.get(timeout=2)["type"], "KEY_SHARE")

    def test_unrequested_error_goes_to_inbound(self):
        def handler(conn, server):
            send_frame(conn, {"type": "ERROR", "code": "no_such_user",
                              "message": "bob is offline"})
            server.recv()
        c = self.start(handler)
        self.assertEqual(c.inbound.get(timeout=2)["code"], "no_such_user")

    def test_send_without_reply(self):
        got = queue.Queue()

        def handler(conn, server):
            for _ in range(3):
                got.put(server.recv())
        c = self.start(handler)
        for i in range(3):
            c.send({"type": "CHAT", "seq": i})
        self.assertEqual([got.get(timeout=2)["seq"] for _ in range(3)],
                         [0, 1, 2])

    def test_concurrent_sends_never_mix_frames(self):
        count = queue.Queue()

        def handler(conn, server):
            n = 0
            try:
                while True:
                    server.recv()            # ProtocolError if frames mixed
                    n += 1
            except (ConnectionError, OSError, ProtocolError):
                count.put(n)
        c = self.start(handler)
        text = "y" * 5000

        def worker():
            for i in range(100):
                c.send({"type": "CHAT", "text": text, "seq": i})

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        c.close()
        self.assertEqual(count.get(timeout=5), 500)

    def test_idle_longer_than_socket_timeout_stays_connected(self):
        def handler(conn, server):
            time.sleep(0.6)                  # silence > socket timeout
            reply_to_each(lambda r: {"type": "LOGOUT_OK"})(conn, server)
        c = self.start(handler, timeout=0.2)
        time.sleep(0.7)
        self.assertTrue(c.connected)
        self.assertEqual(c.request({"type": "LOGOUT"})["type"], "LOGOUT_OK")
        self.assertTrue(self.lost.empty())

    # ---- failures (SRS 5.3, UC-07) --------------------------------------
    def test_server_not_running(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()                            # nothing listens on port
        # Linux refuses at once; Windows retries ~2 s and may time out.
        # Either way the client must report ConnectionError.
        with self.assertRaisesRegex(ConnectionError, "Could not connect"):
            NetworkClient("127.0.0.1", port, timeout=1).connect()

    def test_request_before_connect(self):
        with self.assertRaises(ConnectionError):
            NetworkClient().request({"type": "LOGIN"})

    def test_server_closes_while_request_waits(self):
        def handler(conn, server):
            server.recv()
            conn.close()                     # no reply
        c = self.start(handler)
        start = time.monotonic()
        with self.assertRaises(ConnectionError):
            c.request({"type": "LOGIN"})
        self.assertLess(time.monotonic() - start, 2)   # woken at once
        self.assertFalse(c.connected)
        self.lost.get(timeout=2)

    def test_server_closes_while_idle_calls_listener_once(self):
        c = self.start(lambda conn, server: conn.close())
        reason = self.lost.get(timeout=2)
        self.assertIn("closed", reason)
        self.assertFalse(c.connected)
        with self.assertRaises(ConnectionError):
            c.request({"type": "LOGIN"})
        time.sleep(0.2)
        self.assertTrue(self.lost.empty())   # reported only once

    def test_no_reply_times_out_and_closes(self):
        def handler(conn, server):
            server.recv()
            time.sleep(1)                    # never answers
        c = self.start(handler, request_timeout=0.3)
        with self.assertRaises(TimeoutError):
            c.request({"type": "LOGIN"})
        self.assertFalse(c.connected)        # a late reply cannot be
        self.lost.get(timeout=2)             # mistaken for the next one

    def test_invalid_frame_from_server_disconnects(self):
        def handler(conn, server):
            conn.sendall(struct.pack(">I", 1024 ** 3))
            time.sleep(1)
        c = self.start(handler)
        self.assertIn("invalid data", self.lost.get(timeout=2))
        self.assertFalse(c.connected)

    def test_bad_listener_does_not_break_disconnect(self):
        def handler(conn, server):
            conn.close()
        server = FakeServer(handler)
        self.addCleanup(server.close)
        c = NetworkClient("127.0.0.1", server.port)
        self.addCleanup(c.close)
        lost = queue.Queue()
        c.on_disconnect(lambda reason: 1 / 0)
        c.on_disconnect(lost.put)
        c.connect()
        lost.get(timeout=2)

    def test_close_is_quiet_and_idempotent(self):
        c = self.start(reply_to_each(lambda r: {"type": "LOGOUT_OK"}))
        receiver = c._receiver
        c.close()
        c.close()
        self.assertFalse(c.connected)
        self.assertFalse(receiver.is_alive())
        time.sleep(0.2)
        self.assertTrue(self.lost.empty())   # deliberate close: no event
        with self.assertRaises(ConnectionError):
            c.send({"type": "CHAT"})
        with self.assertRaises(RuntimeError):
            c.connect()

    def test_close_from_disconnect_callback(self):
        def handler(conn, server):
            conn.close()
        server = FakeServer(handler)
        self.addCleanup(server.close)
        c = NetworkClient("127.0.0.1", server.port)
        done = queue.Queue()
        c.on_disconnect(lambda reason: (c.close(), done.put(True)))
        c.connect()
        self.assertTrue(done.get(timeout=2))   # no deadlock

    def test_bad_message_is_refused_before_sending(self):
        c = self.start(reply_to_each(lambda r: {"type": "AUTH_OK"}))
        with self.assertRaises(ValueError):
            c.send({"type": "CHAT", "ciphertext": b"raw"})
        self.assertTrue(c.connected)

    # ---- secure channel hook ---------------------------------------------
    def test_channel_wraps_and_unwraps(self):
        class FakeChannel:
            def wrap(self, message):
                return {"type": "SEC", "inner": message}

            def unwrap(self, frame):
                return frame["inner"]

        def handler(conn, server):
            req = server.recv()
            send_frame(conn, {"type": "SEC", "inner": {
                "type": "AUTH_OK", "token": req["inner"]["username"]}})
        c = self.start(handler, channel=FakeChannel())
        self.assertEqual(c.request({"type": "LOGIN", "username": "alice"}),
                         {"type": "AUTH_OK", "token": "alice"})
        self.assertEqual(self.server.received[0]["type"], "SEC")

    def test_channel_failure_disconnects(self):
        class BadChannel:
            def wrap(self, message):
                return message

            def unwrap(self, frame):
                raise ValueError("tag check failed")

        def handler(conn, server):
            send_frame(conn, {"type": "SEC"})
            time.sleep(1)
        c = self.start(handler, channel=BadChannel())
        self.assertIn("channel check failed", self.lost.get(timeout=2))

    # ---- works as AuthClient's transport ---------------------------------
    def test_auth_client_shows_server_message(self):
        c = self.start(reply_to_each(lambda r: {
            "type": "AUTH_FAIL", "reason": "login_failed",
            "message": "Invalid username or password"}))
        with self.assertRaisesRegex(AuthClientError, "Invalid username"):
            AuthClient(c).login("alice", "wrong")

    def test_auth_client_reports_dropped_connection(self):
        c = self.start(lambda conn, server: conn.close())
        self.lost.get(timeout=2)
        with self.assertRaisesRegex(AuthClientError, "Could not reach"):
            AuthClient(c).login("alice", "pw")


# ==========================================================================
# Part 4 - messaging
# ==========================================================================
CHAT = {"type": "CHAT", "to": "bob", "seq": 1, "nonce": "bm9uY2U=",
        "ciphertext": "Y2lwaGVy", "tag": "dGFn"}


class MessagingTests(unittest.TestCase):
    def start(self, handler):
        self.server = FakeServer(handler)
        self.addCleanup(self.server.close)
        self.transport = ServerTransport("127.0.0.1", self.server.port,
                                         timeout=2, request_timeout=2)
        self.addCleanup(self.transport.close)
        return self.transport

    def collecting_server(self, reply=None):
        """Handler that answers requests with reply(req) (or nothing) and
        puts every frame it receives into self.got."""
        self.got = queue.Queue()

        def handler(conn, server):
            try:
                while True:
                    req = server.recv()
                    self.got.put(req)
                    if reply is not None:
                        answer = reply(req)
                        if answer is not None:
                            send_frame(conn, answer)
            except (ConnectionError, OSError, ProtocolError):
                pass
        return handler

    # ---- session token ---------------------------------------------------
    def test_token_added_after_login(self):
        t = self.start(self.collecting_server(
            lambda r: {"type": "AUTH_OK"} if r["type"] != "CHAT" else None))
        t.request({"type": "LOGIN", "username": "alice", "password": "p"})
        t.set_token("tok-1")
        t.send_packet(CHAT)
        t.request({"type": "LOGOUT", "token": "own"})
        t.request({"type": "REGISTER", "username": "x"})
        frames = [self.got.get(timeout=2) for _ in range(4)]
        self.assertNotIn("token", frames[0])               # LOGIN
        self.assertEqual(frames[1]["token"], "tok-1")      # CHAT
        self.assertEqual(frames[2]["token"], "own")        # not replaced
        self.assertNotIn("token", frames[3])               # REGISTER
        self.assertNotIn("token", CHAT)                    # caller's dict
                                                           # unchanged

    def test_token_forgotten_when_connection_drops(self):
        t = self.start(lambda conn, server: (time.sleep(0.2),
                                             conn.close()))
        lost = queue.Queue()
        t.on_disconnect(lost.put)
        t.set_token("tok-1")
        t.connection()
        lost.get(timeout=2)
        self.assertFalse(t.has_token)

    # ---- send_packet -----------------------------------------------------
    def test_send_packet_delivers(self):
        t = self.start(self.collecting_server(lambda r: {"type": "AUTH_OK"}
                                              if r["type"] == "LOGIN"
                                              else None))
        t.request({"type": "LOGIN"})
        t.send_packet(CHAT)
        t.send_packet({"type": "KEY_SHARE", "to": "bob", "nonce": "x"})
        t.send_packet({"type": "FILE_CHUNK", "to": "bob", "index": 0})
        self.got.get(timeout=2)
        self.assertEqual([self.got.get(timeout=2)["type"] for _ in range(3)],
                         ["CHAT", "KEY_SHARE", "FILE_CHUNK"])

    def test_send_packet_refuses_invalid_packets(self):
        t = self.start(self.collecting_server(lambda r: {"type": "AUTH_OK"}))
        t.request({"type": "LOGIN"})
        bad = [["CHAT"], dict(CHAT, type="LOGIN"), dict(CHAT, type=None),
               {k: v for k, v in CHAT.items() if k != "to"},
               dict(CHAT, to=""), dict(CHAT, to=5), dict(CHAT, to="x" * 65),
               dict(CHAT, ciphertext=b"raw bytes"),
               dict(CHAT, ciphertext="x" * MAX_FRAME_BYTES)]
        for packet in bad:
            with self.assertRaises((ValueError, TypeError)):
                t.send_packet(packet)

    def test_send_never_opens_a_new_connection(self):
        t = self.start(self.collecting_server())
        with self.assertRaisesRegex(ConnectionError, "Not connected"):
            t.send_packet(CHAT)
        self.assertIsNone(t.client)

    # ---- get_public_key --------------------------------------------------
    def test_get_public_key(self):
        t = self.start(self.collecting_server(lambda r: {
            "type": "PUBKEY", "username": "bob", "public_key": "PEM",
            "fingerprint": "AB:CD"}))
        t.set_token("tok")
        self.assertEqual(t.get_public_key("bob"),
                         {"username": "bob", "public_key": "PEM",
                          "fingerprint": "AB:CD"})
        req = self.got.get(timeout=2)
        self.assertEqual(req, {"type": "GET_PUBKEY", "username": "bob",
                               "token": "tok"})

    def test_get_public_key_error_reply(self):
        t = self.start(self.collecting_server(lambda r: {
            "type": "ERROR", "code": "unknown_user",
            "message": "No such user"}))
        with self.assertRaises(ServerRequestError) as ctx:
            t.get_public_key("nobody")
        self.assertEqual(ctx.exception.code, "unknown_user")
        self.assertEqual(str(ctx.exception), "No such user")

    def test_get_public_key_bad_replies(self):
        replies = iter([
            {"type": "PUBKEY", "username": "eve", "public_key": "P",
             "fingerprint": "F"},                       # another user
            {"type": "PUBKEY", "username": "bob", "public_key": "P"},
            {"type": "AUTH_OK"},                        # wrong type
        ])
        t = self.start(self.collecting_server(lambda r: next(replies)))
        for _ in range(3):
            with self.assertRaises(ServerRequestError) as ctx:
                t.get_public_key("bob")
            self.assertEqual(ctx.exception.code, "bad_reply")

    def test_get_public_key_checks_username(self):
        t = self.start(self.collecting_server())
        with self.assertRaises(ValueError):
            t.get_public_key("")

    # ---- one inbound queue across reconnects -----------------------------
    def test_inbound_survives_reconnect(self):
        def push(text):
            def handler(conn, server):
                server.recv()
                send_frame(conn, {"type": "AUTH_OK"})
                send_frame(conn, dict(CHAT, text=text))
                time.sleep(0.2)
                conn.close()
            return handler

        servers = [FakeServer(push("first")), FakeServer(push("second"))]
        for srv in servers:
            self.addCleanup(srv.close)
        ports = iter(srv.port for srv in servers)
        t = ServerTransport(client_factory=lambda: NetworkClient(
            "127.0.0.1", next(ports), timeout=2))
        self.addCleanup(t.close)
        lost = queue.Queue()
        t.on_disconnect(lost.put)

        inbound = t.inbound                 # the pipeline keeps this one
        t.request({"type": "LOGIN"})
        self.assertEqual(inbound.get(timeout=2)["text"], "first")
        lost.get(timeout=2)
        t.request({"type": "LOGIN"})        # reconnects to the 2nd server
        self.assertEqual(inbound.get(timeout=2)["text"], "second")

    # ---- NetworkSender (SDD Table 3) -------------------------------------
    def test_network_sender_sends_in_order(self):
        t = self.start(self.collecting_server(lambda r: {"type": "AUTH_OK"}
                                              if r["type"] == "LOGIN"
                                              else None))
        t.request({"type": "LOGIN"})
        self.got.get(timeout=2)
        sender = NetworkSender(t)
        sender.start()
        for i in range(1, 51):
            sender.outbound.put(dict(CHAT, seq=i))
        sender.stop()
        self.assertFalse(sender.is_alive())
        self.assertEqual([self.got.get(timeout=2)["seq"] for _ in range(50)],
                         list(range(1, 51)))

    def test_network_sender_reports_failures_and_keeps_going(self):
        t = self.start(self.collecting_server(lambda r: {"type": "AUTH_OK"}
                                              if r["type"] == "LOGIN"
                                              else None))
        failed = queue.Queue()
        sender = NetworkSender(t, on_error=lambda p, e: failed.put((p, e)))
        sender.start()
        self.addCleanup(sender.stop)

        sender.outbound.put(CHAT)                    # not connected yet
        packet, error = failed.get(timeout=2)
        self.assertIsInstance(error, ConnectionError)

        t.request({"type": "LOGIN"})
        self.got.get(timeout=2)
        sender.outbound.put({"type": "LOGIN"})       # invalid packet
        self.assertIsInstance(failed.get(timeout=2)[1], ValueError)
        sender.outbound.put(dict(CHAT, seq=9))       # still working
        self.assertEqual(self.got.get(timeout=2)["seq"], 9)

    def test_bad_error_callback_does_not_stop_sender(self):
        t = self.start(self.collecting_server())
        sender = NetworkSender(t, on_error=lambda p, e: 1 / 0)
        sender.start()
        sender.outbound.put(CHAT)
        sender.outbound.put(CHAT)
        sender.stop()
        self.assertFalse(sender.is_alive())


if __name__ == "__main__":
    unittest.main()
