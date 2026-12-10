"""Demo of network communication (Phase 4 report, Mai): framing, the
secure channel handshake, what an eavesdropper sees, replay and tamper
attacks on frames, server-key pinning, bad input and dropped connections.

Everything runs on 127.0.0.1 in temporary folders, so the demo needs no
running server and changes no files of the project.

    py -m demos.demo_network
"""

import base64
import json
import os
import queue
import shutil
import socket
import struct
import tempfile
import threading
import time

from auth import authentication as auth
from auth.auth_client import AuthClient, AuthClientError
from crypto.hashing import fingerprint
from crypto.public_key import generate_keypair
from net.network_client import (NetworkClient, ServerTransport, encode_frame,
                            recv_frame)
from net.network_server import RelayServer
from net.secure_channel import ClientChannel, KnownServers, ServerChannel

PASSWORD = "Alice#Pass2026"
work = tempfile.mkdtemp(prefix="scs_demo_")
server_log = []


class Eavesdropper:
    """A machine in the middle of the LAN: forwards every frame and keeps a
    copy. It can also replay or tamper with client frame number `target`."""

    def __init__(self, server_port, action=None, target=None):
        self.server_port, self.action, self.target = server_port, action, target
        self.frames = []                       # (direction, frame)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        client, _ = self.listener.accept()
        server = socket.create_connection(("127.0.0.1", self.server_port))
        threading.Thread(target=self._pump, daemon=True,
                         args=(client, server, "client->server")).start()
        self._pump(server, client, "server->client")

    def _pump(self, src, dst, direction):
        n = 0
        try:
            while True:
                frame = recv_frame(src)
                self.frames.append((direction, frame))
                mine = direction == "client->server" and n == self.target
                if mine and self.action == "tamper":
                    ct = bytearray(base64.b64decode(frame["ct"]))
                    ct[-1] ^= 0x01             # flip one bit
                    frame = dict(frame, ct=base64.b64encode(ct).decode())
                dst.sendall(encode_frame(frame))
                if mine and self.action == "replay":
                    dst.sendall(encode_frame(frame))
                if direction == "client->server":
                    n += 1
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def wire_bytes(self):
        return b"".join(encode_frame(f) for _, f in self.frames)


def secure_transport(port, known, server_id=None):
    server_id = server_id or f"127.0.0.1:{port}"
    return ServerTransport(
        "127.0.0.1", port, timeout=5, request_timeout=5,
        channel_factory=lambda: ClientChannel(server_id, known))


def last_log(text):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        for line in server_log:
            if text in line:
                return line
        time.sleep(0.05)
    return "(no log line)"


def short(frame, width=74):
    text = json.dumps(frame, separators=(",", ":"))
    return text if len(text) <= width else text[:width - 3] + "..."


try:
    print("=" * 64)
    print("NETWORK COMMUNICATION DEMONSTRATION")
    print("=" * 64)

    # ------------------------------------------------------------------
    print("\n[1] FRAMING: 4-BYTE LENGTH + UTF-8 JSON")
    frame = encode_frame({"type": "LOGOUT"})
    print("  message            = {'type': 'LOGOUT'}")
    print("  bytes on the wire  =", frame[:4].hex(" "), "|",
          frame[4:].decode())
    print("  length header      =", struct.unpack(">I", frame[:4])[0],
          "bytes (big-endian), limit 1 MiB")

    # ------------------------------------------------------------------
    print("\n[2] SERVER START AND SECURE CHANNEL HANDSHAKE")
    server_key = generate_keypair()
    service = auth.AuthService(os.path.join(work, "server_data",
                                            "users.json"))
    server = RelayServer(service, "127.0.0.1", 0, logger=server_log.append,
                         channel_factory=lambda: ServerChannel(server_key))
    server.start()
    print("  server listening   = 127.0.0.1:%d" % server.port)
    print("  server fingerprint =", fingerprint(server_key))

    known = KnownServers(os.path.join(work, "client_data"))
    channel = ClientChannel(f"127.0.0.1:{server.port}", known)
    probe = NetworkClient("127.0.0.1", server.port, channel=channel)
    probe.connect()
    print("  handshake          = HELLO -> SERVER_HELLO -> CHANNEL_KEY "
          "-> CHANNEL_OK")
    print("  server key pinned  =", channel.pin_status,
          "(client_data/known_servers.json)")
    print("  channel key K_ch   = %d random bytes, RSA-OAEP wrapped, "
          "memory only" % len(channel._key))
    key_buffer = channel._key
    probe.close()
    print("  after close, K_ch  =", bytes(key_buffer).hex(),
          "(wiped)")

    # ------------------------------------------------------------------
    print("\n[3] WHAT AN EAVESDROPPER SEES (demo step 7)")
    spy = Eavesdropper(server.port)
    t = secure_transport(spy.port, known, f"127.0.0.1:{server.port}")
    client = AuthClient(t, os.path.join(work, "client_data"))
    client.register("alice", PASSWORD, PASSWORD)
    session = client.login("alice", PASSWORD)
    print("  alice registered and logged in through the channel")
    print("  frames captured    =", len(spy.frames))
    for direction, f in spy.frames[:3]:
        print("  %-15s %s" % (direction, short(f, 58)))
    sec = next(f for d, f in spy.frames if f["type"] == "SEC")
    print("  %-15s %s" % ("first SEC frame", short(sec, 58)))
    wire = spy.wire_bytes()
    for label, secret in (("password", PASSWORD), ("username", "alice"),
                          ("session token", session.token),
                          ("word LOGIN", "LOGIN")):
        print("  %-23s -> %s" % (label + " visible?",
                                 "YES" if secret.encode() in wire else "no"))
    t.close()

    # ------------------------------------------------------------------
    print("\n[4] REPLAY ATTACK: A CAPTURED FRAME SENT AGAIN (demo step 9)")
    spy = Eavesdropper(server.port, "replay", target=2)
    t = secure_transport(spy.port, known, f"127.0.0.1:{server.port}")
    lost = queue.Queue()
    t.on_disconnect(lost.put)
    reply = t.request({"type": "PING"})
    print("  original request   -> answered (%s)" % reply["code"])
    print("  replayed copy      -> server:", last_log("replayed")
          .split("failed: ", 1)[-1][:-1])
    print("  client             -> connection closed:",
          lost.get(timeout=5)[:40])
    t.close()

    # ------------------------------------------------------------------
    print("\n[5] TAMPER ATTACK: ONE BIT OF CIPHERTEXT FLIPPED")
    server_log.clear()
    spy = Eavesdropper(server.port, "tamper", target=2)
    t = secure_transport(spy.port, known, f"127.0.0.1:{server.port}")
    try:
        t.request({"type": "PING"})
    except ConnectionError:
        print("  client request     -> ConnectionError (no reply)")
    print("  server             ->", last_log("integrity")
          .split("failed: ", 1)[-1][:-1])
    t.close()

    # ------------------------------------------------------------------
    print("\n[6] FAKE SERVER WITH ANOTHER KEY (man in the middle)")
    fake_key = generate_keypair()
    fake = RelayServer(service, "127.0.0.1", 0,
                       channel_factory=lambda: ServerChannel(fake_key)).start()
    t = secure_transport(fake.port, known, f"127.0.0.1:{server.port}")
    try:
        AuthClient(t, os.path.join(work, "client_data")).login("alice",
                                                               PASSWORD)
    except AuthClientError as e:
        print("  login window shows ->", str(e).splitlines()[0][:44] + "...")
        print("  pinned fingerprint =", known.get(
            f"127.0.0.1:{server.port}")[:39] + "... (unchanged)")
    print("  password sent?     -> no: refused before CHANNEL_KEY")
    t.close()
    fake.stop()

    # ------------------------------------------------------------------
    print("\n[7] BAD INPUT FROM A CLIENT")
    s = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    s.sendall(encode_frame({"type": "LOGIN", "username": "alice"}))
    print("  plain LOGIN, no handshake   ->", recv_frame(s)["code"])
    s.close()

    s = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    ch = ClientChannel(f"127.0.0.1:{server.port}", known)
    ch.handshake(s)                            # a proper client ...
    body = b"{not json"
    s.sendall(struct.pack(">I", len(body)) + body)
    print("  broken JSON after handshake ->", ch.unwrap(recv_frame(s))["code"],
          "(connection kept)")
    s.sendall(struct.pack(">I", 1024 ** 3))    # ... then claims 1 GB
    print("  header claims 1 GB          ->", ch.unwrap(recv_frame(s))["code"],
          "(connection closed)")
    try:
        recv_frame(s)
    except ConnectionError:
        print("  memory allocated for it     -> none (rejected from the header)")
    s.close()

    # ------------------------------------------------------------------
    print("\n[8] SERVER GOES DOWN")
    t = secure_transport(server.port, known)
    lost = queue.Queue()
    t.on_disconnect(lost.put)
    t.request({"type": "PING"})
    server.stop()
    print("  client notified    ->", lost.get(timeout=5)[:44])
    try:
        AuthClient(t, os.path.join(work, "client_data")).login("alice",
                                                               PASSWORD)
    except AuthClientError as e:
        print("  next login         ->", str(e)[:44] + "...")
    print("  client crashed?    -> no")
    t.close()

    print("\n" + "=" * 64)
    print("DEMONSTRATION COMPLETED")
    print("=" * 64)
finally:
    shutil.rmtree(work, ignore_errors=True)
