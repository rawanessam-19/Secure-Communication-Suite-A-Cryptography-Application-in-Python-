"""
network_client.py - TCP message sending and receiving (CSE461, Phase 4;
SDD Section 4.6 and Tables 3 and 13; SRS 4.3, 5.3 and Section 8)

Part 1 - framing: send_frame / recv_frame (below)
Part 2 - NetworkClient: the client's TCP connection (after the framing)
Part 3 - ServerTransport: what main_client.py uses
Part 4 - messaging: send_packet / get_public_key / NetworkSender (at the end)

Every message on the TCP connection is one frame (SDD 4.6):

    +----------------------+------------------------------------+
    | length: 4 bytes      | body: UTF-8 JSON object            |
    | unsigned, big-endian | {"type": "...", ...}               |
    +----------------------+------------------------------------+

    send_frame(sock, message)  writes one frame
    recv_frame(sock)           reads exactly one frame -> dict

Binary fields (keys, nonces, ciphertext, tags, signatures) are Base64
strings inside the JSON, so a frame is always plain text.

Frames larger than MAX_FRAME_BYTES (1 MiB) are refused in both directions,
so a peer cannot make us allocate a huge buffer (SDD Table 16, "1 GB
frame"). TCP is a byte stream, not a message stream: one recv() may return
part of a frame or parts of two frames, so recv_exact() keeps reading until
it has exactly the number of bytes asked for (SRS 5.3: no data loss).
"""

import json
import queue
import socket
import struct
import threading

MAX_FRAME_BYTES = 1024 * 1024          # 1 MiB (SDD 4.6)
HEADER = struct.Struct(">I")           # 4-byte unsigned big-endian length


class ProtocolError(Exception):
    """The peer sent something that is not a valid frame (oversized, empty,
    not JSON, or not an object with a "type")."""


class FrameTooLargeError(ProtocolError):
    """The length header is over MAX_FRAME_BYTES. The body was not read, so
    the stream is out of step and the connection must be closed. For any
    other ProtocolError the whole frame was read, so the next frame starts
    at the right place and the connection can continue (SDD 4.6: discard
    and answer with ERROR)."""


# ---- encoding ------------------------------------------------------------
def encode_frame(message):
    """Return the bytes of one frame for a message dict."""
    if not isinstance(message, dict):
        raise TypeError("a message must be a dict")
    if not isinstance(message.get("type"), str) or not message["type"]:
        raise ValueError('a message needs a non-empty "type" field')
    try:
        body = json.dumps(message, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        # e.g. raw bytes in a field: they must be Base64-encoded first
        raise ValueError(f"message cannot be sent as JSON: {exc}") from None
    if len(body) > MAX_FRAME_BYTES:
        raise ValueError(f"message is {len(body)} bytes; the limit is "
                         f"{MAX_FRAME_BYTES}")
    return HEADER.pack(len(body)) + body


def decode_body(body):
    """Turn a frame body back into a message dict, or raise ProtocolError."""
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ProtocolError("frame is not valid UTF-8 JSON") from None
    if not isinstance(message, dict):
        raise ProtocolError("frame is not a JSON object")
    if not isinstance(message.get("type"), str) or not message["type"]:
        raise ProtocolError('frame has no "type" field')
    return message


# ---- socket I/O ----------------------------------------------------------
def send_frame(sock, message):
    """Send one message. sendall() writes every byte or raises OSError.
    If several threads share one socket, the caller must hold a lock, or
    two frames could be interleaved."""
    sock.sendall(encode_frame(message))


def recv_exact(sock, count, idle_ok=False):
    """Read exactly count bytes. Raises ConnectionError if the peer closes
    the connection first.

    A socket timeout before the first byte is passed on as TimeoutError
    only when idle_ok is True (nothing was sent yet: the line is just
    idle). A timeout after part of a frame has been read is a
    ConnectionError: the bytes already read would be lost and every later
    frame would be read from the wrong position."""
    buffer = bytearray()
    while len(buffer) < count:
        try:
            chunk = sock.recv(min(count - len(buffer), 65536))
        except TimeoutError:
            if idle_ok and not buffer:
                raise
            raise ConnectionError("timed out in the middle of a frame") \
                from None
        if not chunk:
            if buffer:
                raise ConnectionError("connection closed in the middle of "
                                      "a frame")
            raise ConnectionError("connection closed by the peer")
        buffer += chunk
    return bytes(buffer)


def recv_frame(sock):
    """Read one frame and return the message dict.

    Raises ConnectionError if the peer closed the connection (or stalled
    mid-frame), ProtocolError if the frame is invalid, TimeoutError if no
    frame started before the socket timeout. The length is checked before
    the body is read, so an oversized frame never allocates memory."""
    (length,) = HEADER.unpack(recv_exact(sock, HEADER.size, idle_ok=True))
    if length == 0:
        raise ProtocolError("empty frame")
    if length > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"frame of {length} bytes is over the "
                                 f"{MAX_FRAME_BYTES}-byte limit")
    return decode_body(recv_exact(sock, length))


# ==========================================================================
# Part 2 - NetworkClient
# ==========================================================================
"""
One TCP connection from the client to the relay server (SDD Table 3).

    client = NetworkClient("127.0.0.1", 5050).connect()
    reply = client.request({"type": "LOGIN", ...})   # waits for the reply
    client.send({"type": "CHAT", ...})               # no reply expected
    message = client.inbound.get()                   # CHAT, KEY_SHARE, ...
    client.close()

request() and close() work like LocalTransport in auth/auth_client.py, so
AuthClient can use a NetworkClient without any change.

Threads
    NetworkReceiver (one daemon thread, started by connect()) reads every
    frame and sorts it:
      - replies (REPLY_TYPES) go to the request() that is waiting;
      - everything else the server pushes (CHAT, KEY_SHARE, FILE_CHUNK,
        an ERROR nobody asked for) goes to the inbound queue, which the
        DecryptionWorker / controller reads.
    Sending runs in the caller's thread (GUI background runner or the
    NetworkSender of the pipeline). A lock makes sure two threads never
    write into each other's frames.

Request / reply matching
    The protocol (SDD Table 13) has no request id, so only one request may
    be waiting at a time (a lock), and the server answers in order. If the
    reply does not come within REQUEST_TIMEOUT the connection is closed:
    a late reply would otherwise be taken as the answer to the next
    request.

Errors (SRS 5.3, UC-07: no crash on a dropped connection)
    request() raises ConnectionError or TimeoutError (both OSError), which
    AuthClient turns into "Could not reach the server". When the
    connection drops, the waiting request() is woken at once and every
    on_disconnect callback is called with the reason. close() does not
    call them: the caller already knows.

Secure channel hook
    channel is an optional object with wrap(message) -> frame and
    unwrap(frame) -> message, and optionally handshake(sock), which
    connect() runs before anything else, and destroy(), called when the
    connection closes. secure_channel.ClientChannel provides all four
    (SEC frames under K_ch, SDD 4.6). Without a channel, messages are sent
    as they are (used by the tests only).
"""

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050            # SDD 6.1
SOCKET_TIMEOUT = 30            # seconds (SDD 4.6)
REQUEST_TIMEOUT = 30           # seconds to wait for a reply

# Server -> client messages that answer a request (SDD Table 13 and
# auth/auth_requests.py). ERROR is a reply only while a request is waiting.
REPLY_TYPES = frozenset({"AUTH_OK", "AUTH_FAIL", "REGISTER_OK", "LOGOUT_OK",
                         "PUBKEY", "HISTORY", "CHAT_ACCEPTED", "REACTION_UPDATED",
                         "MESSAGE_DELETED", "ERROR"})


class _Disconnected:
    """Put in the reply queue to wake a waiting request() on disconnect."""

    def __init__(self, reason):
        self.reason = reason


class NetworkClient:
    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT,
                 timeout=SOCKET_TIMEOUT, request_timeout=REQUEST_TIMEOUT,
                 channel=None, inbound=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.request_timeout = request_timeout
        self.channel = channel
        # pushed messages for the app; ServerTransport passes one shared
        # queue so nothing is missed across reconnects
        self.inbound = inbound if inbound is not None else queue.Queue()

        self._sock = None
        self._receiver = None
        self._replies = queue.Queue()
        self._send_lock = threading.Lock()     # one frame at a time
        self._request_lock = threading.Lock()  # one request at a time
        self._state_lock = threading.Lock()
        self._waiting = False                  # a request() wants a reply
        self._connected = False
        self._closing = False
        self._listeners = []
        self.disconnect_reason = None

    # ---- state -----------------------------------------------------------
    @property
    def connected(self):
        with self._state_lock:
            return self._connected

    def on_disconnect(self, callback):
        """callback(reason) is called once, from the receiver thread, when
        the connection drops (not when close() is called)."""
        self._listeners.append(callback)

    # ---- connecting ------------------------------------------------------
    def connect(self):
        """Open the TCP connection and start the receiver thread.
        Returns self.

        Raises ConnectionError if the server cannot be reached. The OS
        error underneath differs by platform (Linux refuses a closed port
        at once; Windows retries for about 2 s and may time out first), so
        it is always reported as ConnectionError, with the original error
        kept as __cause__."""
        with self._state_lock:
            if self._connected:
                raise RuntimeError("already connected")
            if self._closing:
                raise RuntimeError("a closed NetworkClient cannot be reused")
        try:
            sock = socket.create_connection((self.host, self.port),
                                            timeout=self.timeout)
        except OSError as exc:
            raise ConnectionError(
                f"Could not connect to the server at {self.host}:{self.port}"
                f" ({str(exc) or type(exc).__name__})") from exc
        sock.settimeout(self.timeout)
        if self.channel is not None and hasattr(self.channel, "handshake"):
            # secure channel: runs before the receiver thread exists, so the
            # handshake frames are read here and not routed anywhere
            try:
                self.channel.handshake(sock)
            except BaseException as exc:
                sock.close()
                self._destroy_channel()
                if isinstance(exc, (OSError, ProtocolError)):
                    raise ConnectionError(
                        f"Secure connection to {self.host}:{self.port} "
                        f"failed ({exc})") from exc
                raise          # e.g. ServerKeyChangedError: shown as is
        with self._state_lock:
            self._sock = sock
            self._connected = True
        self._receiver = threading.Thread(target=self._receive_loop,
                                          name="NetworkReceiver", daemon=True)
        self._receiver.start()
        return self

    # ---- sending ---------------------------------------------------------
    def send(self, message):
        """Send one message that gets no direct reply (CHAT, KEY_SHARE...).
        Raises ConnectionError if not connected or the write fails, and
        TypeError/ValueError for a message that cannot be framed."""
        frame = self.channel.wrap(message) if self.channel else message
        data = encode_frame(frame)              # validate before locking
        with self._send_lock:
            sock = self._sock
            if not self.connected or sock is None:
                raise ConnectionError(self._not_connected_text())
            try:
                sock.sendall(data)
            except OSError as exc:
                self._connection_lost(f"send failed: {exc}")
                raise ConnectionError("Lost the connection to the server") \
                    from exc

    def request(self, message):
        """Send a request and return the server's reply (a dict).

        Raises ConnectionError if the connection is down or drops while
        waiting, TimeoutError if no reply comes in time (the connection is
        then closed, see the module notes)."""
        with self._request_lock:
            self._drain_replies()
            with self._state_lock:
                self._waiting = True
            try:
                self.send(message)
                try:
                    reply = self._replies.get(timeout=self.request_timeout)
                except queue.Empty:
                    self._connection_lost("the server did not reply in time")
                    raise TimeoutError("The server did not reply in time") \
                        from None
            finally:
                with self._state_lock:
                    self._waiting = False
            if isinstance(reply, _Disconnected):
                raise ConnectionError(reply.reason)
            return reply

    def _drain_replies(self):
        while True:
            try:
                item = self._replies.get_nowait()
            except queue.Empty:
                return
            if isinstance(item, _Disconnected):   # keep the bad news
                self._replies.put(item)
                return

    # ---- receiving (NetworkReceiver thread) ------------------------------
    def _receive_loop(self):
        sock = self._sock         # own reference: close() sets _sock to None
        while True:
            try:
                frame = recv_frame(sock)
            except TimeoutError:
                if self.connected:
                    continue                    # idle line: keep waiting
                return
            except ProtocolError as exc:
                self._connection_lost(f"invalid data from the server: {exc}")
                return
            except (ConnectionError, OSError) as exc:
                self._connection_lost(str(exc) or "connection lost")
                return
            try:
                message = self.channel.unwrap(frame) if self.channel \
                    else frame
            except Exception as exc:           # failed channel decryption
                self._connection_lost(f"channel check failed: {exc}")
                return
            self._route(message)

    def _route(self, message):
        with self._state_lock:
            is_reply = self._waiting and message.get("type") in REPLY_TYPES
        if is_reply:
            self._replies.put(message)
        else:
            self.inbound.put(message)

    # ---- disconnecting ---------------------------------------------------
    def _connection_lost(self, reason):
        """The connection broke (not a deliberate close). Runs once."""
        with self._state_lock:
            if not self._connected:
                return
            self._connected = False
            self.disconnect_reason = reason
            notify = not self._closing
        self._close_socket()
        self._replies.put(_Disconnected(
            "Lost the connection to the server: " + reason))
        if notify:
            for callback in list(self._listeners):
                try:
                    callback(reason)
                except Exception:              # a bad listener must not
                    pass                       # kill the receiver thread

    def close(self):
        """Close the connection. Safe to call more than once and from any
        thread, including an on_disconnect callback."""
        with self._state_lock:
            self._closing = True
            was_connected = self._connected
            self._connected = False
            if was_connected:
                self.disconnect_reason = "closed by the client"
        if was_connected:
            self._close_socket()
            self._replies.put(_Disconnected("The connection was closed"))
        receiver = self._receiver
        if (receiver is not None and receiver.is_alive()
                and receiver is not threading.current_thread()):
            receiver.join(timeout=2)

    def _destroy_channel(self):
        destroy = getattr(self.channel, "destroy", None)
        if destroy is not None:
            destroy()                          # wipe K_ch

    def _close_socket(self):
        self._destroy_channel()
        sock, self._sock = self._sock, None
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)    # wakes a blocked recv()
        except OSError:
            pass
        sock.close()

    def _not_connected_text(self):
        if self.disconnect_reason:
            return ("Not connected to the server (" + self.disconnect_reason
                    + ")")
        return "Not connected to the server"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __repr__(self):
        state = "connected" if self.connected else "not connected"
        return f"<NetworkClient {self.host}:{self.port} {state}>"


# ==========================================================================
# Part 3 - ServerTransport (used by main_client.py)
# ==========================================================================
class ServerTransport:
    """The transport AuthClient uses in the real client.

    It connects on the first request instead of at start-up, so the login
    window can open even when the server is not running yet, and it opens
    a new connection after the old one dropped (e.g. the server restarted).
    If the server cannot be reached, request() raises ConnectionError,
    which AuthClient shows as "Could not reach the server".

    on_disconnect(callback) is told when a live connection drops. The
    server ends every session of a dropped connection, so main_client.py
    uses this to log the user out (SessionController.session_expired).

    channel_factory() is called for every new connection and must return a
    fresh channel (secure_channel.ClientChannel): K_ch is never reused.

    inbound is ONE queue for the whole life of the transport. Every
    connection delivers its pushed messages (CHAT, KEY_SHARE, FILE_CHUNK,
    unrequested ERROR) into it, so the DecryptionWorker keeps reading the
    same queue after a reconnect.

    Session token: after login the controller calls set_token(token).
    From then on the token is added to every outgoing message except
    REGISTER, LOGIN and LOGOUT (LOGOUT already carries it), because the
    server checks it on every request (Phase 3 report, question 3). The
    token is forgotten when the connection drops: the server has ended
    that session.

    A LOGOUT with no live connection is answered locally with LOGOUT_OK
    instead of reconnecting: the server already ended that session when
    the connection dropped, and closing the window should not wait for a
    server that is gone.
    """

    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT,
                 channel_factory=None, client_factory=None, **client_args):
        self.host = host
        self.port = port
        self._factory = client_factory or (
            lambda: NetworkClient(
                host, port,
                channel=channel_factory() if channel_factory else None,
                **client_args))
        self._client = None
        self._lock = threading.Lock()
        self._listeners = []
        self._closed = False
        self.inbound = queue.Queue()
        self._token = None

    # ---- session token ---------------------------------------------------
    def set_token(self, token):
        """Attach this session token to later messages (None = stop)."""
        self._token = token

    @property
    def has_token(self):
        return self._token is not None

    def _with_token(self, message):
        token = self._token
        if (token is None or "token" in message
                or message.get("type") in NO_TOKEN_TYPES):
            return message
        return dict(message, token=token)

    @property
    def client(self):
        """The current NetworkClient, or None (for the chat pipeline)."""
        with self._lock:
            return self._client

    @property
    def connected(self):
        client = self.client
        return client is not None and client.connected

    def on_disconnect(self, callback):
        self._listeners.append(callback)

    def _notify(self, reason):
        self._token = None                 # the server ended the session
        for callback in list(self._listeners):
            try:
                callback(reason)
            except Exception:
                pass

    def connection(self):
        """Return a connected NetworkClient, connecting if needed."""
        with self._lock:
            if self._closed:
                raise ConnectionError("The connection was closed")
            if self._client is None or not self._client.connected:
                if self._client is not None:
                    self._client.close()
                client = self._factory()
                client.inbound = self.inbound      # one shared queue
                client.on_disconnect(self._notify)
                client.connect()           # ConnectionError if unreachable
                self._client = client
            return self._client

    def request(self, message):
        if message.get("type") == "LOGOUT" and not self.connected:
            return {"type": "LOGOUT_OK"}
        return self.connection().request(self._with_token(message))

    def send(self, message):
        """Send a message that gets no reply, on the CURRENT connection.
        Unlike request() it never opens a new connection: a new connection
        has no logged-in session, so the server would refuse the message.
        Raises ConnectionError if not connected."""
        client = self.client
        if client is None or not client.connected:
            raise ConnectionError("Not connected to the server")
        client.send(self._with_token(message))

    # ---- messaging (Part 4) ----------------------------------------------
    def send_packet(self, packet):
        """Send one CHAT, KEY_SHARE or FILE_CHUNK packet to the server for
        delivery to packet["to"]. Raises ValueError/TypeError for an invalid
        packet and ConnectionError if not connected. Whether the recipient is
        online is reported later by the server (an ERROR in inbound)."""
        check_packet(packet)
        self.send(packet)


    def get_public_key(self, username):
        """Ask the server's directory for a user's public key (GET_PUBKEY ->
        PUBKEY). Returns {"username", "public_key", "fingerprint"}.

        The result is NOT trusted yet: the caller must check it against the
        pinned contact fingerprint (key_manager.check_contact) before use.
        Raises ServerRequestError if the server answers with ERROR, and
        ConnectionError/TimeoutError on network problems."""
        _check_username(username, "username")
        reply = self.request({"type": "GET_PUBKEY", "username": username})
        kind = reply.get("type")
        if kind == "ERROR":
            message = reply.get("message")
            raise ServerRequestError(
                reply.get("code", "error"),
                message if isinstance(message, str) and message
                else "The server refused the request")
        if kind != "PUBKEY":
            raise ServerRequestError("bad_reply",
                                     f"Unexpected reply {kind!r} to GET_PUBKEY")
        result = {}
        for field in ("username", "public_key", "fingerprint"):
            if not isinstance(reply.get(field), str) or not reply[field]:
                raise ServerRequestError("bad_reply",
                                         f"PUBKEY reply has no {field}")
            result[field] = reply[field]
        if result["username"].lower() != username.lower():
            raise ServerRequestError("bad_reply",
                                     "PUBKEY reply is for a different user")
        return result

    def close(self):
        with self._lock:
            self._closed = True
            self._token = None
            client, self._client = self._client, None
        if client is not None:
            client.close()


# ==========================================================================
# Part 4 - messaging over the network (SDD Table 3 and Table 13)
# ==========================================================================
"""
What the rest of the client uses to send and receive chat traffic. This
code only moves packets: the CHAT / KEY_SHARE / FILE_CHUNK packets arrive
already encrypted and signed (message_service.py), and the server routes
them (server.py). Nothing here reads or changes their encrypted fields.

    transport.send_packet(packet)        CHAT, KEY_SHARE or FILE_CHUNK
    transport.get_public_key("bob")      -> {"username", "public_key",
                                             "fingerprint"}
    transport.inbound.get()              packets other users sent us

    sender = NetworkSender(transport, outbound_net_q, on_error)
    sender.start()                       SDD Table 3: reads outbound_net_q
    sender.stop()                        (on logout)

Packet contract (SDD Table 13; fields agreed with message_service.py and
server.py):
    CHAT        {type, to, seq, nonce, ciphertext, tag, ...}
    KEY_SHARE   {type, to, ...envelope fields from key_manager...}
    FILE_CHUNK  {type, to, file_id, index, total, nonce, ciphertext, tag}
    Binary values must already be Base64 strings. "to" is the recipient's
    username. The session token is added by the transport.
"""

RELAY_TYPES = frozenset({"CHAT", "KEY_SHARE", "FILE_CHUNK"})
NO_TOKEN_TYPES = frozenset({"REGISTER", "LOGIN", "LOGOUT"})
MAX_USERNAME_LENGTH = 64


class ServerRequestError(Exception):
    """The server answered a request with ERROR (e.g. unknown user).
    code and message come from the server; message is safe to show."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _check_username(value, field):
    if (not isinstance(value, str) or not value.strip()
            or len(value) > MAX_USERNAME_LENGTH):
        raise ValueError(f'"{field}" must be a username')


def check_packet(packet):
    """Validate an outgoing relay packet before it is sent (SRS 8).
    Raises ValueError/TypeError with the problem."""
    if not isinstance(packet, dict):
        raise TypeError("a packet must be a dict")
    if packet.get("type") not in RELAY_TYPES:
        raise ValueError(f"not a relay packet type: {packet.get('type')!r} "
                         f"(expected one of {sorted(RELAY_TYPES)})")
    _check_username(packet.get("to"), "to")
    encode_frame(packet)          # JSON-safe (no raw bytes) and under 1 MiB


class NetworkSender(threading.Thread):
    """SDD Table 3: reads packets from outbound_net_q and sends them.

    Runs in its own thread so the EncryptionWorker and the GUI never wait
    for the network. A packet that cannot be sent (invalid, or no
    connection) is not retried: on_error(packet, error) is called so the
    GUI can mark that message "not delivered". stop() ends the thread
    after the packets already queued have been handled.
    """

    _STOP = object()

    def __init__(self, transport, outbound=None, on_error=None):
        super().__init__(name="NetworkSender", daemon=True)
        self.transport = transport
        self.outbound = outbound if outbound is not None else queue.Queue()
        self.on_error = on_error

    def run(self):
        while True:
            packet = self.outbound.get()
            if packet is self._STOP:
                return
            try:
                self.transport.send_packet(packet)
            except (ConnectionError, OSError, ValueError, TypeError) as exc:
                if self.on_error is not None:
                    try:
                        self.on_error(packet, exc)
                    except Exception:
                        pass               # never let a callback kill us

    def stop(self, timeout=2):
        self.outbound.put(self._STOP)
        if self.is_alive() and self is not threading.current_thread():
            self.join(timeout)
