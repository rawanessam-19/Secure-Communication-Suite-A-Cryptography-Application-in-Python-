import json
import queue
import socket
import struct
import threading

MAX_FRAME_BYTES = 1024 * 1024
HEADER = struct.Struct(">I")


class ProtocolError(Exception):
    pass


class FrameTooLargeError(ProtocolError):
    pass


def encode_frame(message):
    if not isinstance(message, dict):
        raise TypeError("a message must be a dict")
    if not isinstance(message.get("type"), str) or not message["type"]:
        raise ValueError('a message needs a non-empty "type" field')
    try:
        body = json.dumps(message, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"message cannot be sent as JSON: {exc}") from None
    if len(body) > MAX_FRAME_BYTES:
        raise ValueError(f"message is {len(body)} bytes; the limit is "
                         f"{MAX_FRAME_BYTES}")
    return HEADER.pack(len(body)) + body


def decode_body(body):
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ProtocolError("frame is not valid UTF-8 JSON") from None
    if not isinstance(message, dict):
        raise ProtocolError("frame is not a JSON object")
    if not isinstance(message.get("type"), str) or not message["type"]:
        raise ProtocolError('frame has no "type" field')
    return message


def send_frame(sock, message):
    sock.sendall(encode_frame(message))


def recv_exact(sock, count, idle_ok=False):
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
    (length,) = HEADER.unpack(recv_exact(sock, HEADER.size, idle_ok=True))
    if length == 0:
        raise ProtocolError("empty frame")
    if length > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"frame of {length} bytes is over the "
                                 f"{MAX_FRAME_BYTES}-byte limit")
    return decode_body(recv_exact(sock, length))


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050
SOCKET_TIMEOUT = 30
REQUEST_TIMEOUT = 30

REPLY_TYPES = frozenset({"AUTH_OK", "AUTH_FAIL", "REGISTER_OK", "LOGOUT_OK",
                         "PUBKEY", "HISTORY", "CHAT_ACCEPTED", "REACTION_UPDATED",
                         "MESSAGE_DELETED", "ERROR"})


class _Disconnected:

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
        self.inbound = inbound if inbound is not None else queue.Queue()

        self._sock = None
        self._receiver = None
        self._replies = queue.Queue()
        self._send_lock = threading.Lock()
        self._request_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._waiting = False
        self._connected = False
        self._closing = False
        self._listeners = []
        self.disconnect_reason = None

    @property
    def connected(self):
        with self._state_lock:
            return self._connected

    def on_disconnect(self, callback):
        self._listeners.append(callback)

    def connect(self):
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
            try:
                self.channel.handshake(sock)
            except BaseException as exc:
                sock.close()
                self._destroy_channel()
                if isinstance(exc, (OSError, ProtocolError)):
                    raise ConnectionError(
                        f"Secure connection to {self.host}:{self.port} "
                        f"failed ({exc})") from exc
                raise
        with self._state_lock:
            self._sock = sock
            self._connected = True
        self._receiver = threading.Thread(target=self._receive_loop,
                                          name="NetworkReceiver", daemon=True)
        self._receiver.start()
        return self

    def send(self, message):
        frame = self.channel.wrap(message) if self.channel else message
        data = encode_frame(frame)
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
            if isinstance(item, _Disconnected):
                self._replies.put(item)
                return

    def _receive_loop(self):
        sock = self._sock
        while True:
            try:
                frame = recv_frame(sock)
            except TimeoutError:
                if self.connected:
                    continue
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
            except Exception as exc:
                self._connection_lost(f"channel check failed: {exc}")
                return
            self._route(message)

    def _route(self, message):
        with self._state_lock:
            is_reply = (self._waiting
                        and message.get("type") in REPLY_TYPES
                        and not message.get("push"))
        if is_reply:
            self._replies.put(message)
        else:
            self.inbound.put(message)

    def _connection_lost(self, reason):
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
                except Exception:
                    pass

    def close(self):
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
            destroy()

    def _close_socket(self):
        self._destroy_channel()
        sock, self._sock = self._sock, None
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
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


class ServerTransport:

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

    def set_token(self, token):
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
        with self._lock:
            return self._client

    @property
    def connected(self):
        client = self.client
        return client is not None and client.connected

    def on_disconnect(self, callback):
        self._listeners.append(callback)

    def _notify(self, reason):
        self._token = None
        for callback in list(self._listeners):
            try:
                callback(reason)
            except Exception:
                pass

    def connection(self):
        with self._lock:
            if self._closed:
                raise ConnectionError("The connection was closed")
            if self._client is None or not self._client.connected:
                if self._client is not None:
                    self._client.close()
                client = self._factory()
                client.inbound = self.inbound
                client.on_disconnect(self._notify)
                client.connect()
                self._client = client
            return self._client

    def request(self, message):
        if message.get("type") == "LOGOUT" and not self.connected:
            return {"type": "LOGOUT_OK"}
        return self.connection().request(self._with_token(message))

    def send(self, message):
        client = self.client
        if client is None or not client.connected:
            raise ConnectionError("Not connected to the server")
        client.send(self._with_token(message))

    def send_packet(self, packet):
        check_packet(packet)
        self.send(packet)


    def get_public_key(self, username):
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


RELAY_TYPES = frozenset({"CHAT", "KEY_SHARE", "FILE_CHUNK"})
NO_TOKEN_TYPES = frozenset({"REGISTER", "LOGIN", "LOGOUT"})
MAX_USERNAME_LENGTH = 64


class ServerRequestError(Exception):

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _check_username(value, field):
    if (not isinstance(value, str) or not value.strip()
            or len(value) > MAX_USERNAME_LENGTH):
        raise ValueError(f'"{field}" must be a username')


def check_packet(packet):
    if not isinstance(packet, dict):
        raise TypeError("a packet must be a dict")
    if packet.get("type") not in RELAY_TYPES:
        raise ValueError(f"not a relay packet type: {packet.get('type')!r} "
                         f"(expected one of {sorted(RELAY_TYPES)})")
    _check_username(packet.get("to"), "to")
    encode_frame(packet)


class NetworkSender(threading.Thread):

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
                        pass

    def stop(self, timeout=2):
        self.outbound.put(self._STOP)
        if self.is_alive() and self is not threading.current_thread():
            self.join(timeout)
