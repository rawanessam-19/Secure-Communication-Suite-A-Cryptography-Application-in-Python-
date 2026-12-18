import base64
import binascii
import hmac
import hashlib
import json
import os
import tempfile
import threading
import time

from Crypto.Random import get_random_bytes

from auth.auth_client import AuthClientError
from crypto import block_cipher
from crypto.errors import CryptoError, KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import (export_public, import_public, unwrap_session_key,
                               wrap_session_key)
from net.network_client import ProtocolError, encode_frame, recv_frame

PROTOCOL_VERSION = 2
CHANNEL_KEY_BYTES = 16
NONCE_BYTES = 16
CLIENT_TO_SERVER = "c2s"
SERVER_TO_CLIENT = "s2c"
KNOWN_SERVERS_FILE = "known_servers.json"
KNOWN_SERVERS_VERSION = 1
SEC_FIELDS = frozenset({"type", "seq", "nonce", "ct", "tag"})


class ChannelError(ConnectionError):
    pass


class ServerKeyChangedError(AuthClientError):

    def __init__(self, server, pinned, presented):
        super().__init__(
            f"WARNING: the server {server} presented a DIFFERENT key than "
            f"the one this computer trusts. Someone may be intercepting the "
            f"connection, so nothing was sent.\n"
            f"Trusted:   {pinned}\nPresented: {presented}")
        self.server = server
        self.pinned = pinned
        self.presented = presented


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(value, name):
    if not isinstance(value, str):
        raise ChannelError(f"{name} must be a Base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ChannelError(f"{name} is not valid Base64") from None


def _same_fp(a, b):
    norm = lambda s: s.replace(":", "").replace(" ", "").upper().encode()
    return hmac.compare_digest(norm(a), norm(b))


class SecureChannel:

    def __init__(self, send_direction, receive_direction):
        self._send_dir = send_direction
        self._recv_dir = receive_direction
        self._key = None
        self._send_seq = 0
        self._recv_seq = 0
        self._handshake_binding = b""
        self._lock = threading.Lock()

    @property
    def established(self):
        return self._key is not None

    def _set_key(self, key):
        self._key = bytearray(key)

    def _aad(self, direction, seq):
        return (f"SCS-SEC|{direction}|{seq}|".encode("ascii")
                + self._handshake_binding)

    def wrap(self, message):
        if self._key is None:
            raise ChannelError("secure channel not established")
        plaintext = json.dumps(message, separators=(",", ":"),
                               ensure_ascii=False).encode("utf-8")
        with self._lock:
            self._send_seq += 1
            seq = self._send_seq
            nonce, ct, tag = block_cipher.encrypt(
                bytes(self._key), plaintext, self._aad(self._send_dir, seq))
        return {"type": "SEC", "seq": seq, "nonce": _b64(nonce),
                "ct": _b64(ct), "tag": _b64(tag)}

    def unwrap(self, frame):
        if self._key is None:
            raise ChannelError("secure channel not established")
        if frame.get("type") != "SEC":
            raise ChannelError(f"unencrypted {frame.get('type')} frame "
                               "after the handshake")
        if set(frame) != SEC_FIELDS:
            raise ChannelError("SEC frame has wrong fields")
        seq = frame["seq"]
        if type(seq) is not int or seq < 1:
            raise ChannelError("SEC frame has an invalid sequence number")
        nonce = _unb64(frame["nonce"], "nonce")
        ct = _unb64(frame["ct"], "ct")
        tag = _unb64(frame["tag"], "tag")
        with self._lock:
            if seq <= self._recv_seq:
                raise ChannelError(f"replayed or old frame (seq {seq}, last "
                                   f"accepted {self._recv_seq})")
            try:
                plaintext = block_cipher.decrypt(
                    bytes(self._key), nonce, ct, tag,
                    self._aad(self._recv_dir, seq))
            except (block_cipher.IntegrityError, ValueError, TypeError):
                raise ChannelError("frame failed the integrity check "
                                   "(tampered, reflected or wrong key)") \
                    from None
            self._recv_seq = seq
        try:
            message = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ChannelError("decrypted frame is not JSON") from None
        if not isinstance(message, dict) or not isinstance(
                message.get("type"), str) or not message["type"]:
            raise ChannelError("decrypted frame has no type")
        return message

    def destroy(self):
        with self._lock:
            if self._key is not None:
                for i in range(len(self._key)):
                    self._key[i] = 0
                self._key = None


def _expect(sock, kind):
    try:
        frame = recv_frame(sock)
    except TimeoutError:
        raise ChannelError(f"timed out waiting for {kind}") from None
    except ProtocolError as exc:
        raise ChannelError(f"invalid handshake frame: {exc}") from None
    if frame.get("type") == "ERROR" and kind != "HELLO":
        raise ChannelError("the server refused the handshake: "
                           f"{frame.get('message', frame.get('code'))}")
    if frame.get("type") != kind:
        raise ChannelError(f"expected {kind}, got {frame.get('type')}")
    return frame


def _send_plain(sock, message):
    sock.sendall(encode_frame(message))


class KnownServers:

    _lock = threading.Lock()

    def __init__(self, base_dir="client_data"):
        self.path = os.path.join(base_dir, KNOWN_SERVERS_FILE)

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise KeyLoadError(f"{self.path} is damaged: {exc}") from None
        servers = data.get("servers") if isinstance(data, dict) else None
        if (not isinstance(data, dict)
                or data.get("version") != KNOWN_SERVERS_VERSION
                or not isinstance(servers, dict)
                or not all(isinstance(v, dict) and isinstance(
                    v.get("fingerprint"), str) for v in servers.values())):
            raise KeyLoadError(f"{self.path} has an unknown format")
        return servers

    def _save(self, servers):
        folder = os.path.dirname(self.path) or "."
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".known_servers.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"version": KNOWN_SERVERS_VERSION,
                           "servers": servers}, f, indent=2)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def get(self, server_id):
        with self._lock:
            entry = self._load().get(server_id)
        return entry["fingerprint"] if entry else None

    def check(self, server_id, presented_fp):
        with self._lock:
            servers = self._load()
            entry = servers.get(server_id)
            if entry is None:
                servers[server_id] = {
                    "fingerprint": presented_fp,
                    "first_seen": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                time.gmtime())}
                self._save(servers)
                return "new"
        if not _same_fp(entry["fingerprint"], presented_fp):
            raise ServerKeyChangedError(server_id, entry["fingerprint"],
                                        presented_fp)
        return "match"

    def forget(self, server_id):
        with self._lock:
            servers = self._load()
            if servers.pop(server_id, None) is not None:
                self._save(servers)


class ClientChannel(SecureChannel):

    def __init__(self, server_id, known_servers=None,
                 expected_fingerprint=None):
        super().__init__(CLIENT_TO_SERVER, SERVER_TO_CLIENT)
        self.server_id = server_id
        self.known_servers = known_servers
        self.expected_fingerprint = expected_fingerprint
        self.server_fingerprint = None
        self.pin_status = None
        self.server_nonce = None

    def handshake(self, sock):
        _send_plain(sock, {"type": "HELLO", "version": PROTOCOL_VERSION})
        hello = _expect(sock, "SERVER_HELLO")
        if hello.get("version") != PROTOCOL_VERSION:
            raise ChannelError(f"unsupported protocol version "
                               f"{hello.get('version')!r}")
        self.server_nonce = _unb64(hello.get("server_nonce"), "server_nonce")
        if len(self.server_nonce) != NONCE_BYTES:
            raise ChannelError("server nonce must be 16 bytes")
        pem = hello.get("server_public_key")
        if not isinstance(pem, str):
            raise ChannelError("SERVER_HELLO has no server_public_key")
        try:
            server_key = import_public(pem.encode("ascii"))
        except (KeyLoadError, UnicodeEncodeError) as exc:
            raise ChannelError(f"invalid server key: {exc}") from None
        fp = fingerprint(server_key)

        if self.expected_fingerprint is not None:
            if not _same_fp(self.expected_fingerprint, fp):
                raise ServerKeyChangedError(self.server_id,
                                            self.expected_fingerprint, fp)
            self.pin_status = "expected"
        elif self.known_servers is not None:
            self.pin_status = self.known_servers.check(self.server_id, fp)
        self.server_fingerprint = fp

        key = get_random_bytes(CHANNEL_KEY_BYTES)
        client_nonce = get_random_bytes(NONCE_BYTES)
        try:
            wrapped = wrap_session_key(key, server_key)
        except CryptoError as exc:
            raise ChannelError(f"could not wrap the channel key: {exc}") \
                from None
        _send_plain(sock, {"type": "CHANNEL_KEY", "wrapped_key": _b64(wrapped),
                           "client_nonce": _b64(client_nonce)})
        self._handshake_binding = self.server_nonce + client_nonce
        self._set_key(hashlib.sha256(
            key + self.server_nonce + client_nonce).digest()[:CHANNEL_KEY_BYTES])

        try:
            confirm = self.unwrap(recv_frame(sock))
        except TimeoutError:
            raise ChannelError("timed out waiting for CHANNEL_OK") from None
        except ProtocolError as exc:
            raise ChannelError(f"invalid handshake frame: {exc}") from None
        if confirm.get("type") != "CHANNEL_OK":
            raise ChannelError(f"expected CHANNEL_OK, got {confirm['type']}")
        return fp


class ServerChannel(SecureChannel):

    def __init__(self, server_key):
        super().__init__(SERVER_TO_CLIENT, CLIENT_TO_SERVER)
        self.server_key = server_key
        self._public_pem = export_public(server_key).decode("ascii")
        self.server_nonce = None
        self.client_nonce = None

    def handshake(self, sock):
        hello = _expect(sock, "HELLO")
        if hello.get("version") != PROTOCOL_VERSION:
            _send_plain(sock, {"type": "ERROR", "code": "bad_version",
                               "message": "Unsupported protocol version"})
            raise ChannelError("client sent an unsupported version")
        self.server_nonce = get_random_bytes(NONCE_BYTES)
        _send_plain(sock, {"type": "SERVER_HELLO", "version": PROTOCOL_VERSION,
                           "server_public_key": self._public_pem,
                           "server_nonce": _b64(self.server_nonce)})
        frame = _expect(sock, "CHANNEL_KEY")
        self.client_nonce = _unb64(frame.get("client_nonce"), "client_nonce")
        if len(self.client_nonce) != NONCE_BYTES:
            raise ChannelError("client nonce must be 16 bytes")
        wrapped = _unb64(frame.get("wrapped_key"), "wrapped_key")
        try:
            key = unwrap_session_key(wrapped, self.server_key)
        except CryptoError as exc:
            raise ChannelError(f"could not unwrap the channel key: {exc}") \
                from None
        if len(key) != CHANNEL_KEY_BYTES:
            raise ChannelError("channel key must be 16 bytes")
        self._handshake_binding = self.server_nonce + self.client_nonce
        self._set_key(hashlib.sha256(
            key + self.server_nonce + self.client_nonce).digest()[:CHANNEL_KEY_BYTES])
        _send_plain(sock, self.wrap({"type": "CHANNEL_OK"}))
