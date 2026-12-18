import itertools
import socket
import threading
import time
from collections import defaultdict, deque

from auth.auth_requests import handle_auth_request
from storage.message_store import MessageStore
from net.network_client import (DEFAULT_PORT, SOCKET_TIMEOUT, FrameTooLargeError,
                            ProtocolError, encode_frame, recv_frame)

DEFAULT_BIND_HOST = "127.0.0.1"
MAX_CLIENTS = 50
AUTH_TYPES = frozenset({"REGISTER", "LOGIN", "LOGOUT"})
PREAUTH_DEADLINE = 30
AUTHENTICATED_IDLE = 30 * 60


class SlidingWindowLimiter:
    """Thread-safe bounded sliding-window limiter with an injectable clock."""
    def __init__(self, limit=10, window=60, clock=time.monotonic, max_keys=4096):
        self.limit, self.window, self.clock, self.max_keys = limit, window, clock, max_keys
        self._events = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self._lock:
            events = self._events[key]
            while events and now - events[0] >= self.window:
                events.popleft()
            if len(events) >= self.limit:
                return False
            events.append(now)
            if len(self._events) > self.max_keys:
                for stale in list(self._events)[:len(self._events) - self.max_keys]:
                    del self._events[stale]
            return True


def _error(code, message):
    return {"type": "ERROR", "code": code, "message": message}


class ClientHandler(threading.Thread):

    def __init__(self, server, sock, address, connection_id, channel=None):
        super().__init__(name=f"ClientHandler-{connection_id}", daemon=True)
        self.server = server
        self.sock = sock
        self.address = address
        self.connection_id = connection_id
        self.channel = channel
        self._send_lock = threading.Lock()
        self._authenticated = False
        self._last_activity = server.clock()

    def send(self, message):
        with self._send_lock:
            try:
                frame = self.channel.wrap(message) if self.channel else message
                self.sock.sendall(encode_frame(frame))
                return True
            except Exception:
                return False

    def run(self):
        self.server.log(f"connected    {self.connection_id}")
        reason = "client disconnected"
        try:
            if self.channel is not None and hasattr(self.channel,
                                                    "handshake"):
                try:
                    self.channel.handshake(self.sock)
                except Exception as exc:
                    reason = f"handshake failed: {exc}"
                    try:
                        self.sock.sendall(encode_frame(_error(
                            "handshake_failed",
                            "Secure channel handshake failed")))
                    except OSError:
                        pass
                    return
                self.server.log(f"secured      {self.connection_id}")
                self._last_activity = self.server.clock()
            while not self.server.stopping:
                try:
                    frame = recv_frame(self.sock)
                except TimeoutError:
                    elapsed = self.server.clock() - self._last_activity
                    limit = AUTHENTICATED_IDLE if self._authenticated else PREAUTH_DEADLINE
                    if elapsed >= limit:
                        reason = "authenticated idle timeout" if self._authenticated else "authentication deadline exceeded"
                        return
                    continue
                except FrameTooLargeError:
                    self.send(_error("frame_too_large",
                                     "The message is too large"))
                    reason = "oversized frame"
                    return
                except ProtocolError:
                    self.send(_error("bad_request", "Malformed request"))
                    continue
                except (ConnectionError, OSError):
                    return
                try:
                    message = self.channel.unwrap(frame) if self.channel \
                        else frame
                except Exception as exc:
                    reason = f"channel check failed: {exc}"
                    return
                reply = self.handle(message)
                self._last_activity = self.server.clock()
                if (isinstance(reply, dict) and reply.get("type") == "AUTH_OK"):
                    self._authenticated = True
                if (isinstance(message, dict) and message.get("type") == "LOGOUT"
                        and isinstance(reply, dict) and reply.get("type") == "LOGOUT_OK"):
                    self._authenticated = False
                if reply is not None and not self.send(reply):
                    return
                if (isinstance(message, dict) and message.get("type") == "LOGIN"
                        and isinstance(reply, dict) and reply.get("type") == "AUTH_OK"):
                    username = self.server.auth_service.validate_token(
                        reply.get("token"), self.connection_id)
                    self.server.deliver_pending(self, username)
        finally:
            self.server.client_finished(self, reason)

    def handle(self, message):
        if not isinstance(message, dict):
            return _error("bad_request", "Malformed request")

        kind = message.get("type")
        if kind in AUTH_TYPES:
            if kind in {"REGISTER", "LOGIN"}:
                ip = self.address[0] if self.address else "unknown"
                username = message.get("username")
                if (not self.server.ip_auth_limiter.allow(ip)
                        or not self.server.user_auth_limiter.allow(
                            (kind, username.casefold() if isinstance(username, str) else ""))):
                    return _error("rate_limited", "Too many authentication attempts. Try again later.")
            if kind == "REGISTER" and self.channel is not None:
                try:
                    import base64
                    from crypto.public_key import import_public, verify_signature
                    challenge = base64.b64decode(message.get("challenge", ""), validate=True)
                    proof = base64.b64decode(message.get("proof", ""), validate=True)
                    nonce = getattr(self.channel, "server_nonce", None)
                    if (not isinstance(nonce, bytes) or challenge != nonce
                            or len(nonce) != 16):
                        raise ValueError
                    data = (b"SCS-REGISTER|" + message["username"].encode("utf-8")
                            + b"|" + nonce)
                    if not verify_signature(data, proof,
                                            import_public(message["public_key"])):
                        raise ValueError
                except Exception:
                    return _error("bad_proof", "Registration key proof is invalid.")
            reply = handle_auth_request(
                self.server.auth_service, message, self.connection_id
            )
            if kind == "LOGIN" and reply.get("type") == "AUTH_OK":
                self.server.register_online(message.get("username", ""), self)
            elif kind == "LOGOUT":
                self.server.unregister_online(self)
            return reply

        if kind == "GET_PUBKEY":
            try:
                requester = self.server.auth_service.validate_token(
                    message.get("token"), self.connection_id
                )
            except Exception:
                return _error("unauthorized", "Please log in again.")
            username = message.get("username")
            if not isinstance(username, str) or not username.strip():
                return _error("bad_request", "A username is required.")
            pem = self.server.auth_service.get_public_key(username)
            if not pem:
                return _error("unknown_user", "That user does not exist.")
            from crypto.hashing import fingerprint
            from crypto.public_key import import_public
            public_key = import_public(pem)
            return {"type": "PUBKEY", "username": username,
                    "public_key": pem, "fingerprint": fingerprint(public_key)}

        if kind == "CHAT":
            try:
                sender = self.server.auth_service.validate_token(
                    message.get("token"), self.connection_id
                )
            except Exception:
                return _error("unauthorized", "Please log in again.")

            recipient = message.get("to")
            body = message.get("text")
            message_id = message.get("message_id")
            reply_to = message.get("reply_to")
            message_hash = message.get("message_hash")
            signature = message.get("signature")
            signature_algorithm = message.get("signature_algorithm")
            if not all(isinstance(v, str) and v for v in
                       (message_hash, signature, signature_algorithm)):
                return _error("bad_request", "A signed message is required.")
            if len(message_hash) != 64 or len(signature) > 2048 or signature_algorithm != "RSA-PSS-SHA256":
                return _error("bad_request", "Invalid message signature metadata.")
            if reply_to is not None and (
                    not isinstance(reply_to, str) or len(reply_to) > 64):
                return _error("bad_request", "Invalid reply target.")
            if not isinstance(recipient, str) or not recipient.strip():
                return _error("bad_request", "A recipient username is required.")
            if not isinstance(body, str) or not body.strip():
                return _error("bad_request", "Message cannot be empty.")
            if len(body.encode("utf-8")) > 16384:
                return _error("message_too_large", "Message is too large.")
            if recipient.casefold() == sender.casefold():
                return _error("bad_request", "You cannot message yourself.")
            if not self.server.auth_service.user_exists(recipient):
                return _error("unknown_user", "That recipient does not exist.")
            if message_id is not None and (not isinstance(message_id, str) or len(message_id) > 64):
                return _error("bad_request", "Invalid message ID.")

            if not isinstance(message_id, str) or not message_id:
                return _error("bad_request", "A message ID is required.")
            try:
                from crypto.message_signing import verify_chat_message
                from crypto.public_key import import_public
                sender_pem = self.server.auth_service.get_public_key(sender)
                sender_key = import_public(sender_pem)
                signed = {"sender": sender, "recipient": recipient,
                          "message_id": message_id, "text": body,
                          "reply_to": reply_to, "message_hash": message_hash,
                          "signature": signature,
                          "signature_algorithm": signature_algorithm}
                if not verify_chat_message(signed, sender_key):
                    return _error("bad_signature", "Message signature is invalid.")
            except Exception:
                return _error("bad_signature", "Message signature is invalid.")

            if not self.server.message_store.can_reply(sender, recipient, reply_to):
                return _error("bad_request", "The message you are replying to was not found.")
            try:
                saved = self.server.message_store.save(
                    sender, recipient, body, message_id, reply_to,
                    message_hash, signature, signature_algorithm
                )
            except ValueError:
                return _error("bad_signature", "Message ID was already used.")
            target = self.server.get_online(recipient)
            if target is not None:
                self.server.deliver_pending(target, recipient)
            return {
                "type": "CHAT_ACCEPTED",
                "message_id": saved["message_id"],
                "sent_at": saved["sent_at"],
                "queued": True,
            }

        if kind == "CHAT_ACK":
            try:
                recipient = self.server.auth_service.validate_token(
                    message.get("token"), self.connection_id
                )
            except Exception:
                return _error("unauthorized", "Please log in again.")
            message_id = message.get("message_id")
            if not isinstance(message_id, str) or not message_id:
                return _error("bad_request", "Invalid message ID.")
            self.server.message_store.acknowledge(recipient, message_id)
            return None

        if kind == "REACT":
            try:
                username = self.server.auth_service.validate_token(
                    message.get("token"), self.connection_id
                )
            except Exception:
                return _error("unauthorized", "Please log in again.")
            message_id = message.get("message_id")
            emoji = message.get("emoji")
            if not isinstance(message_id, str) or not message_id:
                return _error("bad_request", "Invalid message ID.")
            if emoji is not None and (
                    not isinstance(emoji, str) or len(emoji) > 16):
                return _error("bad_request", "Invalid reaction.")
            if not self.server.message_store.react(username, message_id, emoji):
                return _error("not_found", "Message not found in your conversation.")
            for participant in self.server.message_store.participants(message_id):
                target = self.server.get_online(participant)
                if target is not None:
                    target.send({
                        "type": "REACTION_UPDATE",
                        "message_id": message_id,
                        "by": username,
                    })
            return {"type": "REACTION_UPDATED", "message_id": message_id}

        if kind in ("DELETE_FOR_ME", "DELETE_FOR_EVERYONE"):
            try:
                username = self.server.auth_service.validate_token(
                    message.get("token"), self.connection_id
                )
            except Exception:
                return _error("unauthorized", "Please log in again.")
            message_id = message.get("message_id")
            if not isinstance(message_id, str) or not message_id.strip() or len(message_id) > 64:
                return _error("bad_request", "Invalid message ID.")
            if kind == "DELETE_FOR_ME":
                ok = self.server.message_store.delete_for_me(username, message_id)
                if not ok:
                    return _error("not_found", "Message not found in your conversation.")
                return {"type": "MESSAGE_DELETED", "message_id": message_id,
                        "scope": "me"}
            ok = self.server.message_store.delete_for_everyone(username, message_id)
            if not ok:
                return _error("forbidden", "Only the original sender can delete this message for everyone.")
            participants = self.server.message_store.participants(message_id)
            for participant in participants:
                if participant == username:
                    continue
                target = self.server.get_online(participant)
                if target is not None:
                    target.send({"type": "MESSAGE_DELETED",
                                 "message_id": message_id, "scope": "everyone",
                                 "push": True})
            return {"type": "MESSAGE_DELETED", "message_id": message_id,
                    "scope": "everyone"}

        if kind == "GET_HISTORY":
            try:
                username = self.server.auth_service.validate_token(
                    message.get("token"), self.connection_id
                )
            except Exception:
                return _error("unauthorized", "Please log in again.")
            peer = message.get("username")
            if not isinstance(peer, str) or not peer.strip():
                return _error("bad_request", "A contact username is required.")
            if not self.server.auth_service.user_exists(peer):
                return _error("unknown_user", "That user does not exist.")
            return {"type": "HISTORY", "username": peer,
                    "messages": self.server.message_store.history(username, peer)}

        return _error("unsupported", f"Unsupported request type: {kind}")

    def close(self):
        destroy = getattr(self.channel, "destroy", None)
        if destroy is not None:
            destroy()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class RelayServer:
    def __init__(self, auth_service, host=DEFAULT_BIND_HOST,
                 port=DEFAULT_PORT, timeout=SOCKET_TIMEOUT,
                 max_clients=MAX_CLIENTS, channel_factory=None, logger=None,
                 message_store=None, clock=time.monotonic):
        self.auth_service = auth_service
        self.host = host
        self.port = port
        self.timeout = timeout
        self.max_clients = max_clients
        self.channel_factory = channel_factory
        self._logger = logger
        self.stopping = False
        self._listener = None
        self._accept_thread = None
        self._clients = set()
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self._online_users = {}
        self._online_lock = threading.RLock()
        self.message_store = message_store or MessageStore()
        self.clock = clock
        self.ip_auth_limiter = SlidingWindowLimiter(clock=clock)
        self.user_auth_limiter = SlidingWindowLimiter(clock=clock)

    def log(self, text):
        if self._logger:
            self._logger(text)

    @property
    def clients(self):
        with self._lock:
            return set(self._clients)

    def register_online(self, username, handler):
        if not isinstance(username, str) or not username:
            return
        with self._online_lock:
            self._online_users[username.casefold()] = handler

    def unregister_online(self, handler):
        with self._online_lock:
            for username, current in list(self._online_users.items()):
                if current is handler:
                    del self._online_users[username]

    def get_online(self, username):
        with self._online_lock:
            return self._online_users.get(username.casefold())

    def deliver_pending(self, handler, username):
        for item in self.message_store.pending(username):
            packet = {
                "type": "CHAT",
                "message_id": item["message_id"],
                "from": item["sender"],
                "text": item["body"],
                "sent_at": item["sent_at"],
                "reply_to": item.get("reply_to"),
                "message_hash": item.get("message_hash"),
                "signature": item.get("signature"),
                "signature_algorithm": item.get("signature_algorithm"),
            }
            if not handler.send(packet):
                self.unregister_online(handler)
                break

    def start(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET,
                                socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.host, self.port))
            listener.listen()
        except OSError:
            listener.close()
            raise
        listener.settimeout(1.0)
        self._listener = listener
        self.port = listener.getsockname()[1]
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="RelayServer-accept", daemon=True)
        self._accept_thread.start()
        self.log(f"listening on {self.host}:{self.port}")
        return self

    def stop(self):
        self.stopping = True
        if self._listener is not None:
            self._listener.close()

        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)

        handlers = self.clients
        for handler in handlers:
            handler.close()
        for handler in handlers:
            if handler.ident is not None:
                handler.join(timeout=2)
        self.log("stopped")

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def _accept_loop(self):
        while not self.stopping:
            try:
                sock, address = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            sock.settimeout(self.timeout)
            connection_id = f"{address[0]}:{address[1]}#{next(self._ids)}"
            with self._lock:
                full = len(self._clients) >= self.max_clients
            if full:
                try:
                    sock.sendall(encode_frame(_error(
                        "server_full", "The server is full; try again later")))
                except OSError:
                    pass
                sock.close()
                self.log(f"refused      {connection_id} (server full)")
                continue
            channel = (self.channel_factory() if self.channel_factory
                       else None)
            handler = ClientHandler(self, sock, address, connection_id,
                                    channel)
            with self._lock:
                self._clients.add(handler)
            handler.start()

    def client_finished(self, handler, reason):
        self.unregister_online(handler)
        with self._lock:
            self._clients.discard(handler)
        self.auth_service.end_connection(handler.connection_id)
        handler.close()
        self.log(f"disconnected {handler.connection_id} ({reason})")
