"""
network_server.py - TCP side of the relay server (CSE461, Phase 4;
SDD Section 3.4 Table 3 "ClientHandler", Section 4.6, Table 13)

    server = RelayServer(auth_service, "0.0.0.0", 5050).start()
    ...
    server.stop()

The server listens on one TCP port. For every client it accepts, it starts
a ClientHandler thread that reads frames with recv_frame(), answers each
request with one reply frame, and cleans up when the client leaves.

What is handled in this step
    REGISTER, LOGIN, LOGOUT  -> handle_auth_request() (auth/auth_requests.py)
                                with this connection's id, so a session
                                token only works on the connection that
                                logged in.
    any other type           -> ERROR "unsupported" for now. Public-key
                                lookups (GET_PUBKEY) and routing of CHAT,
                                KEY_SHARE and FILE_CHUNK to other users are
                                added with the router in the next step.

Input handling (SDD 4.6, Table 16; SRS 5.3 and Section 8)
    - malformed frame (bad JSON, no "type", empty): discarded and answered
      with ERROR bad_request; the connection stays open because the whole
      frame was read, so the next one starts at the right place;
    - oversized frame (> 1 MiB): answered with ERROR frame_too_large, then
      the connection is closed (its body was never read);
    - idle clients are kept: a socket timeout only re-checks for shutdown;
    - a dropped client ends all of its sessions (end_connection), so a
      stolen token cannot be used after the owner disconnects.

Secure channel: channel_factory is called once per client and returns a
fresh secure_channel.ServerChannel. The handler runs its handshake
(HELLO / SERVER_HELLO / CHANNEL_KEY / CHANNEL_OK) before reading any
request; a client that skips or fails it gets a plain ERROR
handshake_failed and is disconnected. After that every frame is a SEC
frame, and a frame that fails the channel check closes the connection.
"""

import itertools
import socket
import threading

from auth.auth_requests import handle_auth_request
from storage.message_store import MessageStore
from net.network_client import (DEFAULT_PORT, SOCKET_TIMEOUT, FrameTooLargeError,
                            ProtocolError, encode_frame, recv_frame)

DEFAULT_BIND_HOST = "0.0.0.0"      # all interfaces: reachable on the LAN
MAX_CLIENTS = 50                   # refuse more, so threads cannot pile up
AUTH_TYPES = frozenset({"REGISTER", "LOGIN", "LOGOUT"})


def _error(code, message):
    return {"type": "ERROR", "code": code, "message": message}


class ClientHandler(threading.Thread):
    """Serves one connected client (one thread per client)."""

    def __init__(self, server, sock, address, connection_id, channel=None):
        super().__init__(name=f"ClientHandler-{connection_id}", daemon=True)
        self.server = server
        self.sock = sock
        self.address = address
        self.connection_id = connection_id
        self.channel = channel
        self._send_lock = threading.Lock()   # router will also send here

    # ---- sending ---------------------------------------------------------
    def send(self, message):
        """Send one message to this client. Returns False if it failed
        (the client is gone; the receive loop will clean up)."""
        with self._send_lock:
            try:
                frame = self.channel.wrap(message) if self.channel else message
                self.sock.sendall(encode_frame(frame))
                return True
            except Exception:
                return False

    # ---- main loop -------------------------------------------------------
    def run(self):
        self.server.log(f"connected    {self.connection_id}")
        reason = "client disconnected"
        try:
            if self.channel is not None and hasattr(self.channel,
                                                    "handshake"):
                try:
                    self.channel.handshake(self.sock)
                except Exception as exc:        # bad or no handshake
                    reason = f"handshake failed: {exc}"
                    try:                        # plain: no key yet
                        self.sock.sendall(encode_frame(_error(
                            "handshake_failed",
                            "Secure channel handshake failed")))
                    except OSError:
                        pass
                    return
                self.server.log(f"secured      {self.connection_id}")
            while not self.server.stopping:
                try:
                    frame = recv_frame(self.sock)
                except TimeoutError:
                    continue                        # idle client is fine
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
                    # tampered, replayed or reflected frame, or wrong key
                    reason = f"channel check failed: {exc}"
                    return
                reply = self.handle(message)
                if reply is not None and not self.send(reply):
                    return
                # Push queued messages only after AUTH_OK has been written.
                if (isinstance(message, dict) and message.get("type") == "LOGIN"
                        and isinstance(reply, dict) and reply.get("type") == "AUTH_OK"):
                    username = self.server.auth_service.validate_token(
                        reply.get("token"), self.connection_id)
                    self.server.deliver_pending(self, username)
        finally:
            self.server.client_finished(self, reason)

    def handle(self, message):
        """Return the reply for one request (or None for no reply)."""
        if not isinstance(message, dict):
            return _error("bad_request", "Malformed request")

        kind = message.get("type")
        if kind in AUTH_TYPES:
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

            if not self.server.message_store.can_reply(sender, recipient, reply_to):
                return _error("bad_request", "The message you are replying to was not found.")
            saved = self.server.message_store.save(
                sender, recipient, body, message_id, reply_to,
                message_hash, signature, signature_algorithm
            )
            # Online delivery is an optimization. The durable mailbox remains
            # pending until the recipient explicitly acknowledges the message.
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
            # The requester receives the normal request/reply frame below.
            # Push the tombstone only to the other participant; otherwise the
            # requester can consume the push as the reply and leave the actual
            # reply queued for the next request.
            for participant in participants:
                if participant == username:
                    continue
                target = self.server.get_online(participant)
                if target is not None:
                    target.send({"type": "MESSAGE_DELETED",
                                 "message_id": message_id, "scope": "everyone"})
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
            destroy()                               # wipe K_ch
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class RelayServer:
    def __init__(self, auth_service, host=DEFAULT_BIND_HOST,
                 port=DEFAULT_PORT, timeout=SOCKET_TIMEOUT,
                 max_clients=MAX_CLIENTS, channel_factory=None, logger=None,
                 message_store=None):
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
        """Push pending messages; they remain queued until CHAT_ACK."""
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

    # ---- start / stop ----------------------------------------------------
    def start(self):
        """Bind, listen and start accepting clients. Returns self. If port
        is 0 the OS picks a free port, and self.port is set to it."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):       # Windows
            listener.setsockopt(socket.SOL_SOCKET,
                                socket.SO_EXCLUSIVEADDRUSE, 1)
        else:                                            # quick restart
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.host, self.port))
            listener.listen()
        except OSError:
            listener.close()
            raise
        listener.settimeout(1.0)            # so stop() is noticed quickly
        self._listener = listener
        self.port = listener.getsockname()[1]
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="RelayServer-accept", daemon=True)
        self._accept_thread.start()
        self.log(f"listening on {self.host}:{self.port}")
        return self

    def stop(self):
        """Stop accepting, disconnect every client and end their sessions."""
        self.stopping = True
        if self._listener is not None:
            self._listener.close()

        # The accept loop may have registered a handler just before shutdown
        # but not started its thread yet. Wait for that loop before joining.
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)

        handlers = self.clients
        for handler in handlers:
            handler.close()
        for handler in handlers:
            # join() raises when called before Thread.start().
            if handler.ident is not None:
                handler.join(timeout=2)
        self.log("stopped")

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # ---- accepting clients -----------------------------------------------
    def _accept_loop(self):
        while not self.stopping:
            try:
                sock, address = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return                              # listener closed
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
        """Called by a ClientHandler when its client leaves."""
        self.unregister_online(handler)
        with self._lock:
            self._clients.discard(handler)
        # ends every session that was logged in on this connection
        self.auth_service.end_connection(handler.connection_id)
        handler.close()
        self.log(f"disconnected {handler.connection_id} ({reason})")
