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
from network_client import (DEFAULT_PORT, SOCKET_TIMEOUT, FrameTooLargeError,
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
        frame = self.channel.wrap(message) if self.channel else message
        data = encode_frame(frame)
        with self._send_lock:
            try:
                self.sock.sendall(data)
                return True
            except OSError:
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
        finally:
            self.server.client_finished(self, reason)

    def handle(self, message):
        """Return the reply for one request (or None for no reply)."""
        kind = message.get("type")
        if kind in AUTH_TYPES:
            return handle_auth_request(self.server.auth_service, message,
                                       self.connection_id)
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
                 max_clients=MAX_CLIENTS, channel_factory=None, logger=None):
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

    def log(self, text):
        if self._logger:
            self._logger(text)

    @property
    def clients(self):
        with self._lock:
            return set(self._clients)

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
        for handler in self.clients:
            handler.close()
        for handler in self.clients:
            handler.join(timeout=2)
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)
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
        with self._lock:
            self._clients.discard(handler)
        # ends every session that was logged in on this connection
        self.auth_service.end_connection(handler.connection_id)
        handler.close()
        self.log(f"disconnected {handler.connection_id} ({reason})")
