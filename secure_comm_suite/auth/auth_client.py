"""
auth_client.py - Client side of registration and login
(CSE461, Phase 4; SDD Section 4.5 and Table 11: login / register)

    AuthClient(transport).register(username, password, confirm) -> fingerprint
    AuthClient(transport).login(username, password)             -> Session
    AuthClient(transport).logout(session)

Registration (SDD 4.5):
  1. validate_credentials() checks the rules before anything is sent.
  2. create_identity() generates the RSA key pair and saves the private key
     encrypted with the password.
  3. REGISTER {username, password, public_key} is sent; if the server
     refuses, the new key files are deleted again.
  4. The fingerprint the server stored must match the local key.

Login (SDD 4.5):
  1. LOGIN {username, password} is sent; AUTH_OK carries the session token.
  2. The private key is unlocked with the same password (load_identity), so
     access needs both the correct password and the user's key file. If it
     cannot be unlocked, the new server session is logged out again.

The transport is anything with request(message) -> reply. LocalTransport
(below) passes requests straight to an in-process AuthService until the
Phase 4 network layer exists; the network client will offer the same
request() method, so nothing here changes.
"""

import os

from auth import authentication as auth
from keys import key_manager as km
from auth.auth_requests import handle_auth_request
from crypto.errors import KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import import_public

MAX_TOKEN_LENGTH = 128


class AuthClientError(Exception):
    """A registration or login problem, with a message for the user."""


class AccountLockedError(AuthClientError):
    """The account is locked; seconds_left says for how long."""

    def __init__(self, message, seconds_left):
        super().__init__(message)
        self.seconds_left = seconds_left


class Session:
    """The logged-in user's session on the client."""

    __slots__ = ("username", "token", "private_key", "fingerprint")

    def __init__(self, username, token, private_key):
        self.username = username
        self.token = token
        self.private_key = private_key
        self.fingerprint = fingerprint(private_key)

    def __repr__(self):
        # never print the token or the private key
        return f"<Session user={self.username!r}>"


class LocalTransport:
    """Sends requests to an AuthService in this process, the same way the
    server's ClientHandler will once the network layer exists."""

    def __init__(self, service, connection_id="local"):
        self.service = service
        self.connection_id = connection_id

    def request(self, message):
        return handle_auth_request(self.service, message, self.connection_id)

    def close(self):
        """Like a dropped connection: ends this connection's sessions."""
        self.service.end_connection(self.connection_id)


class AuthClient:
    def __init__(self, transport, client_dir=km.DEFAULT_CLIENT_DIR):
        self.transport = transport
        self.client_dir = client_dir

    # ---- helpers ---------------------------------------------------------
    def _send(self, message):
        try:
            reply = self.transport.request(message)
        except (OSError, ConnectionError) as exc:
            raise AuthClientError("Could not reach the server. Check the "
                                  "connection and try again.") from exc
        if not isinstance(reply, dict) or not isinstance(reply.get("type"),
                                                         str):
            raise AuthClientError("The server sent an invalid reply.")
        return reply

    @staticmethod
    def _raise_for(reply):
        """Turn an AUTH_FAIL or ERROR reply into an exception."""
        message = reply.get("message")
        if not isinstance(message, str) or not message:
            message = "The request was refused."
        if reply.get("reason") == "locked":
            seconds = reply.get("seconds_left")
            raise AccountLockedError(message,
                                     seconds if type(seconds) is int else 0)
        raise AuthClientError(message)

    def _delete_identity(self, username):
        """Undo create_identity() after the server refused the account."""
        folder = os.path.join(self.client_dir, username)
        for name in (km.PRIVATE_KEY_FILE, km.PUBLIC_KEY_FILE):
            try:
                os.remove(os.path.join(folder, name))
            except FileNotFoundError:
                pass
        try:
            os.rmdir(folder)
        except OSError:
            pass                           # not empty or already gone

    # ---- registration ----------------------------------------------------
    def register(self, username, password, confirm=None):
        """Create the key pair and the server account.

        Returns the key fingerprint to show the user. Raises AuthClientError
        with a message for the user if anything fails.
        """
        try:
            auth.validate_credentials(username, password)
        except auth.CredentialError as e:
            raise AuthClientError(str(e)) from None
        if confirm is not None and confirm != password:
            raise AuthClientError("The two passwords do not match")
        if km.identity_exists(username, self.client_dir):
            # never overwrite an existing private key
            raise AuthClientError(
                f"This computer already has a key for '{username}'. "
                "Log in instead, or choose another username.")

        public_pem = km.create_identity(username, password, self.client_dir)
        local_fp = fingerprint(import_public(public_pem))
        try:
            reply = self._send({"type": "REGISTER", "username": username,
                                "password": password,
                                "public_key": public_pem.decode("ascii")})
            if reply["type"] != "REGISTER_OK":
                self._raise_for(reply)
            if reply.get("fingerprint") != local_fp:
                raise AuthClientError(
                    "The server stored a different key than the one created "
                    "on this computer. Registration was cancelled.")
        except BaseException:
            self._delete_identity(username)
            raise
        return local_fp

    # ---- login / logout --------------------------------------------------
    def login(self, username, password):
        """Authenticate with the server, then unlock the private key.
        Returns a Session. Raises AuthClientError / AccountLockedError."""
        if (not isinstance(username, str) or not username
                or not isinstance(password, str) or not password):
            raise AuthClientError("Enter your username and password")

        reply = self._send({"type": "LOGIN", "username": username,
                            "password": password})
        if reply["type"] != "AUTH_OK":
            self._raise_for(reply)
        token = reply.get("token")
        if (not isinstance(token, str) or not token
                or len(token) > MAX_TOKEN_LENGTH):
            raise AuthClientError("The server sent an invalid reply.")

        try:
            private_key = km.load_identity(username, password, self.client_dir)
        except (KeyLoadError, km.CryptoError) as exc:
            self._logout_token(token)
            if not km.identity_exists(username, self.client_dir):
                raise AuthClientError(
                    f"No key file for '{username}' on this computer. Log in "
                    "from the computer where you registered.") from exc
            raise AuthClientError(
                "Your password is correct, but your key file could not be "
                "unlocked or does not match. It may be damaged.") from exc
        return Session(username, token, private_key)

    def _logout_token(self, token):
        try:
            self._send({"type": "LOGOUT", "token": token})
        except AuthClientError:
            pass               # the server ends the session on disconnect

    def logout(self, session):
        """End the session on the server. Never raises: the client clears
        its own state whatever the server answers."""
        if session is not None and session.token:
            self._logout_token(session.token)
