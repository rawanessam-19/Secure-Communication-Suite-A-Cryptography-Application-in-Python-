import os

from auth import authentication as auth
from keys import key_manager as km
from auth.auth_requests import handle_auth_request
from crypto.errors import KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import import_public
from crypto.public_key import sign_message

MAX_TOKEN_LENGTH = 128


class AuthClientError(Exception):
    pass


class AccountLockedError(AuthClientError):

    def __init__(self, message, seconds_left):
        super().__init__(message)
        self.seconds_left = seconds_left


class Session:

    __slots__ = ("username", "token", "private_key", "fingerprint")

    def __init__(self, username, token, private_key):
        self.username = username
        self.token = token
        self.private_key = private_key
        self.fingerprint = fingerprint(private_key)

    def __repr__(self):
        return f"<Session user={self.username!r}>"


class LocalTransport:

    def __init__(self, service, connection_id="local"):
        self.service = service
        self.connection_id = connection_id

    def request(self, message):
        return handle_auth_request(self.service, message, self.connection_id)

    def close(self):
        self.service.end_connection(self.connection_id)


class AuthClient:
    def __init__(self, transport, client_dir=km.DEFAULT_CLIENT_DIR):
        self.transport = transport
        self.client_dir = client_dir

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
        message = reply.get("message")
        if not isinstance(message, str) or not message:
            message = "The request was refused."
        if reply.get("reason") == "locked":
            seconds = reply.get("seconds_left")
            raise AccountLockedError(message,
                                     seconds if type(seconds) is int else 0)
        raise AuthClientError(message)

    def _delete_identity(self, username):
        folder = os.path.join(self.client_dir, username)
        for name in (km.PRIVATE_KEY_FILE, km.PUBLIC_KEY_FILE):
            try:
                os.remove(os.path.join(folder, name))
            except FileNotFoundError:
                pass
        try:
            os.rmdir(folder)
        except OSError:
            pass

    def register(self, username, password, confirm=None):
        try:
            auth.validate_credentials(username, password)
        except auth.CredentialError as e:
            raise AuthClientError(str(e)) from None
        if confirm is not None and confirm != password:
            raise AuthClientError("The two passwords do not match")
        if km.identity_exists(username, self.client_dir):
            raise AuthClientError(
                f"This computer already has a key for '{username}'. "
                "Log in instead, or choose another username.")

        public_pem = km.create_identity(username, password, self.client_dir)
        local_fp = fingerprint(import_public(public_pem))
        try:
            request = {"type": "REGISTER", "username": username,
                       "password": password,
                       "public_key": public_pem.decode("ascii")}
            connection = getattr(self.transport, "connection", None)
            if connection is not None:
                net = connection()
                nonce = getattr(getattr(net, "channel", None),
                                "server_nonce", None)
                if nonce is not None:
                    import base64
                    if not isinstance(nonce, bytes) or len(nonce) != 16:
                        raise AuthClientError("The server registration challenge is invalid")
                    private_key = km.load_identity(username, password,
                                                   self.client_dir)
                    proof = b"SCS-REGISTER|" + username.encode("utf-8") + b"|" + nonce
                    request["proof"] = base64.b64encode(
                        sign_message(proof, private_key)).decode("ascii")
                    request["challenge"] = base64.b64encode(nonce).decode("ascii")
            reply = self._send(request)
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

    def login(self, username, password):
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
            pass

    def logout(self, session):
        if session is not None and session.token:
            self._logout_token(session.token)
