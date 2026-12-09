
"""Session controller for the Secure Communication Suite."""

import threading

from auth.auth_client import AuthClient
from key_manager import SessionKeyManager

REASON_LOGOUT = "logout"
REASON_EXPIRED = "expired"


class NotLoggedInError(Exception):
    """Raised when an operation requires an active session."""


class SessionController:

    def __init__(self, auth_client: AuthClient):
        self.auth_client = auth_client
        self.session = None
        self.session_keys = None

        self._listeners = []
        self._lock = threading.RLock()

        # Monitor unexpected network disconnections.
        transport = self.auth_client.transport

        if hasattr(transport, "on_disconnect"):
            transport.on_disconnect(
                lambda reason: self.session_expired()
            )

    @property
    def is_logged_in(self):
        with self._lock:
            return self.session is not None

    @property
    def username(self):
        with self._lock:
            return self.session.username if self.session else None

    def require_session(self):
        with self._lock:
            if self.session is None:
                raise NotLoggedInError("You are not logged in")

            return self.session

    def add_logout_listener(self, callback):
        with self._lock:
            self._listeners.append(callback)

    def register(self, username, password, confirm=None):
        return self.auth_client.register(
            username, password, confirm
        )

    def login(self, username, password):

        if self.is_logged_in:
            self.logout()

        session = self.auth_client.login(username, password)

        with self._lock:
            self.session = session
            self.session_keys = SessionKeyManager()

        # Attach the authenticated token to future network requests.
        transport = self.auth_client.transport

        if hasattr(transport, "set_token"):
            transport.set_token(session.token)

        return session

    def logout(self):

        with self._lock:
            session = self.session

            if session is None:
                return False

            self.session = None

            keys = self.session_keys
            self.session_keys = None

        # Destroy conversation keys before returning to login.
        if keys is not None:
            keys.destroy_session_keys()

        try:
            self.auth_client.logout(session)
        finally:
            transport = self.auth_client.transport

            if hasattr(transport, "set_token"):
                transport.set_token(None)

            self._notify(REASON_LOGOUT)

        return True

    def session_expired(self):

        with self._lock:
            session = self.session

            if session is None:
                return

            self.session = None

            keys = self.session_keys
            self.session_keys = None

        if keys is not None:
            keys.destroy_session_keys()

        transport = self.auth_client.transport

        if hasattr(transport, "set_token"):
            transport.set_token(None)

        self._notify(REASON_EXPIRED)

    def _notify(self, reason):

        with self._lock:
            listeners = list(self._listeners)

        for callback in listeners:
            try:
                callback(reason)
            except Exception:
                # A GUI listener must not interrupt session cleanup.
                pass
