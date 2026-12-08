"""
controller.py - Session controller (CSE461, Phase 4; SDD Section 3.2)

Owns everything that belongs to one logged-in user on the client:

    session        username, session token and unlocked private key
    session_keys   SessionKeyManager with the conversation keys K_AB

    register(username, password, confirm) -> fingerprint
    login(username, password)             -> Session
    logout()                              ends the session (SDD demo step 12)
    session_expired()                     the server refused the token

On logout or expiry every conversation key is wiped
(destroy_session_keys), the token is sent back to the server, and the
private key and token are forgotten. Listeners registered with
add_logout_listener() are told why, so the GUI can return to the login
window.

This step covers authentication and sessions. The worker and network
threads that the controller will also own are added with the network layer.
"""

import threading

from auth.auth_client import AuthClient
from key_manager import SessionKeyManager

REASON_LOGOUT = "logout"
REASON_EXPIRED = "expired"


class NotLoggedInError(Exception):
    """An action needs a logged-in user."""


class SessionController:
    def __init__(self, auth_client: AuthClient):
        self.auth_client = auth_client
        self.session = None
        self.session_keys = None
        self._listeners = []
        self._lock = threading.Lock()

    # ---- state -----------------------------------------------------------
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
        """callback(reason) is called after every logout or expiry."""
        self._listeners.append(callback)

    # ---- registration and login -----------------------------------------
    def register(self, username, password, confirm=None):
        return self.auth_client.register(username, password, confirm)

    def login(self, username, password):
        """Log in and start a new session. Any previous session is ended
        first, so two users never share one controller."""
        if self.is_logged_in:
            self.logout()
        session = self.auth_client.login(username, password)
        with self._lock:
            self.session = session
            self.session_keys = SessionKeyManager()
        return session

    # ---- ending the session ----------------------------------------------
    def logout(self):
        """End the session: wipe keys, tell the server, forget secrets.
        Safe to call when not logged in."""
        session = self._clear()
        if session is None:
            return False
        self.auth_client.logout(session)
        self._notify(REASON_LOGOUT)
        return True

    def session_expired(self):
        """The server answered "Invalid or expired session": clear the local
        state without contacting the server (the token is already dead)."""
        if self._clear() is not None:
            self._notify(REASON_EXPIRED)

    def _clear(self):
        with self._lock:
            session, self.session = self.session, None
            keys, self.session_keys = self.session_keys, None
        if keys is not None:
            keys.destroy_session_keys()
        return session

    def _notify(self, reason):
        for callback in list(self._listeners):
            callback(reason)
