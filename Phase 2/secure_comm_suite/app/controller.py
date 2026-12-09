
"""Session controller for the Secure Communication Suite."""

import threading
import uuid
from datetime import datetime, timezone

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

    def send_message(self, recipient, message):
        """Submit a text message to the authenticated relay server."""
        session = self.require_session()
        recipient = recipient.strip() if isinstance(recipient, str) else ""
        message = message.strip() if isinstance(message, str) else ""
        if not recipient:
            raise ValueError("Enter a recipient username.")
        if not message:
            raise ValueError("Message cannot be empty.")
        if recipient.casefold() == session.username.casefold():
            raise ValueError("You cannot send a message to yourself.")

        transport = self.auth_client.transport
        if not hasattr(transport, "send_packet"):
            raise ConnectionError("The network messaging transport is unavailable.")
        message_id = str(uuid.uuid4())
        sent_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        reply = transport.request({
            "type": "CHAT", "to": recipient, "text": message,
            "message_id": message_id,
        })
        if reply.get("type") == "ERROR":
            raise RuntimeError(reply.get("message", "The server rejected the message."))
        if reply.get("type") != "CHAT_ACCEPTED":
            raise RuntimeError("The server did not confirm that the message was saved.")
        return {
            "message_id": reply.get("message_id", message_id),
            "sent_at": reply.get("sent_at", sent_at),
        }

    def acknowledge_message(self, message_id):
        """Acknowledge a message after it has been placed in the chat UI."""
        self.require_session()
        transport = self.auth_client.transport
        transport.send({"type": "CHAT_ACK", "message_id": message_id})

    def get_conversation_history(self, username):
        """Return persisted conversation history with a contact."""
        self.require_session()
        reply = self.auth_client.transport.request({
            "type": "GET_HISTORY", "username": username.strip()
        })
        if reply.get("type") == "ERROR":
            raise RuntimeError(reply.get("message", "Could not load history."))
        if reply.get("type") != "HISTORY":
            raise RuntimeError("The server returned an invalid history response.")
        return reply.get("messages", [])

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
