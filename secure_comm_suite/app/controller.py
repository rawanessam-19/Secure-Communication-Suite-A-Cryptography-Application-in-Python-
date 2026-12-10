
"""Session controller for the Secure Communication Suite."""

import threading
import uuid
from datetime import datetime, timezone

from auth.auth_client import AuthClient
from keys.key_manager import SessionKeyManager, get_contact_fingerprint
from crypto.hashing import fingerprint
from crypto.public_key import import_public
from crypto.message_signing import sign_chat_message, verify_chat_message
from app.message_service import MessageService, get_trusted_public_key


REASON_LOGOUT = "logout"
REASON_EXPIRED = "expired"


class NotLoggedInError(Exception):
    """Raised when an operation requires an active session."""


class SessionController:
    def __init__(self, auth_client: AuthClient):
        self.auth_client = auth_client
        self.session = None
        self.session_keys = None
        self.message_service = None

        self._listeners = []
        self._lock = threading.RLock()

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
                raise NotLoggedInError("You are not logged in.")

            return self.session

    def add_logout_listener(self, callback):
        if not callable(callback):
            raise TypeError("Logout listener must be callable.")

        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def remove_logout_listener(self, callback):
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def register(self, username, password, confirm=None):
        return self.auth_client.register(
            username,
            password,
            confirm,
        )

    def login(self, username, password):
        if self.is_logged_in:
            self.logout()

        session = self.auth_client.login(username, password)
        transport = self.auth_client.transport

        try:
            if hasattr(transport, "set_token"):
                transport.set_token(session.token)

            session_keys = SessionKeyManager()

        except Exception:
            if hasattr(transport, "set_token"):
                try:
                    transport.set_token(None)
                except Exception:
                    pass

            try:
                self.auth_client.logout(session)
            except Exception:
                pass

            raise

        with self._lock:
            self.session = session
            self.session_keys = session_keys
            self.message_service = None     # created on first use

        return session

    def _messages(self):
        """Return the end-to-end MessageService for the current session."""
        session = self.require_session()
        with self._lock:
            if self.message_service is None:
                self.message_service = MessageService(
                    session.username, session.private_key, self.session_keys
                )
            return self.message_service

    def open_message(self, item):
        """Decrypt a received or stored message for display. Call it after
        verify_message(), which checks the signature on the ciphertext."""
        return self._messages().decrypt_item(item, self.username)

    def send_message(self, recipient, message, reply_to=None):
        """Submit a message through the authenticated transport."""

        session = self.require_session()

        recipient = (
            recipient.strip()
            if isinstance(recipient, str)
            else ""
        )

        message = (
            message.strip()
            if isinstance(message, str)
            else ""
        )

        if not recipient:
            raise ValueError("Enter a recipient username.")

        if not message:
            raise ValueError("Message cannot be empty.")

        if recipient.casefold() == session.username.casefold():
            raise ValueError("You cannot send a message to yourself.")

        transport = self.auth_client.transport

        # This operation uses request(), so validate the method
        # that is actually called.
        if not callable(getattr(transport, "request", None)):
            raise ConnectionError(
                "The network transport does not support requests."
            )

        message_id = str(uuid.uuid4())

        sent_at = (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )

        # End-to-end encryption: only a pinned, matching recipient key is used.
        recipient_key = get_trusted_public_key(
            session.username, recipient, transport, self.auth_client.client_dir
        )
        encrypted_text = self._messages().encrypt_text(
            recipient, message, message_id, recipient_key, reply_to
        )

        # Encrypt-then-sign: the signature covers the ciphertext the server stores.
        signature_data = sign_chat_message(
            session.username, recipient, message_id, encrypted_text,
            session.private_key, reply_to
        )
        reply = transport.request({
            "type": "CHAT",
            "to": recipient,
            "text": encrypted_text,
            "message_id": message_id,
            "reply_to": reply_to,
            **signature_data,
        })

        if not isinstance(reply, dict):
            raise ConnectionError(
                "The server returned an invalid response."
            )

        if reply.get("type") == "ERROR":
            raise RuntimeError(
                reply.get("message", "The server rejected the message.")
            )

        if reply.get("type") != "CHAT_ACCEPTED":
            raise RuntimeError(
                "The server did not confirm that the message was saved."
            )

        return {
            "message_id": reply.get("message_id", message_id),
            "sent_at": reply.get("sent_at", sent_at),
            **signature_data,
            "sender": session.username,
            "recipient": recipient,
            "body": message,
            "reply_to": reply_to,
            "encryption_status": "End-to-end encrypted",
            "verification_status": (
                "Verified" if verify_chat_message({
                    "sender": session.username, "recipient": recipient,
                    "message_id": message_id, "body": encrypted_text,
                    "reply_to": reply_to, **signature_data
                }, session.private_key.publickey()) else "Verification failed"
            ),
        }

    def verify_message(self, item):
        """Verify a message only against the sender's locally trusted key pin."""
        session = self.require_session()
        if item.get("deleted_at"):
            return "Deleted message"
        sender = item.get("sender") or item.get("from")
        if not isinstance(sender, str) or not sender:
            return "Unverified — sender missing"
        if not item.get("signature") or not item.get("message_hash"):
            return "Unverified — legacy message"
        try:
            if sender.casefold() == session.username.casefold():
                public_key = session.private_key.publickey()
            else:
                pinned = get_contact_fingerprint(
                    session.username, sender, self.auth_client.client_dir
                )
                if not pinned:
                    return "Unverified — contact not trusted"
                transport = self.auth_client.transport
                if callable(getattr(transport, "get_public_key", None)):
                    record = transport.get_public_key(sender)
                else:
                    record = transport.request({"type": "GET_PUBKEY", "username": sender})
                if not isinstance(record, dict) or record.get("type") == "ERROR":
                    return "Unverified — public key unavailable"
                pem = record.get("public_key")
                public_key = import_public(pem.encode("ascii") if isinstance(pem, str) else pem)
                if fingerprint(public_key).replace(":", "").upper() != pinned.replace(":", "").replace(" ", "").upper():
                    return "Verification failed — trusted key mismatch"
            normalized = dict(item)
            normalized["sender"] = sender
            normalized["recipient"] = item.get("recipient") or item.get("to") or session.username
            normalized["body"] = item.get("body", item.get("text", ""))
            return ("Verified" if verify_chat_message(normalized, public_key)
                    else "Verification failed")
        except Exception:
            return "Verification failed"

    def acknowledge_message(self, message_id):
        """Acknowledge a message after it is placed in the chat UI."""

        self.require_session()

        if not isinstance(message_id, str) or not message_id.strip():
            raise ValueError("A valid message ID is required.")

        transport = self.auth_client.transport

        if not callable(getattr(transport, "send", None)):
            raise ConnectionError(
                "The network transport does not support sending packets."
            )

        transport.send({
            "type": "CHAT_ACK",
            "message_id": message_id,
        })

    def set_message_reaction(self, message_id, emoji):
        """Add/replace the current user's reaction, or remove it with None."""
        self.require_session()
        if not isinstance(message_id, str) or not message_id.strip():
            raise ValueError("A valid message ID is required.")
        if emoji is not None and (
                not isinstance(emoji, str) or not emoji or len(emoji) > 16):
            raise ValueError("Choose a valid emoji reaction.")
        reply = self.auth_client.transport.request({
            "type": "REACT",
            "message_id": message_id,
            "emoji": emoji,
        })
        if not isinstance(reply, dict) or reply.get("type") == "ERROR":
            raise RuntimeError(
                reply.get("message", "Could not update reaction.")
                if isinstance(reply, dict) else
                "The server returned an invalid reaction response."
            )
        if reply.get("type") != "REACTION_UPDATED":
            raise RuntimeError("The server did not confirm the reaction.")
        return True

    def delete_message(self, message_id, scope="me"):
        """Delete a message for the current user or for both participants."""
        self.require_session()
        if not isinstance(message_id, str) or not message_id.strip():
            raise ValueError("A valid message ID is required.")
        kind = "DELETE_FOR_EVERYONE" if scope == "everyone" else "DELETE_FOR_ME"
        if scope not in ("me", "everyone"):
            raise ValueError("Invalid deletion scope.")
        reply = self.auth_client.transport.request({
            "type": kind, "message_id": message_id
        })
        if not isinstance(reply, dict) or reply.get("type") == "ERROR":
            raise RuntimeError(
                reply.get("message", "Could not delete the message.")
                if isinstance(reply, dict) else "Invalid server response."
            )
        if reply.get("type") != "MESSAGE_DELETED":
            raise RuntimeError("The server did not confirm message deletion.")
        return True

    def get_conversation_history(self, username):
        """Return persisted conversation history with a contact."""

        self.require_session()

        if not isinstance(username, str) or not username.strip():
            raise ValueError("Enter a contact username.")

        reply = self.auth_client.transport.request({
            "type": "GET_HISTORY",
            "username": username.strip(),
        })

        if not isinstance(reply, dict):
            raise ConnectionError(
                "The server returned an invalid history response."
            )

        if reply.get("type") == "ERROR":
            raise RuntimeError(
                reply.get("message", "Could not load history.")
            )

        if reply.get("type") != "HISTORY":
            raise RuntimeError(
                "The server returned an invalid history response."
            )

        messages = reply.get("messages", [])

        if not isinstance(messages, list):
            raise RuntimeError(
                "The server returned invalid conversation history."
            )

        opened = []
        for item in messages:
            item["verification_status"] = self.verify_message(item)
            opened.append(self.open_message(item))
        return opened

    def logout(self):
        with self._lock:
            session = self.session

            if session is None:
                return False

            self.session = None

            keys = self.session_keys
            self.session_keys = None
            messages = self.message_service
            self.message_service = None

        # Destroy in-memory conversation keys.
        if keys is not None:
            keys.destroy_session_keys()
        if messages is not None:
            messages.destroy()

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
            if self.session is None:
                return

            self.session = None

            keys = self.session_keys
            self.session_keys = None
            messages = self.message_service
            self.message_service = None

        if keys is not None:
            keys.destroy_session_keys()
        if messages is not None:
            messages.destroy()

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
