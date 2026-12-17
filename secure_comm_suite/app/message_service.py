import base64
import binascii
import hashlib
import json
import threading

from crypto.block_cipher import IntegrityError, decrypt, encrypt
from crypto.errors import CryptoError
from crypto.hashing import sha256_hex, verify_digest
from crypto.public_key import import_public, unwrap_session_key, wrap_session_key
from keys.key_manager import get_contact_fingerprint, verify_contact_fingerprint

ENVELOPE_PREFIX = "SCS-E2E1:"
ENVELOPE_VERSION = 1
CIPHER_ALGORITHM = "AES-128-EAX"
WRAP_ALGORITHM = "RSA-OAEP-SHA256"
MAX_TEXT_BYTES = 8000

STATUS_ENCRYPTED = "End-to-end encrypted"
STATUS_PLAINTEXT = "Not end-to-end encrypted"
STATUS_FAILED = "Could not decrypt"


class MessageServiceError(CryptoError):
    pass


class UntrustedContactError(MessageServiceError):
    pass


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(value, field):
    if not isinstance(value, str) or not value:
        raise MessageServiceError(f"Missing {field}")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise MessageServiceError(f"Malformed {field}") from None


def _norm(username):
    return username.strip().casefold()


def associated_data(sender, recipient, message_id, reply_to=None):
    return json.dumps(
        {
            "v": ENVELOPE_VERSION,
            "sender": _norm(sender),
            "recipient": _norm(recipient),
            "message_id": str(message_id),
            "reply_to": reply_to,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def is_encrypted(text):
    return isinstance(text, str) and text.startswith(ENVELOPE_PREFIX)


def parse_envelope(text):
    if not is_encrypted(text):
        raise MessageServiceError("Not an encrypted message")
    try:
        envelope = json.loads(text[len(ENVELOPE_PREFIX):])
    except ValueError:
        raise MessageServiceError("Malformed encrypted message") from None
    if not isinstance(envelope, dict):
        raise MessageServiceError("Malformed encrypted message")
    if (envelope.get("v") != ENVELOPE_VERSION
            or envelope.get("alg") != CIPHER_ALGORITHM
            or envelope.get("wrap") != WRAP_ALGORITHM):
        raise MessageServiceError("Unsupported encryption format")
    if not isinstance(envelope.get("keys"), dict):
        raise MessageServiceError("Malformed encrypted message")
    return envelope


def get_trusted_public_key(owner, contact, transport, client_dir):
    pinned = get_contact_fingerprint(owner, contact, client_dir)
    if not pinned:
        raise UntrustedContactError(
            f"Add {contact} to Trusted Contacts and verify their fingerprint "
            "before sending encrypted messages."
        )
    if callable(getattr(transport, "get_public_key", None)):
        record = transport.get_public_key(contact)
    else:
        record = transport.request({"type": "GET_PUBKEY", "username": contact})
    if not isinstance(record, dict) or record.get("type") == "ERROR":
        raise MessageServiceError(f"Could not get {contact}'s public key.")
    pem = record.get("public_key")
    if not isinstance(pem, str) or not pem:
        raise MessageServiceError(f"Could not get {contact}'s public key.")
    public_key = import_public(pem.encode("ascii"))
    if not verify_contact_fingerprint(public_key, pinned):
        raise UntrustedContactError(
            f"The server returned a different key for {contact} than the one "
            "you trusted. The message was not sent."
        )
    return public_key


class MessageService:

    def __init__(self, username, private_key, session_keys):
        if not isinstance(username, str) or not username.strip():
            raise ValueError("username is required")
        self.username = username
        self._private_key = private_key
        self._public_key = private_key.publickey()
        self._session_keys = session_keys
        self._wrapped = {}
        self._unwrapped = {}
        self._lock = threading.Lock()

    def _conversation_key(self, partner, recipient_key):
        keys = self._session_keys
        name = _norm(partner)
        if not keys.has_session_key(name) or keys.needs_rotation(name):
            if keys.has_session_key(name):
                keys.rotate_session_key(name)
            else:
                keys.create_session_key(name)
            self._wrapped.pop(name, None)

        session_key = keys.get_session_key(name)
        version = keys.get_key_info(name)["version"]
        recipient_der = recipient_key.export_key(format="DER")

        cached = self._wrapped.get(name)
        if cached is None or cached[0] != version or cached[1] != recipient_der:
            wrapped = {
                _norm(partner): _b64(wrap_session_key(session_key, recipient_key)),
                _norm(self.username): _b64(wrap_session_key(session_key, self._public_key)),
            }
            cached = (version, recipient_der, wrapped)
            self._wrapped[name] = cached
        return session_key, cached[2]

    def encrypt_text(self, recipient, text, message_id, recipient_key,
                     reply_to=None):
        if not isinstance(text, str) or not text:
            raise ValueError("Message cannot be empty.")
        if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            raise ValueError(
                f"Message is too long (maximum {MAX_TEXT_BYTES} bytes).")

        with self._lock:
            session_key, wrapped = self._conversation_key(recipient, recipient_key)
            inner = json.dumps(
                {"body": text, "sha256": sha256_hex(text.encode("utf-8"))},
                ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            aad = associated_data(self.username, recipient, message_id, reply_to)
            nonce, ciphertext, tag = encrypt(session_key, inner, aad)
            self._session_keys.record_message(_norm(recipient))

        envelope = {
            "v": ENVELOPE_VERSION,
            "alg": CIPHER_ALGORITHM,
            "wrap": WRAP_ALGORITHM,
            "keys": dict(wrapped),
            "nonce": _b64(nonce),
            "ct": _b64(ciphertext),
            "tag": _b64(tag),
        }
        return ENVELOPE_PREFIX + json.dumps(envelope, separators=(",", ":"))

    def _unwrap(self, wrapped_b64):
        wrapped = _unb64(wrapped_b64, "wrapped key")
        cache_id = hashlib.sha256(wrapped).digest()
        with self._lock:
            key = self._unwrapped.get(cache_id)
            if key is not None:
                return bytes(key)
        key = unwrap_session_key(wrapped, self._private_key)
        with self._lock:
            self._unwrapped[cache_id] = bytearray(key)
        return key

    def decrypt_text(self, sender, recipient, message_id, text, reply_to=None):
        envelope = parse_envelope(text)
        me = _norm(self.username)
        if me not in (_norm(sender), _norm(recipient)):
            raise MessageServiceError("This message is not addressed to you")
        wrapped = envelope["keys"].get(me)
        if wrapped is None:
            raise MessageServiceError("No key for this user in the message")

        session_key = self._unwrap(wrapped)
        aad = associated_data(sender, recipient, message_id, reply_to)
        inner = decrypt(session_key,
                        _unb64(envelope.get("nonce"), "nonce"),
                        _unb64(envelope.get("ct"), "ciphertext"),
                        _unb64(envelope.get("tag"), "tag"),
                        aad)
        try:
            payload = json.loads(inner.decode("utf-8"))
            body, digest = payload["body"], payload["sha256"]
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            raise MessageServiceError("Malformed message payload") from None
        if not isinstance(body, str) or not verify_digest(body.encode("utf-8"), digest):
            raise IntegrityError("SHA-256 digest does not match")
        return body

    def decrypt_item(self, item, me=None):
        result = dict(item)
        text = item.get("text", item.get("body", ""))
        sender = item.get("sender") or item.get("from") or ""
        recipient = item.get("recipient") or item.get("to") or (me or self.username)
        if item.get("deleted_at") or not is_encrypted(text):
            result["body"] = text if isinstance(text, str) else ""
            result["encryption_status"] = (
                STATUS_PLAINTEXT if not item.get("deleted_at") else "")
            return result
        try:
            result["body"] = self.decrypt_text(
                sender, recipient, item.get("message_id", ""), text,
                item.get("reply_to"))
            result["encryption_status"] = STATUS_ENCRYPTED
        except Exception:
            result["body"] = "[Encrypted message could not be decrypted]"
            result["encryption_status"] = STATUS_FAILED
        return result

    def destroy(self):
        with self._lock:
            for key in self._unwrapped.values():
                for i in range(len(key)):
                    key[i] = 0
            self._unwrapped.clear()
            self._wrapped.clear()
            self._private_key = None
