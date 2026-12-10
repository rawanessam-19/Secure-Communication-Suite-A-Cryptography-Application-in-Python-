
"""
key_manager.py - Key Management Module (CSE461, Phase 3)

Rawan's Phase 3 implementation:
1. Session-key sharing
2. Accepting shared session keys
3. Trusted-contact fingerprint verification

Uses RSA-OAEP, RSA-PSS and SHA-256.
Includes strict envelope and input validation, and replay protection:
every envelope carries a signed timestamp and random nonce, and a
ReplayGuard refuses an envelope it has already accepted.

Later sections: session-key life cycle, encrypted key storage, the server
key pair and contact pinning (trust on first use, contacts.json).
"""

import base64
import binascii
import datetime
import hmac
import json
import os
import re
import tempfile
import threading
import time

from Crypto.PublicKey.RSA import RsaKey

from config import RSA_BITS

from crypto.block_cipher import KEY_SIZE, generate_key
from crypto.errors import CryptoError, KeyLoadError, KeyWrapError
from crypto.hashing import fingerprint
from crypto.public_key import (
    SESSION_KEY_SIZES,
    export_private,
    export_public,
    generate_keypair,
    import_private,
    import_public,
    sign_message,
    verify_signature,
    wrap_session_key,
    unwrap_session_key,
)

ENVELOPE_VERSION = 2              # 2: adds timestamp and nonce
WRAP_ALGORITHM = "RSA-OAEP-SHA256"
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
FINGERPRINT_LENGTH = 64

# Replay protection
ENVELOPE_NONCE_SIZE = 16          # random bytes per envelope
MAX_ENVELOPE_AGE = 5 * 60         # older envelopes are refused (seconds)
MAX_CLOCK_SKEW = 60               # allowed difference between clocks (seconds)


class ReplayGuard:
    """Remembers the envelopes that were accepted recently, so the same
    envelope (for example an old key share recorded by an attacker) cannot
    be accepted a second time.

    Only envelopes younger than MAX_ENVELOPE_AGE can pass the timestamp
    check, so a nonce only has to be remembered for that long; older entries
    are dropped automatically and memory stays small. Thread-safe.
    """

    def __init__(self, max_age=MAX_ENVELOPE_AGE, clock_skew=MAX_CLOCK_SKEW):
        self.max_age = max_age
        self.clock_skew = clock_skew
        self._seen = {}               # (sender fingerprint, nonce) -> timestamp
        self._lock = threading.Lock()

    def check_and_remember(self, sender_fingerprint, nonce, timestamp, now):
        """Raise KeyWrapError if this envelope was already accepted,
        otherwise remember it."""
        key = (_normalise_fingerprint(sender_fingerprint), bytes(nonce))
        with self._lock:
            limit = now - self.max_age - self.clock_skew
            for old in [k for k, ts in self._seen.items() if ts < limit]:
                del self._seen[old]
            if key in self._seen:
                raise KeyWrapError("Replayed key share")
            self._seen[key] = timestamp

    def __len__(self):
        with self._lock:
            return len(self._seen)


# used when no guard is passed, so replay protection is on by default
# (one client process serves one user)
_default_replay_guard = ReplayGuard()


def _normalise_fingerprint(value):
    """Validate and normalize a SHA-256 hexadecimal fingerprint."""
    if not isinstance(value, str):
        raise CryptoError("Fingerprint must be a string")

    normalized = "".join(
        ch for ch in value.upper() if ch not in " :-"
    )

    if (
        len(normalized) != FINGERPRINT_LENGTH
        or any(ch not in "0123456789ABCDEF" for ch in normalized)
    ):
        raise CryptoError("Invalid SHA-256 fingerprint format")

    return normalized


def verify_contact_fingerprint(contact_public_key, trusted_fingerprint):
    """Compare a contact's public key with a trusted fingerprint."""
    actual = fingerprint(contact_public_key)

    return hmac.compare_digest(
        _normalise_fingerprint(actual),
        _normalise_fingerprint(trusted_fingerprint),
    )


def _validate_identifier(value, field_name):
    """Ensure sender and recipient identifiers are valid."""
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 255
    ):
        raise CryptoError(f"Invalid {field_name}")


def _canonical_signed_data(envelope):
    """Serialize signed envelope fields consistently."""
    fields = {
        "version": envelope["version"],
        "algorithm": envelope["algorithm"],
        "signature_algorithm": envelope["signature_algorithm"],
        "sender_id": envelope["sender_id"],
        "recipient_id": envelope["recipient_id"],
        "sender_fingerprint": envelope["sender_fingerprint"],
        "recipient_fingerprint": envelope["recipient_fingerprint"],
        "wrapped_session_key": envelope["wrapped_session_key"],
        "timestamp": envelope["timestamp"],
        "nonce": envelope["nonce"],
    }

    return json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _decode_base64(value, field_name):
    """Decode a Base64 field and reject malformed input."""
    if not isinstance(value, str) or not value:
        raise KeyWrapError(f"Invalid {field_name}")

    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise KeyWrapError(f"Malformed {field_name}") from exc

    if not decoded:
        raise KeyWrapError(f"Empty {field_name}")

    return decoded


def share_session_key(
    session_key,
    recipient_public_key,
    sender_private_key,
    sender_id,
    recipient_id,
    clock=time.time,
):
    """
    Share an AES session key securely.

    1. Encrypt the session key using RSA-OAEP.
    2. Include sender and recipient fingerprints, the current time and a
       random nonce (replay protection).
    3. Sign the envelope using RSA-PSS.
    """

    if not isinstance(session_key, (bytes, bytearray)):
        raise CryptoError("Session key must be bytes")

    if len(session_key) not in SESSION_KEY_SIZES:
        raise CryptoError("Session key must be 16, 24 or 32 bytes")

    _validate_identifier(sender_id, "sender ID")
    _validate_identifier(recipient_id, "recipient ID")

    envelope = {
        "version": ENVELOPE_VERSION,
        "algorithm": WRAP_ALGORITHM,
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "sender_fingerprint": fingerprint(
            sender_private_key.publickey()
        ),
        "recipient_fingerprint": fingerprint(
            recipient_public_key
        ),
        "wrapped_session_key": base64.b64encode(
            wrap_session_key(
                bytes(session_key),
                recipient_public_key,
            )
        ).decode("ascii"),
        "timestamp": int(clock()),
        "nonce": base64.b64encode(
            os.urandom(ENVELOPE_NONCE_SIZE)
        ).decode("ascii"),
    }

    signature = sign_message(
        _canonical_signed_data(envelope),
        sender_private_key,
    )

    envelope["signature"] = base64.b64encode(
        signature
    ).decode("ascii")

    return envelope


def accept_shared_session_key(
    envelope,
    recipient_private_key,
    sender_public_key,
    trusted_sender_fingerprint,
    expected_recipient_id=None,
    replay_guard=None,
    clock=time.time,
):
    """
    Accept a shared session key only after validating:
    - Envelope structure and supported algorithms
    - Freshness: timestamp no older than MAX_ENVELOPE_AGE and not more than
      MAX_CLOCK_SKEW in the future
    - Trusted sender fingerprint
    - Sender and recipient fingerprints
    - Recipient identity
    - Digital signature
    - Not seen before (replay_guard; the module's default guard is used
      when none is given)

    The session key is unwrapped only after successful verification.
    """
    if replay_guard is None:
        replay_guard = _default_replay_guard

    if not isinstance(envelope, dict):
        raise KeyWrapError("Invalid envelope")

    required = {
        "version",
        "algorithm",
        "signature_algorithm",
        "sender_id",
        "recipient_id",
        "sender_fingerprint",
        "recipient_fingerprint",
        "wrapped_session_key",
        "timestamp",
        "nonce",
        "signature",
    }

    if set(envelope.keys()) != required:
        raise KeyWrapError("Missing or unexpected envelope fields")

    # Validate version and algorithm identifiers.
    if (
        type(envelope["version"]) is not int
        or envelope["version"] != ENVELOPE_VERSION
    ):
        raise KeyWrapError("Unsupported envelope version")

    if envelope["algorithm"] != WRAP_ALGORITHM:
        raise KeyWrapError("Unsupported wrapping algorithm")

    if envelope["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise KeyWrapError("Unsupported signature algorithm")

    # Freshness: a recorded old envelope is refused.
    timestamp = envelope["timestamp"]
    if type(timestamp) is not int:
        raise KeyWrapError("Invalid envelope timestamp")
    now = clock()
    if now - timestamp > MAX_ENVELOPE_AGE:
        raise KeyWrapError("Key share has expired")
    if timestamp - now > MAX_CLOCK_SKEW:
        raise KeyWrapError("Key share timestamp is in the future")

    nonce = _decode_base64(envelope["nonce"], "nonce")
    if len(nonce) != ENVELOPE_NONCE_SIZE:
        raise KeyWrapError("Invalid envelope nonce")

    try:
        _validate_identifier(envelope["sender_id"], "sender ID")
        _validate_identifier(envelope["recipient_id"], "recipient ID")

        if expected_recipient_id is not None:
            _validate_identifier(
                expected_recipient_id,
                "expected recipient ID",
            )

            if envelope["recipient_id"] != expected_recipient_id:
                raise KeyWrapError(
                    "Envelope addressed to another recipient"
                )

        # Validate fingerprint formats before comparison.
        _normalise_fingerprint(envelope["sender_fingerprint"])
        _normalise_fingerprint(envelope["recipient_fingerprint"])
        _normalise_fingerprint(trusted_sender_fingerprint)

        # Verify sender against independently trusted fingerprint.
        if not verify_contact_fingerprint(
            sender_public_key,
            trusted_sender_fingerprint,
        ):
            raise KeyWrapError("Untrusted sender fingerprint")

        # Verify sender key matches envelope.
        if not verify_contact_fingerprint(
            sender_public_key,
            envelope["sender_fingerprint"],
        ):
            raise KeyWrapError("Sender fingerprint mismatch")

        # Verify recipient key matches envelope.
        if not verify_contact_fingerprint(
            recipient_private_key.publickey(),
            envelope["recipient_fingerprint"],
        ):
            raise KeyWrapError("Recipient fingerprint mismatch")

        signature = _decode_base64(
            envelope["signature"],
            "signature",
        )

        wrapped_key = _decode_base64(
            envelope["wrapped_session_key"],
            "wrapped session key",
        )

        signed_data = _canonical_signed_data(envelope)

    except KeyWrapError:
        raise
    except (ValueError, TypeError, KeyError, CryptoError) as exc:
        raise KeyWrapError(
            "Malformed session-key envelope"
        ) from exc

    # Authenticate the envelope before unwrapping the session key.
    try:
        signature_valid = verify_signature(
            signed_data,
            signature,
            sender_public_key,
        )
    except Exception as exc:
        raise KeyWrapError("Signature verification failed") from exc

    if not signature_valid:
        raise KeyWrapError("Invalid envelope signature")

    # Only authenticated envelopes reach the replay cache, so an attacker
    # cannot fill it with junk.
    replay_guard.check_and_remember(
        envelope["sender_fingerprint"], nonce, timestamp, now,
    )

    # Unwrap only after all authentication checks pass.
    try:
        return unwrap_session_key(
            wrapped_key,
            recipient_private_key,
        )
    except Exception as exc:
        raise KeyWrapError("Unable to unwrap session key") from exc


# ==========================================================================
# Mohammed's Phase 3 implementation:
# Session key generation, rotation and destruction
# (System Design Document, Section 4.4, Tables 7 and 8)
#
#   * new_session_key()        -> new random 16-byte AES-128 key (K_AB)
#   * SessionKeyManager        -> one key per chat partner, in memory only
#       create_session_key / install_session_key / get_session_key
#       record_message / needs_rotation        (1,000-message limit)
#       rotate_session_key(partner, share=None)
#       destroy_session_key / destroy_session_keys   (logout)
#
# Keys come only from the OS CSPRNG, are never written to disk, and are
# overwritten with zeros when rotated or destroyed (best effort in Python).
# ==========================================================================

# --------------------------------------------------------------------------
# Parameters (Table 7 of the SDD)
# --------------------------------------------------------------------------
SESSION_KEY_SIZE = KEY_SIZE        # 16 bytes -> AES-128
MAX_MESSAGES_PER_KEY = 1000        # rotate K_AB after this many messages


class SessionKeyError(CryptoError):
    """Raised when no usable session key exists for a partner
    (never created, or already destroyed)."""


# --------------------------------------------------------------------------
# Key generation
# --------------------------------------------------------------------------
def new_session_key():
    """Return a new random 16-byte conversation key (AES-128)."""
    return generate_key()


def _wipe(buffer):
    """Overwrite a bytearray with zeros in place."""
    for i in range(len(buffer)):
        buffer[i] = 0


class _SessionKey:
    """One conversation key plus the data needed to decide when to rotate."""

    __slots__ = ("key", "created_at", "messages", "version")

    def __init__(self, key, version):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("session key must be bytes")
        if len(key) != SESSION_KEY_SIZE:
            raise ValueError(
                f"session key must be {SESSION_KEY_SIZE} bytes, got {len(key)}")
        self.key = bytearray(key)        # mutable, so it can be wiped
        self.created_at = time.time()
        self.messages = 0
        self.version = version           # 1, 2, 3 ... increases on rotation

    def destroy(self):
        _wipe(self.key)
        self.key = None


# --------------------------------------------------------------------------
# Session key manager
# --------------------------------------------------------------------------
class SessionKeyManager:
    """Holds the in-memory session keys of the logged-in user, one per partner.

    Thread safe: the encryption and decryption worker threads can call it
    at the same time.
    """

    def __init__(self, max_messages=MAX_MESSAGES_PER_KEY):
        self.max_messages = max_messages
        self._keys = {}                  # partner username -> _SessionKey
        self._lock = threading.Lock()

    # ----- generation ----------------------------------------------------
    def create_session_key(self, partner):
        """Generate a new key for a conversation with `partner` and store it.
        Any old key for that partner is destroyed first. Returns the key."""
        return self._store(partner, new_session_key())

    def install_session_key(self, partner, key):
        """Store a key that was received from `partner` (after
        accept_shared_session_key() has verified and unwrapped it)."""
        return self._store(partner, key)

    def _store(self, partner, key):
        with self._lock:
            old = self._keys.pop(partner, None)
            version = old.version + 1 if old else 1
            if old:
                old.destroy()
            entry = _SessionKey(key, version)
            self._keys[partner] = entry
            return bytes(entry.key)

    # ----- use -----------------------------------------------------------
    def has_session_key(self, partner):
        with self._lock:
            return partner in self._keys

    def get_session_key(self, partner):
        """Return the current key for `partner`, or raise SessionKeyError."""
        with self._lock:
            return bytes(self._entry(partner).key)

    def get_key_info(self, partner):
        """Return non-secret details (for the GUI / logs): version,
        messages used and creation time. Never includes the key itself."""
        with self._lock:
            e = self._entry(partner)
            return {"partner": partner, "version": e.version,
                    "messages": e.messages, "created_at": e.created_at}

    def record_message(self, partner):
        """Count one message sent or received with this key.
        Returns True when the key has reached its limit and must be rotated."""
        with self._lock:
            e = self._entry(partner)
            e.messages += 1
            return e.messages >= self.max_messages

    def needs_rotation(self, partner):
        with self._lock:
            return self._entry(partner).messages >= self.max_messages

    # ----- rotation ------------------------------------------------------
    def rotate_session_key(self, partner, share=None):
        """Replace K_AB with a fresh key (manual rotation or after
        MAX_MESSAGES_PER_KEY messages).

        Args:
            partner: the chat partner's username.
            share:   optional function share(partner, key) -> envelope. Use it
                     to send the new key with share_session_key(), e.g.
                       share=lambda p, k: share_session_key(
                           k, partner_public_key, my_private_key, me, p)
                     Its result is returned so the caller can send it.

        Returns:
            (new_key, packet)   packet is None when `share` is not given.
        """
        with self._lock:
            self._entry(partner)         # must already have a session
        new_key = self.create_session_key(partner)
        packet = share(partner, new_key) if share else None
        return new_key, packet

    # ----- destruction ---------------------------------------------------
    def destroy_session_key(self, partner):
        """Wipe and forget the key for one partner (e.g. chat closed).
        Returns True if a key existed."""
        with self._lock:
            entry = self._keys.pop(partner, None)
            if entry:
                entry.destroy()
            return entry is not None

    def destroy_session_keys(self):
        """Called on logout: wipe and forget every session key.
        Returns how many keys were destroyed."""
        with self._lock:
            count = len(self._keys)
            for entry in self._keys.values():
                entry.destroy()
            self._keys.clear()
            return count

    # ----- helpers -------------------------------------------------------
    def _entry(self, partner):
        """Caller must hold the lock."""
        try:
            return self._keys[partner]
        except KeyError:
            raise SessionKeyError(f"no session key for '{partner}'") from None

    def __len__(self):
        with self._lock:
            return len(self._keys)

    def __repr__(self):
        # Never print key material.
        return f"<SessionKeyManager partners={sorted(self._keys)}>"


# ==========================================================================
# Ahmed's Phase 3 implementation:
# Public/private key storage, loading and private-key protection
# (System Design Document, Section 4.4 Table 8 and Section 5.2)
#
#   client_data/<username>/private_key.pem   PKCS#8, scrypt + AES-128-CBC,
#                                            encrypted with the user's password
#   client_data/<username>/public_key.pem    plain SubjectPublicKeyInfo PEM
#
#   * create_identity(username, password)  -> public PEM (sent on REGISTER)
#   * load_identity(username, password)    -> private RsaKey (after AUTH_OK)
#   * load_public_key(username)            -> public RsaKey
#   * change_identity_password(username, old, new)
#   * save_private_key / load_private_key  -> any key file, e.g. the server
#                                             key in server_data/server_key.pem
#
# The private key is never written to disk unencrypted. Files are written
# atomically (temp file + os.replace) and with owner-only permissions.
# ==========================================================================

DEFAULT_CLIENT_DIR = "client_data"
PRIVATE_KEY_FILE = "private_key.pem"
PUBLIC_KEY_FILE = "public_key.pem"
MAX_KEY_FILE_SIZE = 64 * 1024        # a 2048-bit PEM is ~2 KB; refuse junk

# same rule as the SRS: 3-20 letters, digits or underscore.
# it also stops names like "../bob" from escaping client_data/
_USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")   # use fullmatch: "$" would accept a trailing newline


def _check_username(username):
    if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
        raise CryptoError("username must be 3-20 letters, digits or underscore")


def _user_dir(username, base_dir):
    _check_username(username)
    return os.path.join(base_dir, username)


def _atomic_write(path, data, mode=0o600):
    """Write bytes to path so that a crash never leaves a half-written file."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp_")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":          # on Windows the user-profile ACLs apply
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def _read_key_file(path):
    try:
        size = os.path.getsize(path)
        if size == 0 or size > MAX_KEY_FILE_SIZE:
            raise KeyLoadError("key file has an invalid size")
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise KeyLoadError("key file not found") from None
    except OSError as exc:
        raise KeyLoadError("could not read key file") from exc


# --------------------------------------------------------------------------
# Generic key files (used for user identities and the server key)
# --------------------------------------------------------------------------
def save_private_key(key, path, passphrase, overwrite=False):
    """Encrypt the private key with the passphrase and save it to path."""
    if not overwrite and os.path.exists(path):
        raise CryptoError("key file already exists")
    _atomic_write(path, export_private(key, passphrase))


def load_private_key(path, passphrase):
    """Load and decrypt a private key. Wrong passphrase -> KeyLoadError."""
    return import_private(_read_key_file(path), passphrase)


def save_public_key(key, path):
    _atomic_write(path, export_public(key), mode=0o644)


def load_public_key_file(path):
    return import_public(_read_key_file(path))


# --------------------------------------------------------------------------
# User identity (Table 9: create_identity / load_identity)
# --------------------------------------------------------------------------
def identity_exists(username, base_dir=DEFAULT_CLIENT_DIR):
    folder = _user_dir(username, base_dir)
    return os.path.isfile(os.path.join(folder, PRIVATE_KEY_FILE))


def create_identity(username, password, base_dir=DEFAULT_CLIENT_DIR,
                    overwrite=False):
    """Generate the user's RSA-2048 key pair at registration.

    The private key is saved encrypted with the password, the public key is
    saved next to it, and the public PEM is returned so the client can send
    it to the server in the REGISTER request.
    """
    folder = _user_dir(username, base_dir)
    priv_path = os.path.join(folder, PRIVATE_KEY_FILE)
    if os.path.exists(priv_path) and not overwrite:
        raise CryptoError(f"an identity for '{username}' already exists")

    key = generate_keypair()
    # private key first: if this fails nothing usable is left behind
    save_private_key(key, priv_path, password, overwrite=True)
    save_public_key(key, os.path.join(folder, PUBLIC_KEY_FILE))
    return export_public(key)


def load_identity(username, password, base_dir=DEFAULT_CLIENT_DIR):
    """Unlock the user's private key after a successful login.

    Raises KeyLoadError if the password is wrong, a file is missing or
    corrupted, or the stored public key does not belong to the private key
    (for example if someone replaced public_key.pem).
    """
    folder = _user_dir(username, base_dir)
    private_key = load_private_key(os.path.join(folder, PRIVATE_KEY_FILE),
                                   password)
    public_key = load_public_key_file(os.path.join(folder, PUBLIC_KEY_FILE))
    if private_key.publickey() != public_key:
        raise KeyLoadError("public_key.pem does not match the private key")
    return private_key


def load_public_key(username, base_dir=DEFAULT_CLIENT_DIR):
    """Load the user's own public key (no password needed)."""
    folder = _user_dir(username, base_dir)
    return load_public_key_file(os.path.join(folder, PUBLIC_KEY_FILE))


def change_identity_password(username, old_password, new_password,
                             base_dir=DEFAULT_CLIENT_DIR):
    """Re-encrypt the private key under a new password.

    The key pair itself does not change, so contacts' pinned fingerprints
    stay valid.
    """
    key = load_identity(username, old_password, base_dir)
    folder = _user_dir(username, base_dir)
    save_private_key(key, os.path.join(folder, PRIVATE_KEY_FILE),
                     new_password, overwrite=True)


# ==========================================================================
# Server key pair (System Design Document, Section 4.4 Table 8, Section 5.2)
#
#   server_data/server_key.pem   RSA-2048, PKCS#8 encrypted with the server
#                                passphrase (scrypt + AES-128-CBC)
#
#   * load_or_create_server_key(passphrase) -> (RsaKey, created)
#       called by the server at start-up: generates the key on the first
#       start, loads it on every later start
#   * create_server_key / load_server_key / server_key_exists
#
# Clients wrap the channel key K_ch with the server's public key and pin the
# server's fingerprint, so the key must stay the same across restarts. A
# wrong passphrase or a damaged file is therefore an error: the server never
# silently generates a replacement key.
# ==========================================================================

DEFAULT_SERVER_DIR = "server_data"
SERVER_KEY_FILE = "server_key.pem"
SERVER_PASSPHRASE_MIN = 8

# stops two threads in one server process from both generating a key
_server_key_lock = threading.Lock()


def _server_key_path(base_dir):
    return os.path.join(base_dir, SERVER_KEY_FILE)


def server_key_exists(base_dir=DEFAULT_SERVER_DIR):
    return os.path.isfile(_server_key_path(base_dir))


def create_server_key(passphrase, base_dir=DEFAULT_SERVER_DIR,
                      overwrite=False):
    """Generate the server's RSA-2048 key pair and save it encrypted.

    Refuses to replace an existing key unless overwrite=True, because every
    client that pinned the old fingerprint would then reject the server.
    Returns the private RsaKey.
    """
    if not isinstance(passphrase, str) or len(passphrase) < SERVER_PASSPHRASE_MIN:
        raise CryptoError(
            f"server passphrase must be at least {SERVER_PASSPHRASE_MIN} "
            "characters")
    key = generate_keypair()
    save_private_key(key, _server_key_path(base_dir), passphrase,
                     overwrite=overwrite)
    return key


def load_server_key(passphrase, base_dir=DEFAULT_SERVER_DIR):
    """Load and decrypt the server key. Raises KeyLoadError if the file is
    missing or damaged, the passphrase is wrong, or the key is too short."""
    key = load_private_key(_server_key_path(base_dir), passphrase)
    if key.size_in_bits() < RSA_BITS:
        raise KeyLoadError("server key is shorter than 2048 bits")
    return key


def load_or_create_server_key(passphrase, base_dir=DEFAULT_SERVER_DIR):
    """Server start-up: return (key, created).

    created is True on the first start, when a new key was generated (the
    server should then print its fingerprint so clients can pin it).
    """
    with _server_key_lock:
        if server_key_exists(base_dir):
            return load_server_key(passphrase, base_dir), False
        return create_server_key(passphrase, base_dir), True


# ==========================================================================
# Contact pinning - trust on first use (TOFU)
# (System Design Document, Section 4.4 Table 9 and Section 5.3)
#
#   client_data/<owner>/contacts.json
#     {"version": 1,
#      "contacts": {"bob": {"fingerprint": "5A10:C3E2:...",
#                           "first_seen": "2026-12-01T10:20:00Z",
#                           "verified_in_person": false}}}
#
#   * check_contact(owner, contact, public_key)   automatic check whenever a
#       contact's key arrives: pins it the first time, raises
#       ContactKeyChangedError if it ever differs from the pinned one
#   * pin_contact(owner, contact, public_key, replace=False)
#       explicit pin, e.g. the user accepts a new key in the Key Manager tab
#   * get_contact_fingerprint(owner, contact)    the trusted fingerprint to
#       pass to accept_shared_session_key()
#   * mark_contact_verified(owner, contact, fingerprint_compared)
#   * list_contacts / remove_contact
#
# A changed key is never accepted silently: it may mean a man-in-the-middle
# (e.g. a compromised server handing out its own key for "bob").
# ==========================================================================

CONTACTS_FILE = "contacts.json"
CONTACTS_FILE_VERSION = 1
MAX_CONTACTS_FILE_SIZE = 4 * 1024 * 1024

PIN_NEW = "new"          # first time this contact was seen: key now pinned
PIN_MATCH = "match"      # key matches the pinned fingerprint

# one client process serves one user, so a module lock is enough to stop two
# threads (e.g. GUI and network receiver) from losing each other's updates
_contacts_lock = threading.Lock()


class ContactKeyChangedError(CryptoError):
    """A contact presented a public key that differs from the pinned one."""

    def __init__(self, contact, pinned_fingerprint, presented_fingerprint):
        self.contact = contact
        self.pinned_fingerprint = pinned_fingerprint
        self.presented_fingerprint = presented_fingerprint
        super().__init__(
            f"WARNING: the public key of '{contact}' has CHANGED.\n"
            f"  pinned:    {pinned_fingerprint}\n"
            f"  presented: {presented_fingerprint}\n"
            "Someone may be intercepting your messages. Do not trust this key "
            f"until you have compared the new fingerprint with {contact} "
            "in person."
        )


def _utc_now():
    return (datetime.datetime.now(datetime.timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


def _contact_public_key(public_key):
    """Accept an RsaKey or a public PEM (bytes/str); return a public RsaKey.
    Goes through import_public so short keys and private keys are refused."""
    if isinstance(public_key, RsaKey):
        public_key = export_public(public_key.publickey())
    try:
        if isinstance(public_key, str):
            public_key = public_key.encode("ascii")
        return import_public(public_key)
    except (TypeError, UnicodeError) as exc:
        raise KeyLoadError("invalid contact public key") from exc


def _contacts_path(owner, base_dir):
    return os.path.join(_user_dir(owner, base_dir), CONTACTS_FILE)


def _load_contacts(path):
    """Read contacts.json. Missing file -> no contacts yet. A damaged file is
    an error: starting empty would silently re-pin whatever key arrives next,
    which is exactly what pinning must prevent."""
    if not os.path.exists(path):
        return {}
    try:
        if os.path.getsize(path) > MAX_CONTACTS_FILE_SIZE:
            raise KeyLoadError("contacts file is too large")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise KeyLoadError("contacts file could not be read") from exc

    if (not isinstance(data, dict)
            or data.get("version") != CONTACTS_FILE_VERSION
            or not isinstance(data.get("contacts"), dict)):
        raise KeyLoadError("contacts file has an invalid format")

    contacts = data["contacts"]
    for name, record in contacts.items():
        try:
            _check_username(name)
            if (not isinstance(record, dict)
                    or not isinstance(record.get("first_seen"), str)
                    or type(record.get("verified_in_person")) is not bool):
                raise CryptoError("bad record")
            _normalise_fingerprint(record.get("fingerprint"))
        except CryptoError as exc:
            raise KeyLoadError("contacts file has an invalid record") from exc
    return contacts


def _save_contacts(path, contacts):
    data = {"version": CONTACTS_FILE_VERSION, "contacts": contacts}
    payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
    _atomic_write(path, payload, mode=0o600)


def _same_fingerprint(a, b):
    return hmac.compare_digest(_normalise_fingerprint(a),
                               _normalise_fingerprint(b))


def _new_contact_record(fp, verified_in_person=False):
    return {"fingerprint": fp, "first_seen": _utc_now(),
            "verified_in_person": bool(verified_in_person)}


def check_contact(owner, contact, public_key, base_dir=DEFAULT_CLIENT_DIR):
    """Trust-on-first-use check of a contact's public key.

    First time: the fingerprint is pinned and status is PIN_NEW.
    Same key as pinned: status is PIN_MATCH.
    Different key: raises ContactKeyChangedError; the pin is NOT changed.

    Returns a dict: status, contact, fingerprint, first_seen,
    verified_in_person.
    """
    _check_username(contact)
    fp = fingerprint(_contact_public_key(public_key))
    path = _contacts_path(owner, base_dir)

    with _contacts_lock:
        contacts = _load_contacts(path)
        record = contacts.get(contact)
        if record is None:
            record = _new_contact_record(fp)
            contacts[contact] = record
            _save_contacts(path, contacts)
            status = PIN_NEW
        elif _same_fingerprint(record["fingerprint"], fp):
            status = PIN_MATCH
        else:
            raise ContactKeyChangedError(contact, record["fingerprint"], fp)
    return dict(record, status=status, contact=contact)


def pin_contact(owner, contact, public_key, base_dir=DEFAULT_CLIENT_DIR,
                replace=False, verified_in_person=False):
    """Explicitly pin a contact's public key and return its fingerprint.

    If a different key is already pinned this raises ContactKeyChangedError,
    unless replace=True (the user has confirmed the new key, ideally by
    comparing fingerprints in person). Replacing a key resets
    verified_in_person to the value given here.
    """
    _check_username(contact)
    fp = fingerprint(_contact_public_key(public_key))
    path = _contacts_path(owner, base_dir)

    with _contacts_lock:
        contacts = _load_contacts(path)
        record = contacts.get(contact)
        if record is not None and _same_fingerprint(record["fingerprint"], fp):
            if verified_in_person and not record["verified_in_person"]:
                record["verified_in_person"] = True
                _save_contacts(path, contacts)
            return record["fingerprint"]
        if record is not None and not replace:
            raise ContactKeyChangedError(contact, record["fingerprint"], fp)
        contacts[contact] = _new_contact_record(fp, verified_in_person)
        _save_contacts(path, contacts)
    return fp


def get_contact_fingerprint(owner, contact, base_dir=DEFAULT_CLIENT_DIR):
    """Return the pinned fingerprint of `contact`, or None if not pinned."""
    _check_username(contact)
    with _contacts_lock:
        record = _load_contacts(_contacts_path(owner, base_dir)).get(contact)
    return record["fingerprint"] if record else None


def mark_contact_verified(owner, contact, fingerprint_compared,
                          base_dir=DEFAULT_CLIENT_DIR):
    """Record that the user compared fingerprints with `contact` in person.

    Returns True if `fingerprint_compared` matches the pinned fingerprint
    (the contact is then marked verified). Returns False on a mismatch and
    changes nothing. Raises CryptoError if the contact is not pinned or the
    fingerprint is malformed.
    """
    _check_username(contact)
    _normalise_fingerprint(fingerprint_compared)
    path = _contacts_path(owner, base_dir)

    with _contacts_lock:
        contacts = _load_contacts(path)
        record = contacts.get(contact)
        if record is None:
            raise CryptoError(f"no pinned key for '{contact}'")
        if not _same_fingerprint(record["fingerprint"], fingerprint_compared):
            return False
        if not record["verified_in_person"]:
            record["verified_in_person"] = True
            _save_contacts(path, contacts)
    return True


def list_contacts(owner, base_dir=DEFAULT_CLIENT_DIR):
    """Return {contact: record} for the Key Manager tab (copies; public data
    only)."""
    with _contacts_lock:
        contacts = _load_contacts(_contacts_path(owner, base_dir))
    return {name: dict(record) for name, record in contacts.items()}


def remove_contact(owner, contact, base_dir=DEFAULT_CLIENT_DIR):
    """Forget a pinned contact. Returns True if it was pinned."""
    _check_username(contact)
    path = _contacts_path(owner, base_dir)
    with _contacts_lock:
        contacts = _load_contacts(path)
        if contacts.pop(contact, None) is None:
            return False
        _save_contacts(path, contacts)
    return True
