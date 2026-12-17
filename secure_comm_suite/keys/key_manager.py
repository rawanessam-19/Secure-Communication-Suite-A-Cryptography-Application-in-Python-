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

ENVELOPE_VERSION = 2
WRAP_ALGORITHM = "RSA-OAEP-SHA256"
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
FINGERPRINT_LENGTH = 64

ENVELOPE_NONCE_SIZE = 16
MAX_ENVELOPE_AGE = 5 * 60
MAX_CLOCK_SKEW = 60


class ReplayGuard:

    def __init__(self, max_age=MAX_ENVELOPE_AGE, clock_skew=MAX_CLOCK_SKEW):
        self.max_age = max_age
        self.clock_skew = clock_skew
        self._seen = {}
        self._lock = threading.Lock()

    def check_and_remember(self, sender_fingerprint, nonce, timestamp, now):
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


_default_replay_guard = ReplayGuard()


def _normalise_fingerprint(value):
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
    actual = fingerprint(contact_public_key)

    return hmac.compare_digest(
        _normalise_fingerprint(actual),
        _normalise_fingerprint(trusted_fingerprint),
    )


def _validate_identifier(value, field_name):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 255
    ):
        raise CryptoError(f"Invalid {field_name}")


def _canonical_signed_data(envelope):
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

    if (
        type(envelope["version"]) is not int
        or envelope["version"] != ENVELOPE_VERSION
    ):
        raise KeyWrapError("Unsupported envelope version")

    if envelope["algorithm"] != WRAP_ALGORITHM:
        raise KeyWrapError("Unsupported wrapping algorithm")

    if envelope["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise KeyWrapError("Unsupported signature algorithm")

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

        _normalise_fingerprint(envelope["sender_fingerprint"])
        _normalise_fingerprint(envelope["recipient_fingerprint"])
        _normalise_fingerprint(trusted_sender_fingerprint)

        if not verify_contact_fingerprint(
            sender_public_key,
            trusted_sender_fingerprint,
        ):
            raise KeyWrapError("Untrusted sender fingerprint")

        if not verify_contact_fingerprint(
            sender_public_key,
            envelope["sender_fingerprint"],
        ):
            raise KeyWrapError("Sender fingerprint mismatch")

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

    replay_guard.check_and_remember(
        envelope["sender_fingerprint"], nonce, timestamp, now,
    )

    try:
        return unwrap_session_key(
            wrapped_key,
            recipient_private_key,
        )
    except Exception as exc:
        raise KeyWrapError("Unable to unwrap session key") from exc


SESSION_KEY_SIZE = KEY_SIZE
MAX_MESSAGES_PER_KEY = 1000


class SessionKeyError(CryptoError):
    pass


def new_session_key():
    return generate_key()


def _wipe(buffer):
    for i in range(len(buffer)):
        buffer[i] = 0


class _SessionKey:

    __slots__ = ("key", "created_at", "messages", "version")

    def __init__(self, key, version):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("session key must be bytes")
        if len(key) != SESSION_KEY_SIZE:
            raise ValueError(
                f"session key must be {SESSION_KEY_SIZE} bytes, got {len(key)}")
        self.key = bytearray(key)
        self.created_at = time.time()
        self.messages = 0
        self.version = version

    def destroy(self):
        _wipe(self.key)
        self.key = None


class SessionKeyManager:

    def __init__(self, max_messages=MAX_MESSAGES_PER_KEY):
        self.max_messages = max_messages
        self._keys = {}
        self._lock = threading.Lock()

    def create_session_key(self, partner):
        return self._store(partner, new_session_key())

    def install_session_key(self, partner, key):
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

    def has_session_key(self, partner):
        with self._lock:
            return partner in self._keys

    def get_session_key(self, partner):
        with self._lock:
            return bytes(self._entry(partner).key)

    def partners(self):
        with self._lock:
            return sorted(self._keys)

    def get_key_info(self, partner):
        with self._lock:
            e = self._entry(partner)
            return {"partner": partner, "version": e.version,
                    "messages": e.messages, "created_at": e.created_at}

    def record_message(self, partner):
        with self._lock:
            e = self._entry(partner)
            e.messages += 1
            return e.messages >= self.max_messages

    def needs_rotation(self, partner):
        with self._lock:
            return self._entry(partner).messages >= self.max_messages

    def rotate_session_key(self, partner, share=None):
        with self._lock:
            self._entry(partner)
        new_key = self.create_session_key(partner)
        packet = share(partner, new_key) if share else None
        return new_key, packet

    def destroy_session_key(self, partner):
        with self._lock:
            entry = self._keys.pop(partner, None)
            if entry:
                entry.destroy()
            return entry is not None

    def destroy_session_keys(self):
        with self._lock:
            count = len(self._keys)
            for entry in self._keys.values():
                entry.destroy()
            self._keys.clear()
            return count

    def _entry(self, partner):
        try:
            return self._keys[partner]
        except KeyError:
            raise SessionKeyError(f"no session key for '{partner}'") from None

    def __len__(self):
        with self._lock:
            return len(self._keys)

    def __repr__(self):
        return f"<SessionKeyManager partners={sorted(self._keys)}>"


DEFAULT_CLIENT_DIR = "client_data"
PRIVATE_KEY_FILE = "private_key.pem"
PUBLIC_KEY_FILE = "public_key.pem"
MAX_KEY_FILE_SIZE = 64 * 1024

_USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")


def _check_username(username):
    if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
        raise CryptoError("username must be 3-20 letters, digits or underscore")


def _user_dir(username, base_dir):
    _check_username(username)
    return os.path.join(base_dir, username)


def _atomic_write(path, data, mode=0o600):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp_")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":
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


def save_private_key(key, path, passphrase, overwrite=False):
    if not overwrite and os.path.exists(path):
        raise CryptoError("key file already exists")
    _atomic_write(path, export_private(key, passphrase))


def load_private_key(path, passphrase):
    return import_private(_read_key_file(path), passphrase)


def save_public_key(key, path):
    _atomic_write(path, export_public(key), mode=0o644)


def load_public_key_file(path):
    return import_public(_read_key_file(path))


def identity_exists(username, base_dir=DEFAULT_CLIENT_DIR):
    folder = _user_dir(username, base_dir)
    return os.path.isfile(os.path.join(folder, PRIVATE_KEY_FILE))


def create_identity(username, password, base_dir=DEFAULT_CLIENT_DIR,
                    overwrite=False):
    folder = _user_dir(username, base_dir)
    priv_path = os.path.join(folder, PRIVATE_KEY_FILE)
    if os.path.exists(priv_path) and not overwrite:
        raise CryptoError(f"an identity for '{username}' already exists")

    key = generate_keypair()
    save_private_key(key, priv_path, password, overwrite=True)
    save_public_key(key, os.path.join(folder, PUBLIC_KEY_FILE))
    return export_public(key)


def load_identity(username, password, base_dir=DEFAULT_CLIENT_DIR):
    folder = _user_dir(username, base_dir)
    private_key = load_private_key(os.path.join(folder, PRIVATE_KEY_FILE),
                                   password)
    public_key = load_public_key_file(os.path.join(folder, PUBLIC_KEY_FILE))
    if private_key.publickey() != public_key:
        raise KeyLoadError("public_key.pem does not match the private key")
    return private_key


def load_public_key(username, base_dir=DEFAULT_CLIENT_DIR):
    folder = _user_dir(username, base_dir)
    return load_public_key_file(os.path.join(folder, PUBLIC_KEY_FILE))


def change_identity_password(username, old_password, new_password,
                             base_dir=DEFAULT_CLIENT_DIR):
    key = load_identity(username, old_password, base_dir)
    folder = _user_dir(username, base_dir)
    save_private_key(key, os.path.join(folder, PRIVATE_KEY_FILE),
                     new_password, overwrite=True)


DEFAULT_SERVER_DIR = "server_data"
SERVER_KEY_FILE = "server_key.pem"
SERVER_PASSPHRASE_MIN = 8

_server_key_lock = threading.Lock()


def _server_key_path(base_dir):
    return os.path.join(base_dir, SERVER_KEY_FILE)


def server_key_exists(base_dir=DEFAULT_SERVER_DIR):
    return os.path.isfile(_server_key_path(base_dir))


def create_server_key(passphrase, base_dir=DEFAULT_SERVER_DIR,
                      overwrite=False):
    if not isinstance(passphrase, str) or len(passphrase) < SERVER_PASSPHRASE_MIN:
        raise CryptoError(
            f"server passphrase must be at least {SERVER_PASSPHRASE_MIN} "
            "characters")
    key = generate_keypair()
    save_private_key(key, _server_key_path(base_dir), passphrase,
                     overwrite=overwrite)
    return key


def load_server_key(passphrase, base_dir=DEFAULT_SERVER_DIR):
    key = load_private_key(_server_key_path(base_dir), passphrase)
    if key.size_in_bits() < RSA_BITS:
        raise KeyLoadError("server key is shorter than 2048 bits")
    return key


def load_or_create_server_key(passphrase, base_dir=DEFAULT_SERVER_DIR):
    with _server_key_lock:
        if server_key_exists(base_dir):
            return load_server_key(passphrase, base_dir), False
        return create_server_key(passphrase, base_dir), True


CONTACTS_FILE = "contacts.json"
CONTACTS_FILE_VERSION = 1
MAX_CONTACTS_FILE_SIZE = 4 * 1024 * 1024

PIN_NEW = "new"
PIN_MATCH = "match"

_contacts_lock = threading.Lock()


class ContactKeyChangedError(CryptoError):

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
    _check_username(contact)
    with _contacts_lock:
        record = _load_contacts(_contacts_path(owner, base_dir)).get(contact)
    return record["fingerprint"] if record else None


def mark_contact_verified(owner, contact, fingerprint_compared,
                          base_dir=DEFAULT_CLIENT_DIR):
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
    with _contacts_lock:
        contacts = _load_contacts(_contacts_path(owner, base_dir))
    return {name: dict(record) for name, record in contacts.items()}


def remove_contact(owner, contact, base_dir=DEFAULT_CLIENT_DIR):
    _check_username(contact)
    path = _contacts_path(owner, base_dir)
    with _contacts_lock:
        contacts = _load_contacts(path)
        if contacts.pop(contact, None) is None:
            return False
        _save_contacts(path, contacts)
    return True
