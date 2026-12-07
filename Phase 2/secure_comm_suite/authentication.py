"""
authentication.py - Authentication Module (CSE461, Phase 3)

1. Password hashing with PBKDF2-HMAC-SHA256 and salt generation
2. Credential validation (username and password rules)
3. User registration (users.json account store)
4. Login verification with account lockout
"""

import base64
import binascii
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

import config
from crypto.errors import CryptoError, KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, import_public
from key_manager import _atomic_write

MAX_PASSWORD_LENGTH = 1024   # refuse absurdly long input (denial of service)


def generate_salt(size=config.SALT_BYTES):
    """Return a new random salt (at least 16 bytes) from the OS CSPRNG."""
    if type(size) is not int or size < config.SALT_BYTES:
        raise CryptoError(f"salt must be at least {config.SALT_BYTES} bytes")
    return secrets.token_bytes(size)


def hash_password(password, salt, iterations=config.PBKDF2_ITERATIONS):
    """Derive a 32-byte hash from the password with PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or not password:
        raise CryptoError("password must be a non-empty string")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise CryptoError("password is too long")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise CryptoError("salt must be non-empty bytes")
    if type(iterations) is not int or iterations < 1:
        raise CryptoError("iterations must be a positive integer")
    return hashlib.pbkdf2_hmac(
        config.HASH_NAME,
        password.encode("utf-8"),
        bytes(salt),
        iterations,
        dklen=config.PASSWORD_HASH_BYTES,
    )


def create_password_record(password):
    """Hash a new password with a fresh salt; return the record to store."""
    salt = generate_salt()
    password_hash = hash_password(password, salt)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "password_hash": base64.b64encode(password_hash).decode("ascii"),
        "iterations": config.PBKDF2_ITERATIONS,
    }


def _decode_b64(value, field_name):
    if not isinstance(value, str) or not value:
        raise CryptoError(f"invalid {field_name}")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CryptoError(f"malformed {field_name}") from exc


def verify_password(password, record):
    """Return True only if the password matches the stored record.

    A wrong password returns False. A malformed or weakened record
    (bad Base64, wrong sizes, too few iterations) raises CryptoError.
    """
    if not isinstance(record, dict):
        raise CryptoError("invalid password record")
    salt = _decode_b64(record.get("salt"), "salt")
    stored_hash = _decode_b64(record.get("password_hash"), "password hash")
    iterations = record.get("iterations")
    if len(salt) < config.SALT_BYTES or len(stored_hash) != config.PASSWORD_HASH_BYTES:
        raise CryptoError("invalid password record")
    if type(iterations) is not int or iterations < config.PBKDF2_ITERATIONS:
        raise CryptoError("password record uses too few iterations")
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        return False
    candidate = hash_password(password, salt, iterations)
    return hmac.compare_digest(candidate, stored_hash)

def dummy_verify(password):
    """Run PBKDF2 once on a random salt so a login for an unknown user
    takes as long as a real one. Always returns False."""
    if isinstance(password, str) and 0 < len(password) <= MAX_PASSWORD_LENGTH:
        hash_password(password, generate_salt())
    return False


# ==========================================================================
# Credential validation, registration and login
# (System Design Document, Section 4.5, Tables 10 and 11)
#
#   validate_credentials(username, password)   client-side input rules
#   AuthService.register(username, password, public_pem)
#   AuthService.verify_login(username, password)
#   AuthService.is_locked(username)
#
# Accounts are stored in server_data/users.json. Each record holds the salt,
# PBKDF2 hash, iteration count and the user's public key - never the
# plaintext password.
# ==========================================================================

USERNAME_MIN, USERNAME_MAX = 3, 20
PASSWORD_MIN = 8
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")

MAX_FAILED_ATTEMPTS = 5          # consecutive failures before lockout
LOCKOUT_SECONDS = 5 * 60         # lockout length

DEFAULT_USERS_FILE = os.path.join("server_data", "users.json")
USERS_FILE_VERSION = 1
MAX_USERS_FILE_SIZE = 16 * 1024 * 1024

# the same text for an unknown user and a wrong password, so the reply
# does not reveal which usernames exist
GENERIC_LOGIN_ERROR = "Invalid username or password"


class AuthError(CryptoError):
    """Base class for authentication failures."""


class CredentialError(AuthError):
    """Username or password does not follow the input rules."""


class RegistrationError(AuthError):
    """The account could not be registered (e.g. username taken)."""


class LoginError(AuthError):
    """Login failed. The message is always generic."""


class AccountLockedError(LoginError):
    """Too many failed attempts: the account is temporarily locked."""

    def __init__(self, seconds_left):
        self.seconds_left = max(1, int(seconds_left + 0.999))
        minutes = (self.seconds_left + 59) // 60
        super().__init__(
            f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts. "
            f"Try again in {minutes} minute{'s' if minutes != 1 else ''}."
        )


# --------------------------------------------------------------------------
# Credential validation (client and server use the same rules)
# --------------------------------------------------------------------------
def validate_username(username):
    """3-20 characters: letters, digits or underscore."""
    if not isinstance(username, str) or not _USERNAME_RE.match(username):
        raise CredentialError(
            f"Username must be {USERNAME_MIN}-{USERNAME_MAX} characters: "
            "letters, digits or underscore"
        )


def validate_password(password, username=None):
    """At least 8 characters, with at least one letter and one digit."""
    if not isinstance(password, str):
        raise CredentialError("Password must be text")
    if len(password) < PASSWORD_MIN:
        raise CredentialError(f"Password must be at least {PASSWORD_MIN} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise CredentialError("Password is too long")
    if not any(ch.isalpha() for ch in password):
        raise CredentialError("Password must contain at least one letter")
    if not any(ch.isdigit() for ch in password):
        raise CredentialError("Password must contain at least one digit")
    if username and password.lower() == username.lower():
        raise CredentialError("Password must not be the same as the username")


def validate_credentials(username, password):
    """Check both rules before anything is sent. Raises CredentialError
    with a specific message for the GUI."""
    validate_username(username)
    validate_password(password, username)


# --------------------------------------------------------------------------
# Account store (users.json)
# --------------------------------------------------------------------------
_RECORD_FIELDS = {"salt", "password_hash", "iterations", "public_key",
                  "fingerprint", "created_at"}


def _load_users(path):
    """Read users.json. A missing file means no accounts yet; a damaged
    file is an error (silently starting empty would let anyone re-register
    existing usernames)."""
    if not os.path.exists(path):
        return {}
    try:
        if os.path.getsize(path) > MAX_USERS_FILE_SIZE:
            raise AuthError("user database is too large")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise AuthError("user database could not be read") from exc

    if (not isinstance(data, dict)
            or data.get("version") != USERS_FILE_VERSION
            or not isinstance(data.get("users"), dict)):
        raise AuthError("user database has an invalid format")

    users = data["users"]
    for name, record in users.items():
        if (not isinstance(name, str) or not _USERNAME_RE.match(name)
                or not isinstance(record, dict)
                or not _RECORD_FIELDS.issubset(record)):
            raise AuthError("user database has an invalid record")
    return users


def _save_users(path, users):
    data = {"version": USERS_FILE_VERSION, "users": users}
    payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
    _atomic_write(path, payload, mode=0o600)


# --------------------------------------------------------------------------
# Authentication service (server side)
# --------------------------------------------------------------------------
class AuthService:
    """Registers users and verifies logins.

    Thread-safe: the server runs one handler thread per client. PBKDF2 runs
    outside the lock so one slow login does not block the others.
    Failed-attempt counters live in memory only.
    """

    def __init__(self, users_file=DEFAULT_USERS_FILE,
                 max_failed_attempts=MAX_FAILED_ATTEMPTS,
                 lockout_seconds=LOCKOUT_SECONDS, clock=time.monotonic):
        self._path = users_file
        self._max_failed = max_failed_attempts
        self._lockout = lockout_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._users = _load_users(users_file)
        self._failures = {}       # username -> [count, locked_until]

    # ---- queries ---------------------------------------------------------
    def user_exists(self, username):
        with self._lock:
            return username in self._users

    def get_public_key(self, username):
        """Return the registered public key PEM (str), or None."""
        with self._lock:
            record = self._users.get(username)
            return record["public_key"] if record else None

    def __len__(self):
        with self._lock:
            return len(self._users)

    # ---- registration ----------------------------------------------------
    def register(self, username, password, public_pem):
        """Validate, hash and store a new account.

        Returns the SHA-256 fingerprint of the registered public key.
        Raises CredentialError (bad input) or RegistrationError.
        """
        validate_credentials(username, password)

        try:
            if isinstance(public_pem, str):
                public_pem = public_pem.encode("ascii")
            public_key = import_public(public_pem)
        except (KeyLoadError, TypeError, UnicodeError) as exc:
            raise RegistrationError("Invalid public key") from exc

        # slow part, done before taking the lock
        password_record = create_password_record(password)
        record = dict(
            password_record,
            public_key=export_public(public_key).decode("ascii"),
            fingerprint=fingerprint(public_key),
            created_at=datetime.datetime.now(datetime.timezone.utc)
                               .isoformat(timespec="seconds"),
        )

        with self._lock:
            # "Alice" and "alice" would look the same to other users
            lowered = username.lower()
            if any(name.lower() == lowered for name in self._users):
                raise RegistrationError("Username is already taken")
            self._users[username] = record
            try:
                _save_users(self._path, self._users)
            except BaseException:
                del self._users[username]
                raise
        return record["fingerprint"]

    # ---- lockout ---------------------------------------------------------
    def _seconds_locked(self, username):
        """Seconds of lockout left (0 if not locked). Call with the lock held."""
        entry = self._failures.get(username)
        if not entry or entry[1] is None:
            return 0
        left = entry[1] - self._clock()
        if left <= 0:
            del self._failures[username]   # lockout over: start counting again
            return 0
        return left

    def is_locked(self, username):
        with self._lock:
            return self._seconds_locked(username) > 0

    def _record_failure(self, username):
        with self._lock:
            entry = self._failures.setdefault(username, [0, None])
            entry[0] += 1
            if entry[0] >= self._max_failed:
                entry[1] = self._clock() + self._lockout

    # ---- login -----------------------------------------------------------
    def verify_login(self, username, password):
        """Check the password and apply the lockout rule.

        Returns True on success. Raises AccountLockedError while the account
        is locked, and LoginError with the generic message otherwise.
        Unknown usernames are counted and locked the same way as real ones,
        and still run PBKDF2, so neither the reply nor its timing shows
        whether an account exists.
        """
        if not isinstance(username, str) or not _USERNAME_RE.match(username):
            dummy_verify(password)
            raise LoginError(GENERIC_LOGIN_ERROR)

        with self._lock:
            left = self._seconds_locked(username)
            if left > 0:
                raise AccountLockedError(left)
            record = self._users.get(username)

        if record is None:
            ok = dummy_verify(password)
        else:
            try:
                ok = verify_password(password, record)
            except CryptoError:
                ok = False            # damaged record: refuse, never crash

        if not ok:
            self._record_failure(username)
            raise LoginError(GENERIC_LOGIN_ERROR)

        with self._lock:
            self._failures.pop(username, None)
        return True
