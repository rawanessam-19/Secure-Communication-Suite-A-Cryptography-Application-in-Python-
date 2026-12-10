"""
authentication.py - Authentication Module (CSE461, Phase 3)

1. Password hashing with PBKDF2-HMAC-SHA256 and salt generation
2. Credential validation (username and password rules)
3. User registration (users.json account store)
4. Login verification with account lockout
5. Session tokens (issue, validate, expire, logout)
6. Security audit log (server_data/audit.log, see audit.py)
"""

import base64
import binascii
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time

import config
from storage.audit import AUDIT_FILE, AuditLog
from crypto.errors import CryptoError, KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, import_public
from keys.key_manager import _atomic_write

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
#   AuthService.verify_login(username, password, connection_id) -> token
#   AuthService.is_locked(username)
#   AuthService.validate_token(token, connection_id) -> username
#   AuthService.logout(token) / AuthService.end_connection(connection_id)
#
# Accounts are stored in server_data/users.json. Each record holds the salt,
# PBKDF2 hash, iteration count and the user's public key - never the
# plaintext password.
# ==========================================================================

USERNAME_MIN, USERNAME_MAX = 3, 20
PASSWORD_MIN = 8
_USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")   # use fullmatch: "$" would accept a trailing newline

MAX_FAILED_ATTEMPTS = 5          # consecutive failures before lockout
LOCKOUT_SECONDS = 5 * 60         # lockout length

SESSION_TOKEN_BYTES = 32         # secrets.token_urlsafe(32) -> 43 characters
SESSION_IDLE_SECONDS = 30 * 60   # token expires after 30 minutes unused
MAX_TOKEN_LENGTH = 128           # refuse junk before hashing it
SESSION_ERROR = "Invalid or expired session"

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


class SessionError(AuthError):
    """The session token is missing, unknown, expired, logged out or used
    from another connection. The message is always generic."""

    def __init__(self):
        super().__init__(SESSION_ERROR)


# --------------------------------------------------------------------------
# Credential validation (client and server use the same rules)
# --------------------------------------------------------------------------
def validate_username(username):
    """3-20 characters: letters, digits or underscore."""
    if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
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
        if (not isinstance(name, str) or not _USERNAME_RE.fullmatch(name)
                or not isinstance(record, dict)
                or not _RECORD_FIELDS.issubset(record)):
            raise AuthError("user database has an invalid record")
        # lockout fields (optional, so files written before they existed
        # still load; missing means no failures)
        count = record.get("failed_attempts", 0)
        locked_until = record.get("locked_until")
        if type(count) is not int or count < 0:
            raise AuthError("user database has an invalid record")
        if locked_until is not None:
            try:
                _from_utc_text(locked_until)
            except (TypeError, ValueError) as exc:
                raise AuthError("user database has an invalid record") from exc
    return users


def _to_utc_text(timestamp):
    """Seconds since the epoch -> "2026-12-08T10:20:00Z" (rounded up, so a
    saved lockout never ends earlier than it should)."""
    return (datetime.datetime.fromtimestamp(math.ceil(timestamp),
                                            datetime.timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


def _from_utc_text(text):
    """Inverse of _to_utc_text. Raises ValueError/TypeError if malformed."""
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError("expected a UTC time ending in Z")
    return datetime.datetime.fromisoformat(text[:-1] + "+00:00").timestamp()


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

    The lockout state of registered accounts (failed_attempts, locked_until)
    is saved in users.json, so restarting the server does not unlock an
    account that is under attack. Counters for unknown usernames stay in
    memory only: writing them to disk would let anyone grow the file by
    guessing names. Session tokens live in memory only, so a server restart
    logs everybody out. `clock` must return wall-clock seconds (time.time)
    because locked_until is stored as a UTC time.

    Security events (registrations, logins, failures, lockouts, logouts,
    rejected tokens) are written to the audit log, by default audit.log
    next to users.json (server_data/audit.log). Passwords and tokens are
    never logged.
    """

    def __init__(self, users_file=DEFAULT_USERS_FILE,
                 max_failed_attempts=MAX_FAILED_ATTEMPTS,
                 lockout_seconds=LOCKOUT_SECONDS,
                 session_idle_seconds=SESSION_IDLE_SECONDS,
                 clock=time.time, audit_log=None):
        self._path = users_file
        self._max_failed = max_failed_attempts
        self._lockout = lockout_seconds
        self._idle = session_idle_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._users = _load_users(users_file)
        self._failures = {}       # username -> [count, locked_until]
        for name, record in self._users.items():     # restore saved lockouts
            count = record.get("failed_attempts", 0)
            until = record.get("locked_until")
            if count or until:
                self._failures[name] = [
                    count, _from_utc_text(until) if until else None]
        # SHA-256(token) -> _Session. Only the hash is kept, so a memory
        # dump or a debug print of this dict does not reveal usable tokens.
        self._sessions = {}
        if audit_log is None:
            audit_log = AuditLog(os.path.join(
                os.path.dirname(users_file), AUDIT_FILE))
        self.audit = audit_log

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
        try:
            validate_credentials(username, password)
        except CredentialError:
            self.audit.record("REGISTER_FAIL", user=username,
                              reason="invalid_credentials")
            raise

        try:
            if isinstance(public_pem, str):
                public_pem = public_pem.encode("ascii")
            public_key = import_public(public_pem)
        except (KeyLoadError, TypeError, UnicodeError) as exc:
            self.audit.record("REGISTER_FAIL", user=username,
                              reason="invalid_public_key")
            raise RegistrationError("Invalid public key") from exc

        # slow part, done before taking the lock
        password_record = create_password_record(password)
        record = dict(
            password_record,
            public_key=export_public(public_key).decode("ascii"),
            fingerprint=fingerprint(public_key),
            failed_attempts=0,
            locked_until=None,
            created_at=datetime.datetime.now(datetime.timezone.utc)
                               .isoformat(timespec="seconds"),
        )

        with self._lock:
            # "Alice" and "alice" would look the same to other users
            lowered = username.lower()
            taken = any(name.lower() == lowered for name in self._users)
            if not taken:
                self._users[username] = record
                try:
                    _save_users(self._path, self._users)
                except BaseException:
                    del self._users[username]
                    raise
        if taken:
            self.audit.record("REGISTER_FAIL", user=username,
                              reason="username_taken")
            raise RegistrationError("Username is already taken")
        self.audit.record("REGISTER_OK", user=username,
                          fingerprint=record["fingerprint"].replace(":", ""))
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
            self._save_lockout(username)
            return 0
        return left

    def is_locked(self, username):
        with self._lock:
            return self._seconds_locked(username) > 0

    def _record_failure(self, username):
        """Count a failure. Returns True if this failure locked the account."""
        with self._lock:
            entry = self._failures.setdefault(username, [0, None])
            entry[0] += 1
            locked = entry[0] >= self._max_failed
            if locked:
                entry[1] = self._clock() + self._lockout
            self._save_lockout(username)
            return locked

    def _save_lockout(self, username):
        """Copy the in-memory lockout state of a registered account into
        users.json (only if it changed). Call with the lock held.

        Equal timing: for a registered account a failed login always changes
        the saved state, so users.json is rewritten before the reply. For an
        unknown username nothing is saved (memory only), but the same file
        write is still done, with unchanged content. Otherwise a slower reply
        would reveal that the account exists. This is only called when the
        lockout state changed (a failure or an expired lock), so both cases
        do exactly one write.

        A failed write is logged but never turns a refused login into a
        crash; the in-memory state still applies until the next restart.
        """
        record = self._users.get(username)
        if record is None:
            self._write_users(username)    # same cost as a real account
            return
        count, until = self._failures.get(username, (0, None))
        until_text = _to_utc_text(until) if until is not None else None
        if (record.get("failed_attempts", 0) == count
                and record.get("locked_until") == until_text):
            return
        record["failed_attempts"] = count
        record["locked_until"] = until_text
        self._write_users(username)

    def _write_users(self, username):
        """Rewrite users.json from memory. Call with the lock held."""
        try:
            _save_users(self._path, self._users)
        except OSError as exc:
            self.audit.record("STORE_ERROR", user=username,
                              reason=type(exc).__name__)

    # ---- login -----------------------------------------------------------
    def verify_login(self, username, password, connection_id=None):
        """Check the password, apply the lockout rule and start a session.

        Returns a new session token (str) on success. The token is bound to
        `connection_id` (e.g. the client handler's id) when one is given.
        Raises AccountLockedError while the account
        is locked, and LoginError with the generic message otherwise.
        Unknown usernames are counted and locked the same way as real ones,
        and still run PBKDF2, so neither the reply nor its timing shows
        whether an account exists. (The audit log, which only the server
        operator can read, does record the real reason.)
        """
        if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
            dummy_verify(password)
            self.audit.record("LOGIN_FAIL", user=username, conn=connection_id,
                              reason="invalid_username")
            raise LoginError(GENERIC_LOGIN_ERROR)

        with self._lock:
            left = self._seconds_locked(username)
            record = self._users.get(username)
        if left > 0:
            self.audit.record("LOGIN_REFUSED", user=username,
                              conn=connection_id, reason="account_locked")
            raise AccountLockedError(left)

        if record is None:
            ok = dummy_verify(password)
            reason = "unknown_user"
        else:
            try:
                ok = verify_password(password, record)
                reason = "wrong_password"
            except CryptoError:
                ok = False            # damaged record: refuse, never crash
                reason = "damaged_record"

        if not ok:
            locked = self._record_failure(username)
            self.audit.record("LOGIN_FAIL", user=username, conn=connection_id,
                              reason=reason)
            if locked:
                self.audit.record("ACCOUNT_LOCKED", user=username,
                                  failures=self._max_failed,
                                  seconds=self._lockout)
            raise LoginError(GENERIC_LOGIN_ERROR)

        with self._lock:
            self._failures.pop(username, None)
            self._save_lockout(username)       # reset the saved counter
            token, expired = self._new_session(username, connection_id)
        self._log_expired(expired)
        self.audit.record("LOGIN_OK", user=username, conn=connection_id)
        return token

    # ---- session tokens --------------------------------------------------
    def _new_session(self, username, connection_id):
        """Create and store a token. Call with the lock held.
        Returns (token, usernames of sessions that expired meanwhile)."""
        expired = self._purge_expired()  # keeps the table from growing forever
        token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
        self._sessions[_token_id(token)] = _Session(
            username, connection_id, self._clock())
        return token, expired

    def _purge_expired(self):
        """Drop idle sessions. Call with the lock held.
        Returns the usernames of the removed sessions."""
        now = self._clock()
        expired = [tid for tid, s in self._sessions.items()
                   if now - s.last_used >= self._idle]
        return [self._sessions.pop(tid).username for tid in expired]

    def _log_expired(self, usernames):
        for name in usernames:
            self.audit.record("SESSION_EXPIRED", user=name)

    def validate_token(self, token, connection_id=None):
        """Check the token sent with a request and return its username.

        Every use resets the 30-minute inactivity timer. Raises SessionError
        when the token is unknown, expired or logged out, or when it was
        issued to another connection. A token used from the wrong connection
        is revoked, because that means it was stolen or leaked.
        """
        tid = _token_id(token)
        with self._lock:
            session = self._sessions.get(tid) if tid else None
            if session is None:
                problem = "unknown_token"
            elif self._clock() - session.last_used >= self._idle:
                del self._sessions[tid]
                problem = "expired"
            elif (session.connection_id is not None
                    and session.connection_id != connection_id):
                del self._sessions[tid]
                problem = "wrong_connection"
            else:
                session.last_used = self._clock()
                return session.username

        user = session.username if session else None
        if problem == "expired":
            self.audit.record("SESSION_EXPIRED", user=user)
        elif problem == "wrong_connection":
            self.audit.record("SESSION_REVOKED", user=user,
                              conn=connection_id, reason=problem)
        else:
            self.audit.record("SESSION_REJECTED", conn=connection_id,
                              reason=problem)
        raise SessionError()

    def logout(self, token):
        """End the session for this token. Returns True if it was active."""
        tid = _token_id(token)
        with self._lock:
            session = self._sessions.pop(tid, None) if tid else None
        if session is None:
            return False
        self.audit.record("LOGOUT", user=session.username,
                          conn=session.connection_id)
        return True

    def end_connection(self, connection_id):
        """Called when a client disconnects: end every session bound to that
        connection. Returns how many sessions were ended."""
        if connection_id is None:
            return 0
        with self._lock:
            ended = [tid for tid, s in self._sessions.items()
                     if s.connection_id == connection_id]
            users = [self._sessions.pop(tid).username for tid in ended]
        for name in users:
            self.audit.record("DISCONNECT", user=name, conn=connection_id)
        return len(users)

    def purge_expired_sessions(self):
        """Remove idle sessions (the server can call this periodically).
        Returns how many were removed."""
        with self._lock:
            expired = self._purge_expired()
        self._log_expired(expired)
        return len(expired)

    def active_sessions(self, username=None):
        """Number of live sessions, for one user or in total."""
        with self._lock:
            expired = self._purge_expired()
            count = sum(1 for s in self._sessions.values()
                        if username is None or s.username == username)
        self._log_expired(expired)
        return count


class _Session:
    """Server-side state of one logged-in session (never holds the token)."""

    __slots__ = ("username", "connection_id", "last_used")

    def __init__(self, username, connection_id, last_used):
        self.username = username
        self.connection_id = connection_id
        self.last_used = last_used

    def __repr__(self):
        return f"<Session user={self.username!r}>"


def _token_id(token):
    """Lookup key for a token: its SHA-256 digest, or None if the input is
    not a plausible token."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    try:
        return hashlib.sha256(token.encode("ascii")).digest()
    except UnicodeError:
        return None
