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
from collections import OrderedDict

import config
from storage.audit import AUDIT_FILE, AuditLog
from crypto.errors import CryptoError, KeyLoadError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, import_public
from keys.key_manager import _atomic_write

MAX_PASSWORD_LENGTH = 1024


def generate_salt(size=config.SALT_BYTES):
    if type(size) is not int or size < config.SALT_BYTES:
        raise CryptoError(f"salt must be at least {config.SALT_BYTES} bytes")
    return secrets.token_bytes(size)


def hash_password(password, salt, iterations=config.PBKDF2_ITERATIONS):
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
    if isinstance(password, str) and 0 < len(password) <= MAX_PASSWORD_LENGTH:
        hash_password(password, generate_salt())
    return False


USERNAME_MIN, USERNAME_MAX = 3, 20
PASSWORD_MIN = 8
_USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60

SESSION_TOKEN_BYTES = 32
SESSION_IDLE_SECONDS = 30 * 60
MAX_TOKEN_LENGTH = 128
SESSION_ERROR = "Invalid or expired session"

DEFAULT_USERS_FILE = os.path.join("server_data", "users.json")
USERS_FILE_VERSION = 1
MAX_USERS_FILE_SIZE = 16 * 1024 * 1024

GENERIC_LOGIN_ERROR = "Invalid username or password"


class AuthError(CryptoError):
    pass


class CredentialError(AuthError):
    pass


class RegistrationError(AuthError):
    pass


class LoginError(AuthError):
    pass


class AccountLockedError(LoginError):

    def __init__(self, seconds_left):
        self.seconds_left = max(1, int(seconds_left + 0.999))
        minutes = (self.seconds_left + 59) // 60
        super().__init__(
            f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts. "
            f"Try again in {minutes} minute{'s' if minutes != 1 else ''}."
        )


class SessionError(AuthError):

    def __init__(self):
        super().__init__(SESSION_ERROR)


def validate_username(username):
    if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
        raise CredentialError(
            f"Username must be {USERNAME_MIN}-{USERNAME_MAX} characters: "
            "letters, digits or underscore"
        )


def validate_password(password, username=None):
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
    validate_username(username)
    validate_password(password, username)


_RECORD_FIELDS = {"salt", "password_hash", "iterations", "public_key",
                  "fingerprint", "created_at"}


def _load_users(path):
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
    return (datetime.datetime.fromtimestamp(math.ceil(timestamp),
                                            datetime.timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


def _from_utc_text(text):
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError("expected a UTC time ending in Z")
    return datetime.datetime.fromisoformat(text[:-1] + "+00:00").timestamp()


def _save_users(path, users):
    data = {"version": USERS_FILE_VERSION, "users": users}
    payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
    _atomic_write(path, payload, mode=0o600)


class AuthService:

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
        self._failures = {}
        self._unknown_failures = OrderedDict()
        for name, record in self._users.items():
            count = record.get("failed_attempts", 0)
            until = record.get("locked_until")
            if count or until:
                self._failures[name] = [
                    count, _from_utc_text(until) if until else None]
        self._sessions = {}
        if audit_log is None:
            audit_log = AuditLog(os.path.join(
                os.path.dirname(users_file), AUDIT_FILE))
        self.audit = audit_log

    def user_exists(self, username):
        with self._lock:
            return username in self._users

    def get_public_key(self, username):
        with self._lock:
            record = self._users.get(username)
            return record["public_key"] if record else None

    def __len__(self):
        with self._lock:
            return len(self._users)

    def register(self, username, password, public_pem):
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

    def _seconds_locked(self, username):
        if username not in self._users:
            entry = self._unknown_failures.get(username)
            if entry is None or entry[1] is None:
                return 0
            left = entry[1] - self._clock()
            if left <= 0:
                self._unknown_failures.pop(username, None)
                return 0
            return left
        entry = self._failures.get(username)
        if not entry or entry[1] is None:
            return 0
        left = entry[1] - self._clock()
        if left <= 0:
            del self._failures[username]
            self._save_lockout(username)
            return 0
        return left

    def is_locked(self, username):
        with self._lock:
            return self._seconds_locked(username) > 0

    def _record_failure(self, username):
        with self._lock:
            if username not in self._users:
                entry = self._unknown_failures.pop(username, [0, None])
                entry[0] += 1
                if entry[0] >= self._max_failed:
                    entry[1] = self._clock() + self._lockout
                self._unknown_failures[username] = entry
                while len(self._unknown_failures) > 1024:
                    self._unknown_failures.popitem(last=False)
                return entry[0] >= self._max_failed
            entry = self._failures.setdefault(username, [0, None])
            entry[0] += 1
            locked = entry[0] >= self._max_failed
            if locked:
                entry[1] = self._clock() + self._lockout
            self._save_lockout(username)
            return locked

    def _save_lockout(self, username):
        record = self._users.get(username)
        if record is None:
            self._write_users(username)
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
        try:
            _save_users(self._path, self._users)
        except OSError as exc:
            self.audit.record("STORE_ERROR", user=username,
                              reason=type(exc).__name__)

    def verify_login(self, username, password, connection_id=None):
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
                ok = False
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
            self._save_lockout(username)
            token, expired = self._new_session(username, connection_id)
        self._log_expired(expired)
        self.audit.record("LOGIN_OK", user=username, conn=connection_id)
        return token

    def _new_session(self, username, connection_id):
        expired = self._purge_expired()
        token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
        self._sessions[_token_id(token)] = _Session(
            username, connection_id, self._clock())
        return token, expired

    def _purge_expired(self):
        now = self._clock()
        expired = [tid for tid, s in self._sessions.items()
                   if now - s.last_used >= self._idle]
        return [self._sessions.pop(tid).username for tid in expired]

    def _log_expired(self, usernames):
        for name in usernames:
            self.audit.record("SESSION_EXPIRED", user=name)

    def validate_token(self, token, connection_id=None):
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
        tid = _token_id(token)
        with self._lock:
            session = self._sessions.pop(tid, None) if tid else None
        if session is None:
            return False
        self.audit.record("LOGOUT", user=session.username,
                          conn=session.connection_id)
        return True

    def end_connection(self, connection_id):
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
        with self._lock:
            expired = self._purge_expired()
        self._log_expired(expired)
        return len(expired)

    def active_sessions(self, username=None):
        with self._lock:
            expired = self._purge_expired()
            count = sum(1 for s in self._sessions.values()
                        if username is None or s.username == username)
        self._log_expired(expired)
        return count


class _Session:

    __slots__ = ("username", "connection_id", "last_used")

    def __init__(self, username, connection_id, last_used):
        self.username = username
        self.connection_id = connection_id
        self.last_used = last_used

    def __repr__(self):
        return f"<Session user={self.username!r}>"


def _token_id(token):
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    try:
        return hashlib.sha256(token.encode("ascii")).digest()
    except UnicodeError:
        return None
