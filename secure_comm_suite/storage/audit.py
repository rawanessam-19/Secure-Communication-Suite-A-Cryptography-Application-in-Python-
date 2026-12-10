"""
audit.py - Security audit log (CSE461, Phase 3)

Writes one line per security event to server_data/audit.log
(System Design Document, Section 5.2 and Table 15):

    2026-12-08T10:15:00Z LOGIN_FAIL user=alice reason=wrong_password

Rules:
  * Never log secrets: no passwords, hashes, salts, tokens or keys.
    Only event names and short public details (username, reason, counts,
    fingerprints).
  * Values are sanitised, so a username like "bob\\nLOGIN_OK user=admin"
    cannot forge an extra line (log injection).
  * Append-only, owner-only permissions, one write per line, thread-safe.
  * A failure to write the log never breaks login: it is reported on
    stderr and counted in AuditLog.write_errors.
"""

import datetime
import os
import re
import sys
import threading

AUDIT_FILE = "audit.log"
MAX_VALUE_LENGTH = 64

_EVENT_RE = re.compile(r"^[A-Z][A-Z_]{0,39}$")
_KEY_RE = re.compile(r"^[a-z][a-z_]{0,19}$")
_UNSAFE = re.compile(r"[^A-Za-z0-9_.:@/-]")


def _clean(value):
    """Make a value safe for one log field: no spaces, newlines or '='."""
    text = _UNSAFE.sub("?", str(value))
    if len(text) > MAX_VALUE_LENGTH:
        text = text[:MAX_VALUE_LENGTH] + "..."
    return text or "-"


def _utc_now():
    return (datetime.datetime.now(datetime.timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


class AuditLog:
    """Append-only security event log."""

    def __init__(self, path):
        self.path = path
        self.write_errors = 0
        self._lock = threading.Lock()

    def format_line(self, event, **details):
        if not _EVENT_RE.match(event):
            raise ValueError(f"invalid audit event name: {event!r}")
        parts = [_utc_now(), event]
        for key in sorted(details):
            if not _KEY_RE.match(key):
                raise ValueError(f"invalid audit field name: {key!r}")
            if details[key] is not None:
                parts.append(f"{key}={_clean(details[key])}")
        return " ".join(parts) + "\n"

    def record(self, event, **details):
        """Append one event. Fields whose value is None are left out."""
        line = self.format_line(event, **details).encode("ascii")
        with self._lock:
            try:
                folder = os.path.dirname(os.path.abspath(self.path))
                os.makedirs(folder, exist_ok=True)
                fd = os.open(self.path,
                             os.O_WRONLY | os.O_CREAT | os.O_APPEND
                             | getattr(os, "O_BINARY", 0),
                             0o600)
                try:
                    os.write(fd, line)
                finally:
                    os.close(fd)
            except OSError as exc:
                self.write_errors += 1
                print(f"audit log write failed: {exc}", file=sys.stderr)

    def read_lines(self):
        """Return all log lines (for the demo and tests)."""
        try:
            with open(self.path, encoding="ascii") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []
