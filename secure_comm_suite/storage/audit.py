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
    text = _UNSAFE.sub("?", str(value))
    if len(text) > MAX_VALUE_LENGTH:
        text = text[:MAX_VALUE_LENGTH] + "..."
    return text or "-"


def _utc_now():
    return (datetime.datetime.now(datetime.timezone.utc)
            .isoformat(timespec="seconds").replace("+00:00", "Z"))


class AuditLog:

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
        try:
            with open(self.path, encoding="ascii") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []
