"""Persistent store-and-forward mailbox for CipherLink messages.

Messages remain in SQLite after acknowledgement so conversation history is
available. The server timestamps each message in UTC. This module stores the
message body as supplied; the existing secure channel protects it in transit,
but this is not end-to-end encryption or encrypted-at-rest storage.
"""
from __future__ import annotations

import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone


class MessageStore:
    def __init__(self, path="server_data/messages.sqlite3"):
        self.path = path
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, exist_ok=True)
        self._init_db()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def _connection(self):
        """Commit/rollback the transaction and always close the SQLite handle."""
        db = self._connect()
        try:
            with db:
                yield db
        finally:
            db.close()

    def _init_db(self):
        with self._connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS messages (
                message_id TEXT PRIMARY KEY,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                sender_key TEXT NOT NULL,
                recipient_key TEXT NOT NULL,
                body TEXT NOT NULL,
                sent_at TEXT NOT NULL,
                delivered_at TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_messages_inbox "
                       "ON messages(recipient_key, delivered_at, sent_at)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_messages_conversation "
                       "ON messages(sender_key, recipient_key, sent_at)")

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    def save(self, sender, recipient, body, client_message_id=None):
        message_id = str(client_message_id or uuid.uuid4())
        sent_at = self._now()
        with self._connection() as db:
            # Idempotency: a retried client packet cannot create a second row.
            db.execute("""INSERT OR IGNORE INTO messages
                (message_id, sender, recipient, sender_key, recipient_key,
                 body, sent_at, delivered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL)""",
                (message_id, sender, recipient, sender.casefold(),
                 recipient.casefold(), body, sent_at))
            row = db.execute("SELECT message_id, sender, recipient, body, sent_at "
                             "FROM messages WHERE message_id=?", (message_id,)).fetchone()
        return dict(row)

    def pending(self, recipient, limit=500):
        with self._connection() as db:
            rows = db.execute("""SELECT message_id, sender, recipient, body, sent_at
                FROM messages WHERE recipient_key=? AND delivered_at IS NULL
                ORDER BY sent_at, message_id LIMIT ?""",
                (recipient.casefold(), int(limit))).fetchall()
        return [dict(row) for row in rows]

    def acknowledge(self, recipient, message_id):
        with self._connection() as db:
            cur = db.execute("""UPDATE messages SET delivered_at=?
                WHERE message_id=? AND recipient_key=? AND delivered_at IS NULL""",
                (self._now(), message_id, recipient.casefold()))
        return cur.rowcount == 1

    def history(self, username, peer, limit=500):
        u, p = username.casefold(), peer.casefold()
        with self._connection() as db:
            rows = db.execute("""SELECT message_id, sender, recipient, body, sent_at
                FROM messages
                WHERE (sender_key=? AND recipient_key=?)
                   OR (sender_key=? AND recipient_key=?)
                ORDER BY sent_at, message_id LIMIT ?""",
                (u, p, p, u, int(limit))).fetchall()
        return [dict(row) for row in rows]
