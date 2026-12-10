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
            columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(messages)"
            )}
            if "reply_to" not in columns:
                db.execute("ALTER TABLE messages ADD COLUMN reply_to TEXT")
            # sender_key/recipient_key are normalized lookup columns derived
            # from the authoritative display-name fields. Repair stale values
            # in databases created by older builds before authorization checks.
            # Python casefold is used (rather than SQLite lower()) so the
            # normalization matches the rest of the application.
            for identity_row in db.execute(
                    "SELECT message_id, sender, recipient, sender_key, recipient_key "
                    "FROM messages").fetchall():
                sender_key = identity_row["sender"].casefold()
                recipient_key = identity_row["recipient"].casefold()
                if (identity_row["sender_key"] != sender_key or
                        identity_row["recipient_key"] != recipient_key):
                    db.execute(
                        "UPDATE messages SET sender_key=?, recipient_key=? "
                        "WHERE message_id=?",
                        (sender_key, recipient_key, identity_row["message_id"])
                    )
            for column in ("message_hash", "signature", "signature_algorithm",
                           "deleted_at", "deleted_by"):
                if column not in columns:
                    db.execute(f"ALTER TABLE messages ADD COLUMN {column} TEXT")
            db.execute("""CREATE TABLE IF NOT EXISTS message_hidden (
                message_id TEXT NOT NULL,
                username_key TEXT NOT NULL,
                hidden_at TEXT NOT NULL,
                PRIMARY KEY (message_id, username_key),
                FOREIGN KEY(message_id) REFERENCES messages(message_id)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS message_reactions (
                message_id TEXT NOT NULL,
                username TEXT NOT NULL,
                emoji TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (message_id, username),
                FOREIGN KEY(message_id) REFERENCES messages(message_id)
            )""")

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    def save(self, sender, recipient, body, client_message_id=None, reply_to=None,
             message_hash=None, signature=None, signature_algorithm=None):
        message_id = str(client_message_id or uuid.uuid4())
        sent_at = self._now()
        with self._connection() as db:
            # Idempotency: a retried client packet cannot create a second row.
            db.execute("""INSERT OR IGNORE INTO messages
                (message_id, sender, recipient, sender_key, recipient_key,
                 body, sent_at, delivered_at, reply_to, message_hash, signature,
                 signature_algorithm)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)""",
                (message_id, sender, recipient, sender.casefold(),
                 recipient.casefold(), body, sent_at, reply_to, message_hash,
                 signature, signature_algorithm))
            row = db.execute("SELECT message_id, sender, recipient, body, sent_at, reply_to, "
                             "message_hash, signature, signature_algorithm "
                             "FROM messages WHERE message_id=?", (message_id,)).fetchone()
        return dict(row)

    def pending(self, recipient, limit=500):
        with self._connection() as db:
            rows = db.execute("""SELECT message_id, sender, recipient, body, sent_at, reply_to,
                       message_hash, signature, signature_algorithm, deleted_at, deleted_by
                FROM messages WHERE recipient_key=? AND delivered_at IS NULL
                  AND message_id NOT IN (SELECT message_id FROM message_hidden WHERE username_key=?)
                ORDER BY sent_at, message_id LIMIT ?""",
                (recipient.casefold(), recipient.casefold(), int(limit))).fetchall()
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
            rows = db.execute("""SELECT message_id, sender, recipient, body, sent_at, reply_to,
                       message_hash, signature, signature_algorithm, deleted_at, deleted_by
                FROM messages
                WHERE ((sender_key=? AND recipient_key=?)
                   OR (sender_key=? AND recipient_key=?))
                  AND message_id NOT IN (SELECT message_id FROM message_hidden WHERE username_key=?)
                ORDER BY sent_at, message_id LIMIT ?""",
                (u, p, p, u, u, int(limit))).fetchall()
            result = [dict(row) for row in rows]
            for item in result:
                reactions = db.execute("""SELECT username, emoji FROM message_reactions
                    WHERE message_id=? ORDER BY username""",
                    (item["message_id"],)).fetchall()
                item["reactions"] = [dict(r) for r in reactions]
        return result

    def delete_for_me(self, username, message_id):
        """Hide a message from one participant without affecting the peer."""
        with self._connection() as db:
            row = db.execute(
                "SELECT sender_key, recipient_key FROM messages WHERE message_id=?",
                (message_id,)
            ).fetchone()
            if row is None or username.casefold() not in (
                row["sender_key"], row["recipient_key"]
            ):
                return False
            db.execute("""INSERT OR IGNORE INTO message_hidden
                (message_id, username_key, hidden_at) VALUES (?, ?, ?)""",
                (message_id, username.casefold(), self._now()))
        return True

    def delete_for_everyone(self, username, message_id):
        """Tombstone a message. Only its original sender may delete for everyone."""
        with self._connection() as db:
            row = db.execute(
                "SELECT sender_key, recipient_key, deleted_at FROM messages WHERE message_id=?",
                (message_id,)
            ).fetchone()
            if row is None or row["sender_key"] != username.casefold() or row["deleted_at"]:
                return False
            db.execute("""UPDATE messages SET body=?, deleted_at=?, deleted_by=?,
                message_hash=NULL, signature=NULL, signature_algorithm=NULL
                WHERE message_id=?""",
                ("This message was deleted", self._now(), username.casefold(), message_id))
            db.execute("DELETE FROM message_reactions WHERE message_id=?", (message_id,))
        return True

    def participants(self, message_id):
        with self._connection() as db:
            row = db.execute("""SELECT sender, recipient FROM messages
                WHERE message_id=?""", (message_id,)).fetchone()
        return (row["sender"], row["recipient"]) if row else ()

    def can_reply(self, sender, recipient, reply_to):
        if reply_to is None:
            return True
        with self._connection() as db:
            row = db.execute("""SELECT sender_key, recipient_key FROM messages
                WHERE message_id=?""", (reply_to,)).fetchone()
        if row is None:
            return False
        participants = {sender.casefold(), recipient.casefold()}
        return {row["sender_key"], row["recipient_key"]} == participants

    def react(self, username, message_id, emoji):
        """Set or replace one user's reaction to a message."""
        with self._connection() as db:
            row = db.execute("""SELECT sender_key, recipient_key FROM messages
                WHERE message_id=?""", (message_id,)).fetchone()
            if row is None or username.casefold() not in (
                row["sender_key"], row["recipient_key"]
            ):
                return False
            if emoji is None:
                db.execute("""DELETE FROM message_reactions
                    WHERE message_id=? AND username=?""",
                    (message_id, username.casefold()))
            else:
                db.execute("""INSERT INTO message_reactions
                    (message_id, username, emoji, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(message_id, username) DO UPDATE SET
                    emoji=excluded.emoji, created_at=excluded.created_at""",
                    (message_id, username.casefold(), emoji, self._now()))
        return True
