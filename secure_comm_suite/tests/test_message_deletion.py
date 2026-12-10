import tempfile
import unittest
from storage.message_store import MessageStore


class MessageDeletionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = MessageStore(self.tmp.name + "/messages.sqlite3")
        self.store.save("alice", "bob", "hello", "m1", None,
                        "a" * 64, "signature", "RSA-PSS-SHA256")

    def tearDown(self):
        self.tmp.cleanup()

    def test_delete_for_me_hides_only_from_requesting_user(self):
        self.assertTrue(self.store.delete_for_me("bob", "m1"))
        self.assertEqual(self.store.history("bob", "alice"), [])
        self.assertEqual(len(self.store.history("alice", "bob")), 1)
        self.assertEqual(len(self.store.pending("bob")), 0)

    def test_delete_for_everyone_tombstones_and_clears_signature(self):
        self.assertFalse(self.store.delete_for_everyone("bob", "m1"))
        self.assertTrue(self.store.delete_for_everyone("alice", "m1"))
        rows = self.store.history("bob", "alice")
        self.assertEqual(rows[0]["body"], "This message was deleted")
        self.assertIsNotNone(rows[0]["deleted_at"])
        self.assertIsNone(rows[0]["signature"])
        self.assertIsNone(rows[0]["message_hash"])

    def test_startup_repairs_stale_normalized_sender_key(self):
        # Simulate an older/corrupt denormalized key while preserving the
        # authoritative sender field. Reopening the store must repair it.
        with self.store._connection() as db:
            db.execute(
                "UPDATE messages SET sender_key='stale-user' WHERE message_id='m1'"
            )
        reopened = MessageStore(self.tmp.name + "/messages.sqlite3")
        self.assertTrue(reopened.delete_for_everyone("alice", "m1"))
        self.assertEqual(
            reopened.history("bob", "alice")[0]["body"],
            "This message was deleted"
        )

    def test_delete_for_me_rejects_nonparticipant(self):
        self.assertFalse(self.store.delete_for_me("mallory", "m1"))

    def test_delete_for_everyone_rejects_second_attempt(self):
        self.assertTrue(self.store.delete_for_everyone("alice", "m1"))
        self.assertFalse(self.store.delete_for_everyone("alice", "m1"))


if __name__ == "__main__":
    unittest.main()
