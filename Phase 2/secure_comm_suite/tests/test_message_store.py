import tempfile
import unittest
from pathlib import Path

from message_store import MessageStore


class MessageStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = MessageStore(str(Path(self.temp.name) / "messages.sqlite3"))

    def tearDown(self):
        self.temp.cleanup()

    def test_offline_message_is_persisted_and_pending(self):
        saved = self.store.save("rawan", "rawan2", "hello", "msg-1")
        self.assertEqual(saved["message_id"], "msg-1")
        self.assertEqual(saved["sender"], "rawan")
        self.assertEqual(saved["body"], "hello")
        self.assertTrue(saved["sent_at"].endswith("Z"))
        self.assertEqual(len(self.store.pending("RAWAN2")), 1)

    def test_acknowledged_message_stays_in_history_but_leaves_inbox(self):
        self.store.save("rawan", "rawan2", "hello", "msg-2")
        self.assertTrue(self.store.acknowledge("rawan2", "msg-2"))
        self.assertEqual(self.store.pending("rawan2"), [])
        history = self.store.history("rawan2", "rawan")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["message_id"], "msg-2")

    def test_duplicate_client_id_does_not_duplicate_message(self):
        self.store.save("rawan", "rawan2", "hello", "same-id")
        self.store.save("rawan", "rawan2", "hello again", "same-id")
        self.assertEqual(len(self.store.pending("rawan2")), 1)

    def test_ack_from_wrong_recipient_does_not_acknowledge(self):
        self.store.save("rawan", "rawan2", "hello", "msg-3")
        self.assertFalse(self.store.acknowledge("rawan", "msg-3"))
        self.assertEqual(len(self.store.pending("rawan2")), 1)


if __name__ == "__main__":
    unittest.main()
