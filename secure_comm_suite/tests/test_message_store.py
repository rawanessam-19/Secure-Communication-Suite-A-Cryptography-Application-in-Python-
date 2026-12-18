import tempfile
import unittest
from pathlib import Path

from storage.message_store import MessageStore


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
        with self.assertRaisesRegex(ValueError, "already belongs"):
            self.store.save("rawan", "rawan2", "hello again", "same-id")
        self.assertEqual(len(self.store.pending("rawan2")), 1)
        self.assertEqual(self.store.pending("rawan2")[0]["body"], "hello")

    def test_reply_reference_is_persisted_in_history_and_pending(self):
        self.store.save("rawan", "rawan2", "original", "msg-original")
        reply = self.store.save(
            "rawan2", "rawan", "reply text", "msg-reply", "msg-original"
        )
        self.assertEqual(reply["reply_to"], "msg-original")
        pending = self.store.pending("rawan")
        pending_reply = next(item for item in pending
                             if item["message_id"] == "msg-reply")
        self.assertEqual(pending_reply["reply_to"], "msg-original")
        history = self.store.history("rawan", "rawan2")
        self.assertEqual(history[1]["reply_to"], "msg-original")

    def test_reply_target_must_belong_to_same_conversation(self):
        self.store.save("rawan", "rawan2", "original", "msg-original")
        self.assertTrue(self.store.can_reply("rawan2", "rawan", "msg-original"))
        self.assertFalse(self.store.can_reply("rawan", "rawan3", "msg-original"))
        self.assertFalse(self.store.can_reply("rawan", "rawan2", "missing"))

    def test_reaction_add_replace_remove_and_history(self):
        self.store.save("rawan", "rawan2", "hello", "msg-react")
        self.assertTrue(self.store.react("rawan2", "msg-react", "👍"))
        self.assertTrue(self.store.react("rawan", "msg-react", "❤️"))
        history = self.store.history("rawan", "rawan2")
        self.assertEqual(
            {item["emoji"] for item in history[0]["reactions"]},
            {"👍", "❤️"}
        )
        self.assertTrue(self.store.react("rawan2", "msg-react", "😂"))
        self.assertTrue(self.store.react("rawan2", "msg-react", None))
        history = self.store.history("rawan", "rawan2")
        self.assertEqual(
            {item["emoji"] for item in history[0]["reactions"]},
            {"❤️"}
        )
        self.assertFalse(self.store.react("stranger", "msg-react", "👍"))

    def test_ack_from_wrong_recipient_does_not_acknowledge(self):
        self.store.save("rawan", "rawan2", "hello", "msg-3")
        self.assertFalse(self.store.acknowledge("rawan", "msg-3"))
        self.assertEqual(len(self.store.pending("rawan2")), 1)


if __name__ == "__main__":
    unittest.main()
