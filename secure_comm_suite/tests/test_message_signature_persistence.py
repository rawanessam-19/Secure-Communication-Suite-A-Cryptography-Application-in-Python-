from storage.message_store import MessageStore


def test_signature_metadata_persists_for_pending_and_history(tmp_path):
    store = MessageStore(str(tmp_path / "messages.sqlite3"))
    saved = store.save("alice", "bob", "hello", "msg-1", None,
                       "a" * 64, "signature-base64", "RSA-PSS-SHA256")
    assert saved["message_hash"] == "a" * 64
    assert saved["signature"] == "signature-base64"
    assert saved["signature_algorithm"] == "RSA-PSS-SHA256"
    pending = store.pending("bob")
    assert pending[0]["signature"] == "signature-base64"
    history = store.history("bob", "alice")
    assert history[0]["message_hash"] == "a" * 64
