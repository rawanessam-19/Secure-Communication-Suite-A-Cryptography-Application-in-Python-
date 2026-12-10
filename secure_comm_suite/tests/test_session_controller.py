
import unittest

from types import SimpleNamespace

from app.controller import (
    SessionController,
    REASON_LOGOUT,
    REASON_EXPIRED,
)


class FakeTransport:

    def __init__(self):
        self.token = None
        self.disconnect_callbacks = []

    def set_token(self, token):
        self.token = token

    def on_disconnect(self, callback):
        self.disconnect_callbacks.append(callback)

    def disconnect(self):
        for callback in self.disconnect_callbacks:
            callback("connection lost")


class FakeAuthClient:

    def __init__(self):
        self.transport = FakeTransport()
        self.logged_out = []

    def register(self, username, password, confirm=None):
        return "TEST-FINGERPRINT"

    def login(self, username, password):
        return SimpleNamespace(
            username=username,
            token="test-token",
            private_key=None,
            fingerprint="TEST-FINGERPRINT",
        )

    def logout(self, session):
        self.logged_out.append(session)


class SessionControllerTests(unittest.TestCase):

    def setUp(self):
        self.auth = FakeAuthClient()
        self.controller = SessionController(self.auth)
        self.events = []

        self.controller.add_logout_listener(
            self.events.append
        )

    def test_login_sets_session_and_token(self):

        session = self.controller.login(
            "alice",
            "Password123",
        )

        self.assertTrue(self.controller.is_logged_in)
        self.assertEqual(self.controller.username, "alice")
        self.assertEqual(self.auth.transport.token, "test-token")
        self.assertIsNotNone(self.controller.session_keys)

    def test_logout_clears_session_and_keys(self):

        self.controller.login("alice", "Password123")

        self.controller.session_keys.create_session_key("bob")

        self.controller.logout()

        self.assertFalse(self.controller.is_logged_in)
        self.assertIsNone(self.controller.session_keys)
        self.assertIsNone(self.auth.transport.token)

        self.assertEqual(len(self.auth.logged_out), 1)
        self.assertEqual(self.events[-1], REASON_LOGOUT)

    def test_disconnect_expires_session(self):

        self.controller.login("alice", "Password123")

        self.controller.session_keys.create_session_key("bob")

        self.auth.transport.disconnect()

        self.assertFalse(self.controller.is_logged_in)
        self.assertIsNone(self.controller.session_keys)
        self.assertIsNone(self.auth.transport.token)

        self.assertEqual(self.events[-1], REASON_EXPIRED)

    def test_logout_without_session(self):

        result = self.controller.logout()

        self.assertFalse(result)
        self.assertEqual(len(self.auth.logged_out), 0)

    def test_session_expiration_only_notifies_once(self):

        self.controller.login("alice", "Password123")

        self.controller.session_expired()
        self.controller.session_expired()

        self.assertEqual(
            self.events.count(REASON_EXPIRED),
            1,
        )


if __name__ == "__main__":
    unittest.main()
