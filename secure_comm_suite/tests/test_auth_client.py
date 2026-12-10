"""Tests for client-side registration/login (auth_client), the server-side
request handler (auth_requests) and the SessionController."""

import os
import shutil
import tempfile
import unittest

from auth import authentication as auth
from keys import key_manager as km
from app.controller import (REASON_EXPIRED, REASON_LOGOUT, NotLoggedInError,
                            SessionController)
from auth.auth_client import (AccountLockedError, AuthClient, AuthClientError,
                              LocalTransport, Session)
from auth.auth_requests import handle_auth_request

PASSWORD = "Alice#Pass2026"


class FakeClock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class AuthClientTestCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.clock = FakeClock()
        self.service = auth.AuthService(
            os.path.join(self.dir, "server_data", "users.json"),
            clock=self.clock)
        self.client_dir = os.path.join(self.dir, "client_data")
        self.transport = LocalTransport(self.service, "conn-1")
        self.client = AuthClient(self.transport, self.client_dir)

    def key_files_exist(self, username):
        return km.identity_exists(username, self.client_dir)


class RegistrationTests(AuthClientTestCase):
    def test_register_creates_keys_and_account(self):
        fp = self.client.register("alice", PASSWORD, PASSWORD)
        self.assertTrue(self.key_files_exist("alice"))
        self.assertTrue(self.service.user_exists("alice"))
        self.assertEqual(fp, km.fingerprint(km.load_public_key(
            "alice", self.client_dir)))

    def test_rules_checked_before_anything_is_created(self):
        for user, pw, confirm, text in (
                ("al", PASSWORD, PASSWORD, "Username"),
                ("alice", "short1", "short1", "at least 8"),
                ("alice", PASSWORD, "Other#Pass2026", "do not match")):
            with self.assertRaises(AuthClientError) as ctx:
                self.client.register(user, pw, confirm)
            self.assertIn(text, str(ctx.exception))
        self.assertFalse(self.key_files_exist("alice"))
        self.assertEqual(len(self.service), 0)

    def test_taken_username_rolls_back_new_key_files(self):
        other = AuthClient(self.transport, os.path.join(self.dir, "other_pc"))
        other.register("alice", PASSWORD)
        with self.assertRaises(AuthClientError) as ctx:
            self.client.register("Alice", "Other#Pass99")
        self.assertIn("taken", str(ctx.exception))
        self.assertFalse(self.key_files_exist("Alice"))
        self.assertFalse(os.path.exists(os.path.join(self.client_dir,
                                                     "Alice")))

    def test_existing_local_key_is_never_overwritten(self):
        self.client.register("alice", PASSWORD)
        with open(os.path.join(self.client_dir, "alice",
                               km.PRIVATE_KEY_FILE), "rb") as f:
            before = f.read()
        with self.assertRaises(AuthClientError) as ctx:
            self.client.register("alice", "Other#Pass99")
        self.assertIn("already has a key", str(ctx.exception))
        with open(os.path.join(self.client_dir, "alice",
                               km.PRIVATE_KEY_FILE), "rb") as f:
            self.assertEqual(f.read(), before)

    def test_server_storing_another_key_is_detected(self):
        class LyingTransport(LocalTransport):
            def request(self, message):
                reply = super().request(message)
                if reply["type"] == "REGISTER_OK":
                    reply["fingerprint"] = "00" * 32
                return reply
        client = AuthClient(LyingTransport(self.service), self.client_dir)
        with self.assertRaises(AuthClientError) as ctx:
            client.register("alice", PASSWORD)
        self.assertIn("different key", str(ctx.exception))
        self.assertFalse(self.key_files_exist("alice"))

    def test_unreachable_server_rolls_back(self):
        class DeadTransport:
            def request(self, message):
                raise ConnectionRefusedError()
        client = AuthClient(DeadTransport(), self.client_dir)
        with self.assertRaises(AuthClientError) as ctx:
            client.register("alice", PASSWORD)
        self.assertIn("Could not reach the server", str(ctx.exception))
        self.assertFalse(self.key_files_exist("alice"))


class LoginTests(AuthClientTestCase):
    def setUp(self):
        super().setUp()
        self.client.register("alice", PASSWORD)

    def test_login_returns_session_with_unlocked_key(self):
        session = self.client.login("alice", PASSWORD)
        self.assertEqual(session.username, "alice")
        self.assertTrue(session.private_key.has_private())
        self.assertEqual(self.service.validate_token(session.token, "conn-1"),
                         "alice")
        self.assertNotIn(session.token, repr(session))

    def test_wrong_password_and_unknown_user_same_message(self):
        for user in ("alice", "mallory"):
            with self.assertRaises(AuthClientError) as ctx:
                self.client.login(user, "Wrong#Pass1")
            self.assertEqual(str(ctx.exception), auth.GENERIC_LOGIN_ERROR)

    def test_lockout_is_reported(self):
        for _ in range(auth.MAX_FAILED_ATTEMPTS):
            with self.assertRaises(AuthClientError):
                self.client.login("alice", "Wrong#Pass1")
        with self.assertRaises(AccountLockedError) as ctx:
            self.client.login("alice", PASSWORD)
        self.assertIn("locked", str(ctx.exception))
        self.assertGreater(ctx.exception.seconds_left, 0)

    def test_empty_fields(self):
        for user, pw in (("", PASSWORD), ("alice", ""), (None, None)):
            with self.assertRaises(AuthClientError):
                self.client.login(user, pw)

    def test_missing_key_file_ends_server_session(self):
        other_pc = AuthClient(self.transport, os.path.join(self.dir, "pc2"))
        with self.assertRaises(AuthClientError) as ctx:
            other_pc.login("alice", PASSWORD)
        self.assertIn("No key file", str(ctx.exception))
        self.assertEqual(self.service.active_sessions("alice"), 0)

    def test_logout_ends_server_session(self):
        session = self.client.login("alice", PASSWORD)
        self.client.logout(session)
        with self.assertRaises(auth.SessionError):
            self.service.validate_token(session.token, "conn-1")

    def test_disconnect_ends_server_session(self):
        session = self.client.login("alice", PASSWORD)
        self.transport.close()
        with self.assertRaises(auth.SessionError):
            self.service.validate_token(session.token, "conn-1")


class RequestHandlerTests(AuthClientTestCase):
    def test_malformed_requests_get_error_replies(self):
        for message in (None, [], {}, {"type": "NOPE"},
                        {"type": "LOGIN", "username": "alice"},
                        {"type": "LOGIN", "username": 5, "password": "x"},
                        {"type": "LOGIN", "username": "a" * 20000,
                         "password": "x"},
                        {"type": "LOGOUT"}):
            reply = handle_auth_request(self.service, message)
            self.assertEqual(reply["type"], "ERROR", msg=repr(message)[:60])
            self.assertEqual(reply["code"], "bad_request")

    def test_internal_errors_are_not_leaked(self):
        class Broken:
            def verify_login(self, *a):
                raise RuntimeError("secret internal detail")
        reply = handle_auth_request(Broken(), {"type": "LOGIN",
                                               "username": "alice",
                                               "password": PASSWORD})
        self.assertEqual(reply["code"], "server_error")
        self.assertNotIn("secret", reply["message"])

    def test_login_failure_reply_is_generic(self):
        reply = handle_auth_request(self.service, {
            "type": "LOGIN", "username": "nobody", "password": PASSWORD})
        self.assertEqual(reply, {"type": "AUTH_FAIL", "reason": "login_failed",
                                 "message": auth.GENERIC_LOGIN_ERROR})


class ControllerTests(AuthClientTestCase):
    def setUp(self):
        super().setUp()
        self.controller = SessionController(self.client)
        self.events = []
        self.controller.add_logout_listener(self.events.append)
        self.controller.register("alice", PASSWORD, PASSWORD)

    def test_login_starts_session(self):
        self.assertFalse(self.controller.is_logged_in)
        with self.assertRaises(NotLoggedInError):
            self.controller.require_session()
        self.controller.login("alice", PASSWORD)
        self.assertTrue(self.controller.is_logged_in)
        self.assertEqual(self.controller.username, "alice")
        self.assertEqual(len(self.controller.session_keys), 0)

    def test_failed_login_leaves_no_session(self):
        with self.assertRaises(AuthClientError):
            self.controller.login("alice", "Wrong#Pass1")
        self.assertFalse(self.controller.is_logged_in)

    def test_logout_wipes_keys_and_ends_server_session(self):
        session = self.controller.login("alice", PASSWORD)
        keys = self.controller.session_keys
        keys.create_session_key("bob")
        self.assertTrue(self.controller.logout())
        self.assertEqual(len(keys), 0)                  # K_AB wiped
        self.assertIsNone(self.controller.session_keys)
        self.assertFalse(self.controller.is_logged_in)
        with self.assertRaises(auth.SessionError):
            self.service.validate_token(session.token, "conn-1")
        self.assertEqual(self.events, [REASON_LOGOUT])
        self.assertFalse(self.controller.logout())      # second time: no-op
        self.assertEqual(self.events, [REASON_LOGOUT])

    def test_session_expired_clears_without_server(self):
        self.controller.login("alice", PASSWORD)
        keys = self.controller.session_keys
        keys.create_session_key("bob")
        self.controller.session_expired()
        self.assertFalse(self.controller.is_logged_in)
        self.assertEqual(len(keys), 0)
        self.assertEqual(self.events, [REASON_EXPIRED])

    def test_new_login_ends_previous_session(self):
        first = self.controller.login("alice", PASSWORD)
        self.controller.login("alice", PASSWORD)
        with self.assertRaises(auth.SessionError):
            self.service.validate_token(first.token, "conn-1")
        self.assertEqual(self.service.active_sessions("alice"), 1)


if __name__ == "__main__":
    unittest.main()
