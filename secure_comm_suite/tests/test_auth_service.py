"""Tests for credential validation, user registration and login verification."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from auth import authentication as auth
from crypto.errors import CryptoError
from crypto.hashing import fingerprint
from crypto.public_key import export_public, generate_keypair

PASSWORD = "Alice#Pass2026"


class FakeClock:
    """Manual clock so lockout tests do not have to wait 5 minutes."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class CredentialValidationTests(unittest.TestCase):
    def test_valid_credentials_pass(self):
        for name in ("bob", "alice_1", "A" * 20, "user_2026"):
            auth.validate_credentials(name, PASSWORD)

    def test_invalid_usernames(self):
        for name in ("ab", "a" * 21, "bad name", "../bob", "al-ice",
                     "élise", "", None, 123):
            with self.assertRaises(auth.CredentialError, msg=repr(name)):
                auth.validate_username(name)

    def test_password_rules_have_specific_messages(self):
        cases = {
            "Ab1": "at least 8",
            "abcdefgh": "digit",
            "12345678": "letter",
            "x1" * 600: "too long",
        }
        for password, text in cases.items():
            with self.assertRaises(auth.CredentialError) as ctx:
                auth.validate_password(password)
            self.assertIn(text, str(ctx.exception))

    def test_trailing_newline_username_rejected(self):
        # "$" in a regex also matches before a final newline
        for name in ("alice\n", "alice\r\n", "\nalice", "ali\nce"):
            with self.assertRaises(auth.CredentialError, msg=repr(name)):
                auth.validate_username(name)

    def test_password_must_not_equal_username(self):
        with self.assertRaises(auth.CredentialError):
            auth.validate_credentials("alice2026", "Alice2026")

    def test_non_string_password(self):
        with self.assertRaises(auth.CredentialError):
            auth.validate_password(None)

    def test_credential_error_is_a_crypto_error(self):
        self.assertTrue(issubclass(auth.CredentialError, CryptoError))


class AuthServiceTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice_key = generate_keypair()
        cls.alice_pem = export_public(cls.alice_key)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.users_file = os.path.join(self.dir, "server_data", "users.json")
        self.clock = FakeClock()
        self.service = self.new_service()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def new_service(self):
        return auth.AuthService(self.users_file, clock=self.clock)


class RegistrationTests(AuthServiceTestCase):
    def test_register_stores_hashed_record(self):
        fp = self.service.register("alice", PASSWORD, self.alice_pem)
        self.assertEqual(fp, fingerprint(self.alice_key))
        self.assertTrue(self.service.user_exists("alice"))

        with open(self.users_file, encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn(PASSWORD, raw)
        record = json.loads(raw)["users"]["alice"]
        self.assertEqual(record["fingerprint"], fp)
        self.assertEqual(record["iterations"], 600_000)
        self.assertTrue(auth.verify_password(PASSWORD, record))

    def test_public_key_accepted_as_str_and_returned(self):
        self.service.register("alice", PASSWORD, self.alice_pem.decode())
        self.assertEqual(self.service.get_public_key("alice"),
                         self.alice_pem.decode())
        self.assertIsNone(self.service.get_public_key("nobody"))

    def test_accounts_survive_restart(self):
        self.service.register("alice", PASSWORD, self.alice_pem)
        reloaded = self.new_service()
        self.assertEqual(len(reloaded), 1)
        self.assertTrue(reloaded.verify_login("alice", PASSWORD))

    def test_duplicate_username_rejected_case_insensitive(self):
        self.service.register("alice", PASSWORD, self.alice_pem)
        for name in ("alice", "Alice", "ALICE"):
            with self.assertRaises(auth.RegistrationError):
                self.service.register(name, "Other#Pass99", self.alice_pem)
        self.assertEqual(len(self.service), 1)

    def test_invalid_credentials_rejected_before_storing(self):
        with self.assertRaises(auth.CredentialError):
            self.service.register("al", PASSWORD, self.alice_pem)
        with self.assertRaises(auth.CredentialError):
            self.service.register("alice", "weak", self.alice_pem)
        self.assertFalse(os.path.exists(self.users_file))

    def test_invalid_public_key_rejected(self):
        private_pem = self.alice_key.export_key()
        for bad in (b"not a key", "", private_pem, None, "café"):
            with self.assertRaises(auth.RegistrationError, msg=repr(bad)[:40]):
                self.service.register("alice", PASSWORD, bad)
        self.assertFalse(self.service.user_exists("alice"))

    def test_damaged_users_file_is_an_error_not_empty(self):
        os.makedirs(os.path.dirname(self.users_file), exist_ok=True)
        for content in ("{not json", json.dumps([1, 2]),
                        json.dumps({"version": 99, "users": {}}),
                        json.dumps({"version": 1, "users": {"../x": {}}}),
                        json.dumps({"version": 1, "users": {"bob": {"salt": "x"}}})):
            with open(self.users_file, "w", encoding="utf-8") as f:
                f.write(content)
            with self.assertRaises(auth.AuthError):
                self.new_service()


class LoginTests(AuthServiceTestCase):
    def setUp(self):
        super().setUp()
        self.service.register("alice", PASSWORD, self.alice_pem)

    def assertGenericFailure(self, username, password):
        with self.assertRaises(auth.LoginError) as ctx:
            self.service.verify_login(username, password)
        self.assertNotIsInstance(ctx.exception, auth.AccountLockedError)
        self.assertEqual(str(ctx.exception), auth.GENERIC_LOGIN_ERROR)

    def test_correct_password_logs_in(self):
        self.assertTrue(self.service.verify_login("alice", PASSWORD))

    def test_wrong_password_and_unknown_user_give_same_error(self):
        self.assertGenericFailure("alice", "Alice#Pass2027")
        self.assertGenericFailure("mallory", PASSWORD)
        self.assertGenericFailure("bad name!", PASSWORD)
        self.assertGenericFailure("alice", "")
        self.assertGenericFailure("alice", None)

    def test_username_is_case_sensitive_at_login(self):
        self.assertGenericFailure("Alice", PASSWORD)

    def test_lockout_after_five_failures(self):
        for _ in range(4):
            self.assertGenericFailure("alice", "wrong#Pass1")
        self.assertFalse(self.service.is_locked("alice"))
        self.assertGenericFailure("alice", "wrong#Pass1")      # 5th failure
        self.assertTrue(self.service.is_locked("alice"))

        # even the correct password is refused while locked
        with self.assertRaises(auth.AccountLockedError) as ctx:
            self.service.verify_login("alice", PASSWORD)
        self.assertIn("5 minutes", str(ctx.exception))

        # lock expires after 5 minutes
        self.clock.now += auth.LOCKOUT_SECONDS - 1
        self.assertTrue(self.service.is_locked("alice"))
        self.clock.now += 1
        self.assertFalse(self.service.is_locked("alice"))
        self.assertTrue(self.service.verify_login("alice", PASSWORD))

    def test_success_resets_failure_counter(self):
        for _ in range(4):
            self.assertGenericFailure("alice", "wrong#Pass1")
        self.service.verify_login("alice", PASSWORD)
        for _ in range(4):
            self.assertGenericFailure("alice", "wrong#Pass1")
        self.assertFalse(self.service.is_locked("alice"))

    def test_unknown_users_lock_the_same_way(self):
        svc = auth.AuthService(self.users_file, max_failed_attempts=2,
                               clock=self.clock)
        for name in ("alice", "mallory"):
            for _ in range(2):
                with self.assertRaises(auth.LoginError):
                    svc.verify_login(name, "wrong#Pass1")
            self.assertTrue(svc.is_locked(name))

    def test_lockout_is_per_user(self):
        svc = auth.AuthService(self.users_file, max_failed_attempts=1,
                               clock=self.clock)
        with self.assertRaises(auth.LoginError):
            svc.verify_login("mallory", "wrong#Pass1")
        self.assertTrue(svc.is_locked("mallory"))
        self.assertTrue(svc.verify_login("alice", PASSWORD))

    def test_damaged_record_fails_closed(self):
        with open(self.users_file, encoding="utf-8") as f:
            data = json.load(f)
        data["users"]["alice"]["iterations"] = 1000      # weakened record
        with open(self.users_file, "w", encoding="utf-8") as f:
            json.dump(data, f)
        self.service = self.new_service()
        with self.assertRaises(auth.LoginError):
            self.service.verify_login("alice", PASSWORD)


class LockoutPersistenceTests(AuthServiceTestCase):
    """The lockout state of registered accounts is saved in users.json."""

    def setUp(self):
        super().setUp()
        self.service.register("alice", PASSWORD, self.alice_pem)

    def record(self):
        with open(self.users_file, encoding="utf-8") as f:
            return json.load(f)["users"]["alice"]

    def fail(self, service=None, user="alice"):
        with self.assertRaises(auth.LoginError):
            (service or self.service).verify_login(user, "wrong#Pass1")

    def test_new_record_has_lockout_fields(self):
        record = self.record()
        self.assertEqual(record["failed_attempts"], 0)
        self.assertIsNone(record["locked_until"])

    def test_failures_are_saved(self):
        self.fail()
        self.fail()
        self.assertEqual(self.record()["failed_attempts"], 2)
        self.assertIsNone(self.record()["locked_until"])

    def test_lock_survives_restart(self):
        for _ in range(auth.MAX_FAILED_ATTEMPTS):
            self.fail()
        record = self.record()
        self.assertEqual(record["failed_attempts"], auth.MAX_FAILED_ATTEMPTS)
        self.assertTrue(record["locked_until"].endswith("Z"))

        restarted = self.new_service()
        self.assertTrue(restarted.is_locked("alice"))
        with self.assertRaises(auth.AccountLockedError):
            restarted.verify_login("alice", PASSWORD)

        # and it still ends on time after the restart
        self.clock.now += auth.LOCKOUT_SECONDS
        self.assertFalse(restarted.is_locked("alice"))
        self.assertTrue(restarted.verify_login("alice", PASSWORD))

    def test_counter_survives_restart(self):
        for _ in range(auth.MAX_FAILED_ATTEMPTS - 1):
            self.fail()
        restarted = self.new_service()
        self.fail(restarted)                         # 5th failure overall
        self.assertTrue(restarted.is_locked("alice"))

    def test_success_and_expiry_reset_saved_state(self):
        self.fail()
        self.service.verify_login("alice", PASSWORD)
        self.assertEqual(self.record()["failed_attempts"], 0)

        for _ in range(auth.MAX_FAILED_ATTEMPTS):
            self.fail()
        self.clock.now += auth.LOCKOUT_SECONDS
        self.assertFalse(self.service.is_locked("alice"))
        record = self.record()
        self.assertEqual(record["failed_attempts"], 0)
        self.assertIsNone(record["locked_until"])

    def test_unknown_users_not_written_to_file(self):
        for _ in range(auth.MAX_FAILED_ATTEMPTS):
            self.fail(user="mallory")
        self.assertTrue(self.service.is_locked("mallory"))
        with open(self.users_file, encoding="utf-8") as f:
            self.assertNotIn("mallory", f.read())

    def test_old_file_without_lockout_fields_still_loads(self):
        with open(self.users_file, encoding="utf-8") as f:
            data = json.load(f)
        del data["users"]["alice"]["failed_attempts"]
        del data["users"]["alice"]["locked_until"]
        with open(self.users_file, "w", encoding="utf-8") as f:
            json.dump(data, f)
        service = self.new_service()
        self.assertFalse(service.is_locked("alice"))
        self.fail(service)
        self.assertEqual(self.record()["failed_attempts"], 1)

    def test_invalid_lockout_fields_rejected(self):
        with open(self.users_file, encoding="utf-8") as f:
            good = json.load(f)
        for field, value in (("failed_attempts", -1),
                             ("failed_attempts", "3"),
                             ("failed_attempts", True),
                             ("locked_until", "tomorrow"),
                             ("locked_until", "2026-12-08T10:20:00"),
                             ("locked_until", 12345)):
            data = json.loads(json.dumps(good))
            data["users"]["alice"][field] = value
            with open(self.users_file, "w", encoding="utf-8") as f:
                json.dump(data, f)
            with self.assertRaises(auth.AuthError, msg=f"{field}={value!r}"):
                self.new_service()

    def test_lookalike_username_cannot_register_or_log_in(self):
        with self.assertRaises(auth.CredentialError):
            self.service.register("alice\n", "Other#Pass99", self.alice_pem)
        self.assertEqual(len(self.service), 1)
        with self.assertRaises(auth.LoginError) as ctx:
            self.service.verify_login("alice\n", PASSWORD)
        self.assertEqual(str(ctx.exception), auth.GENERIC_LOGIN_ERROR)

    def test_lookalike_username_in_file_rejected(self):
        with open(self.users_file, encoding="utf-8") as f:
            data = json.load(f)
        data["users"]["alice\n"] = data["users"]["alice"]
        with open(self.users_file, "w", encoding="utf-8") as f:
            json.dump(data, f)
        with self.assertRaises(auth.AuthError):
            self.new_service()

    def test_failed_login_does_same_file_work_for_unknown_user(self):
        """A real account's failure rewrites users.json; an unknown name
        must do the same write, or the slower reply reveals the account."""
        writes = []
        real_save = auth._save_users

        def counting_save(path, users):
            writes.append(path)
            real_save(path, users)

        with mock.patch.object(auth, "_save_users", counting_save):
            for user in ("alice", "mallory"):
                writes.clear()
                for _ in range(auth.MAX_FAILED_ATTEMPTS):
                    self.fail(user=user)
                self.assertEqual(len(writes), auth.MAX_FAILED_ATTEMPTS,
                                 msg=user)

            # lock expiry is also one write for each
            self.clock.now += auth.LOCKOUT_SECONDS
            for user in ("alice", "mallory"):
                writes.clear()
                self.assertFalse(self.service.is_locked(user))
                self.assertEqual(len(writes), 1, msg=user)

        with open(self.users_file, encoding="utf-8") as f:
            self.assertNotIn("mallory", f.read())

    def test_save_failure_still_refuses_login(self):
        # point the service at a path whose "folder" is a file: writing fails
        self.service._path = os.path.join(self.users_file, "x.json")
        self.fail()                                  # LoginError, no crash
        self.assertTrue(any("STORE_ERROR" in line
                            for line in self.service.audit.read_lines()))


class SessionTokenTests(AuthServiceTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bob_pem = export_public(generate_keypair())

    def setUp(self):
        super().setUp()
        self.service.register("alice", PASSWORD, self.alice_pem)

    def login(self, connection_id=None):
        return self.service.verify_login("alice", PASSWORD, connection_id)

    def assertRejected(self, token, connection_id=None):
        with self.assertRaises(auth.SessionError) as ctx:
            self.service.validate_token(token, connection_id)
        self.assertEqual(str(ctx.exception), auth.SESSION_ERROR)

    def test_login_returns_random_url_safe_token(self):
        token = self.login()
        self.assertIsInstance(token, str)
        self.assertGreaterEqual(len(token), 43)          # 32 random bytes
        self.assertRegex(token, r"^[A-Za-z0-9_-]+$")
        self.assertNotEqual(token, self.login())         # fresh every login

    def test_valid_token_returns_username(self):
        token = self.login("conn-1")
        self.assertEqual(self.service.validate_token(token, "conn-1"), "alice")
        self.assertEqual(self.service.active_sessions("alice"), 1)

    def test_failed_login_issues_no_token(self):
        with self.assertRaises(auth.LoginError):
            self.service.verify_login("alice", "wrong#Pass1")
        self.assertEqual(self.service.active_sessions(), 0)

    def test_requests_without_valid_token_refused(self):
        self.login()
        for bad in (None, "", 123, b"abc", "not-a-token", "x" * 1000, "é"):
            self.assertRejected(bad)

    def test_token_bound_to_its_connection_and_revoked_on_misuse(self):
        token = self.login("conn-1")
        self.assertRejected(token, "conn-2")             # stolen token
        self.assertRejected(token, "conn-1")             # now revoked

    def test_bound_token_needs_connection_id(self):
        token = self.login("conn-1")
        self.assertRejected(token, None)

    def test_logout_ends_session(self):
        token = self.login()
        self.assertTrue(self.service.logout(token))
        self.assertRejected(token)
        self.assertFalse(self.service.logout(token))     # second logout no-op
        self.assertFalse(self.service.logout(None))

    def test_disconnect_ends_sessions_of_that_connection_only(self):
        t1 = self.login("conn-1")
        t2 = self.login("conn-2")
        self.assertEqual(self.service.end_connection("conn-1"), 1)
        self.assertRejected(t1, "conn-1")
        self.assertEqual(self.service.validate_token(t2, "conn-2"), "alice")
        self.assertEqual(self.service.end_connection(None), 0)

    def test_expires_after_30_minutes_of_inactivity(self):
        token = self.login()
        self.clock.now += auth.SESSION_IDLE_SECONDS - 1
        self.assertEqual(self.service.validate_token(token), "alice")
        # using the token reset the timer
        self.clock.now += auth.SESSION_IDLE_SECONDS - 1
        self.assertEqual(self.service.validate_token(token), "alice")
        self.clock.now += auth.SESSION_IDLE_SECONDS
        self.assertRejected(token)

    def test_purge_removes_idle_sessions(self):
        self.login()
        self.login()
        self.clock.now += auth.SESSION_IDLE_SECONDS
        self.assertEqual(self.service.purge_expired_sessions(), 2)
        self.assertEqual(self.service.active_sessions(), 0)

    def test_sessions_are_per_user(self):
        self.service.register("bob", "Bob#Pass2026", self.bob_pem)
        alice = self.login()
        bob = self.service.verify_login("bob", "Bob#Pass2026")
        self.assertEqual(self.service.validate_token(alice), "alice")
        self.assertEqual(self.service.validate_token(bob), "bob")
        self.service.logout(alice)
        self.assertEqual(self.service.validate_token(bob), "bob")

    def test_tokens_not_kept_in_plaintext(self):
        token = self.login()
        self.assertNotIn(token, repr(self.service._sessions))
        self.assertNotIn(token.encode(), b"".join(self.service._sessions))

    def test_server_restart_ends_sessions(self):
        token = self.login()
        self.service = self.new_service()
        self.assertRejected(token)


if __name__ == "__main__":
    unittest.main()
