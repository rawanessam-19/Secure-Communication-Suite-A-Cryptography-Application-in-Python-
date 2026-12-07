"""Tests for credential validation, user registration and login verification."""

import json
import os
import shutil
import tempfile
import unittest

import authentication as auth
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


if __name__ == "__main__":
    unittest.main()
