"""Tests for the security audit log (audit.py) and its use in AuthService."""

import os
import re
import shutil
import tempfile
import threading
import unittest

from auth import authentication as auth
from storage.audit import AUDIT_FILE, AuditLog
from crypto.public_key import export_public, generate_keypair

PASSWORD = "Alice#Pass2026"
LINE_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ [A-Z_]+( [a-z_]+=\S+)*$")


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class AuditLogTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.log = AuditLog(os.path.join(self.dir, "server_data", AUDIT_FILE))

    def test_line_format(self):
        self.log.record("LOGIN_FAIL", user="alice", reason="wrong_password",
                        conn=None)
        [line] = self.log.read_lines()
        self.assertRegex(line, LINE_RE)
        self.assertTrue(line.endswith(
            "LOGIN_FAIL reason=wrong_password user=alice"))
        self.assertNotIn("conn=", line)                 # None fields left out

    def test_appends_and_keeps_old_lines(self):
        self.log.record("A_EVENT", user="a")
        AuditLog(self.log.path).record("B_EVENT", user="b")
        self.assertEqual([l.split()[1] for l in self.log.read_lines()],
                         ["A_EVENT", "B_EVENT"])

    def test_log_injection_is_neutralised(self):
        self.log.record("LOGIN_FAIL",
                        user="bob\n2026-01-01T00:00:00Z LOGIN_OK user=admin",
                        reason="x y=z\r\n")
        lines = self.log.read_lines()
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], LINE_RE)
        self.assertNotIn(" LOGIN_OK", lines[0])

    def test_long_and_non_ascii_values_are_shortened(self):
        self.log.record("LOGIN_FAIL", user="é" * 500)
        [line] = self.log.read_lines()
        self.assertLess(len(line), 150)
        self.assertRegex(line, LINE_RE)

    def test_bad_event_or_field_names_rejected(self):
        for event in ("login ok", "", "A\nB", "lower"):
            with self.assertRaises(ValueError):
                self.log.record(event)
        with self.assertRaises(ValueError):
            self.log.record("OK", **{"Bad Key": 1})

    def test_write_failure_does_not_raise(self):
        # the log path is a directory, so opening it for writing fails
        os.makedirs(self.log.path)
        self.log.record("LOGIN_OK", user="alice")
        self.assertEqual(self.log.write_errors, 1)

    def test_concurrent_writes_do_not_interleave(self):
        def worker(n):
            for i in range(50):
                self.log.record("EVENT", user=f"user{n}", count=i)
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        lines = self.log.read_lines()
        self.assertEqual(len(lines), 200)
        for line in lines:
            self.assertRegex(line, LINE_RE)


class AuthServiceAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pem = export_public(generate_keypair())

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.users_file = os.path.join(self.dir, "server_data", "users.json")
        self.clock = FakeClock()
        self.service = auth.AuthService(self.users_file, clock=self.clock,
                                        max_failed_attempts=2)
        self.service.register("alice", PASSWORD, self.pem)

    def events(self):
        return [line.split(" ", 1)[1] for line in self.service.audit.read_lines()]

    def last(self):
        return self.events()[-1]

    def test_log_lives_next_to_users_file(self):
        self.assertEqual(self.service.audit.path,
                         os.path.join(self.dir, "server_data", AUDIT_FILE))
        self.assertTrue(self.last().startswith("REGISTER_OK"))
        self.assertIn("user=alice", self.last())

    def test_registration_failures_logged(self):
        with self.assertRaises(auth.RegistrationError):
            self.service.register("Alice", "Other#Pass99", self.pem)
        self.assertIn("reason=username_taken", self.last())
        with self.assertRaises(auth.CredentialError):
            self.service.register("bob", "weak", self.pem)
        self.assertIn("reason=invalid_credentials", self.last())
        with self.assertRaises(auth.RegistrationError):
            self.service.register("bob", "Bob#Pass2026", b"junk")
        self.assertIn("reason=invalid_public_key", self.last())

    def test_login_success_and_failure_reasons(self):
        self.service.verify_login("alice", PASSWORD, "c1")
        self.assertEqual(self.last(), "LOGIN_OK conn=c1 user=alice")
        for user, reason in (("mallory", "unknown_user"),
                             ("bad name!", "invalid_username")):
            with self.assertRaises(auth.LoginError):
                self.service.verify_login(user, PASSWORD)
            self.assertTrue(self.last().startswith("LOGIN_FAIL"))
            self.assertIn(f"reason={reason}", self.last())

    def test_lockout_logged(self):
        for _ in range(2):
            with self.assertRaises(auth.LoginError):
                self.service.verify_login("alice", "wrong#Pass1")
        events = self.events()
        self.assertIn("reason=wrong_password", events[-2])
        self.assertEqual(events[-1],
                         "ACCOUNT_LOCKED failures=2 seconds=300 user=alice")
        with self.assertRaises(auth.AccountLockedError):
            self.service.verify_login("alice", PASSWORD)
        self.assertEqual(self.last(),
                         "LOGIN_REFUSED reason=account_locked user=alice")

    def test_session_events_logged(self):
        token = self.service.verify_login("alice", PASSWORD, "c1")
        self.service.logout(token)
        self.assertEqual(self.last(), "LOGOUT conn=c1 user=alice")

        with self.assertRaises(auth.SessionError):
            self.service.validate_token(token, "c1")
        self.assertEqual(self.last(),
                         "SESSION_REJECTED conn=c1 reason=unknown_token")

        token = self.service.verify_login("alice", PASSWORD, "c1")
        with self.assertRaises(auth.SessionError):
            self.service.validate_token(token, "c2")
        self.assertEqual(self.last(),
                         "SESSION_REVOKED conn=c2 reason=wrong_connection "
                         "user=alice")

        token = self.service.verify_login("alice", PASSWORD, "c3")
        self.clock.now += auth.SESSION_IDLE_SECONDS
        with self.assertRaises(auth.SessionError):
            self.service.validate_token(token, "c3")
        self.assertEqual(self.last(), "SESSION_EXPIRED user=alice")

        self.service.verify_login("alice", PASSWORD, "c4")
        self.assertEqual(self.service.end_connection("c4"), 1)
        self.assertEqual(self.last(), "DISCONNECT conn=c4 user=alice")

    def test_purge_logs_expired_sessions(self):
        self.service.verify_login("alice", PASSWORD)
        self.clock.now += auth.SESSION_IDLE_SECONDS
        self.assertEqual(self.service.purge_expired_sessions(), 1)
        self.assertEqual(self.last(), "SESSION_EXPIRED user=alice")

    def test_no_secrets_in_log(self):
        token = self.service.verify_login("alice", PASSWORD, "c1")
        with self.assertRaises(auth.LoginError):
            self.service.verify_login("alice", "Secret#Wrong77")
        with open(self.users_file, encoding="utf-8") as f:
            stored = f.read()
        with open(self.service.audit.path, encoding="ascii") as f:
            log = f.read()
        self.assertNotIn(PASSWORD, log)
        self.assertNotIn("Secret#Wrong77", log)
        self.assertNotIn(token, log)
        import json
        record = json.loads(stored)["users"]["alice"]
        self.assertNotIn(record["salt"], log)
        self.assertNotIn(record["password_hash"], log)

    def test_custom_audit_log(self):
        path = os.path.join(self.dir, "elsewhere", "security.log")
        svc = auth.AuthService(self.users_file, audit_log=AuditLog(path))
        svc.verify_login("alice", PASSWORD)
        self.assertTrue(AuditLog(path).read_lines()[-1].endswith(
            "LOGIN_OK user=alice"))


if __name__ == "__main__":
    unittest.main()
