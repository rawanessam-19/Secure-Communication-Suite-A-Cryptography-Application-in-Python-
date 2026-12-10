"""Drives the real Tkinter login/registration window: register, wrong
password, login, logout. Skipped where no display is available."""

import os
import shutil
import tempfile
import time
import unittest

from auth import authentication as auth
from app.controller import SessionController
from auth.auth_client import AuthClient, LocalTransport

import tkinter as tk

PASSWORD = "Alice#Pass2026"


class LoginWindowTests(unittest.TestCase):
    # One Tk interpreter for all tests: creating many Tk() roots in one
    # process fails intermittently on Windows ("can't find init.tcl").
    # Each test gets its own Toplevel window instead.
    @classmethod
    def setUpClass(cls):
        try:
            cls.tk_root = tk.Tk()
        except tk.TclError as exc:
            raise unittest.SkipTest(f"Tkinter not available: {exc}")
        cls.tk_root.withdraw()

    @classmethod
    def tearDownClass(cls):
        cls.tk_root.destroy()

    def setUp(self):
        from gui.app import SecureChatApp
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        service = auth.AuthService(os.path.join(self.dir, "server_data",
                                                "users.json"))
        self.service = service
        self.controller = SessionController(AuthClient(
            LocalTransport(service), os.path.join(self.dir, "client_data")))
        self.root = tk.Toplevel(self.tk_root)
        self.root.withdraw()
        self.app = SecureChatApp(self.root, self.controller)
        self.addCleanup(self.root.destroy)

    def wait_until(self, condition, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            self.root.update()
            if condition():
                return
            time.sleep(0.02)
        self.fail("timed out waiting for the GUI")

    def status(self):
        return self.app.frame.status.cget("text")

    def test_register_login_logout(self):
        from gui.login_window import LoginWindow
        from gui.main_window import MainWindow
        win = self.app.frame
        self.assertIsInstance(win, LoginWindow)

        # registration with a rule violation shows the specific message
        win._show_view("register")             # login window now uses views, not tabs
        win.reg_user_var.set("alice")
        win.reg_pass_var.set("short1")
        win.reg_confirm_var.set("short1")
        win.submit_register()
        self.wait_until(lambda: not win.busy)
        self.assertIn("at least 8", self.status())

        # successful registration: fingerprint shown, switched to login tab
        win.reg_pass_var.set(PASSWORD)
        win.reg_confirm_var.set(PASSWORD)
        win.submit_register()
        self.assertTrue(win.busy)                  # work runs in background
        self.wait_until(lambda: not win.busy)
        self.assertIn("Account 'alice' created", self.status())
        self.assertEqual(win.current_view, "login")
        self.assertEqual(win.login_user_var.get(), "alice")
        self.assertEqual(win.reg_pass_var.get(), "")     # cleared

        # wrong password: generic message, password field cleared
        win.login_pass_var.set("Wrong#Pass1")
        win.submit_login()
        self.wait_until(lambda: not win.busy)
        self.assertEqual(self.status(), auth.GENERIC_LOGIN_ERROR)
        self.assertEqual(win.login_pass_var.get(), "")

        # correct password: main window with the user's fingerprint
        win.login_pass_var.set(PASSWORD)
        win.submit_login()
        self.wait_until(lambda: isinstance(self.app.frame, MainWindow))
        self.assertTrue(self.controller.is_logged_in)
        # the fingerprint box really shows the fingerprint (regression:
        # a garbage-collected StringVar left it empty)
        import gc
        gc.collect()
        self.root.update()
        self.assertEqual(self.app.frame.fingerprint_var.get(),
                         self.controller.require_session().fingerprint)
        self.assertEqual(self.service.active_sessions("alice"), 1)

        # logout: back to the login window, server session ended
        self.app.frame.logout()
        self.wait_until(lambda: isinstance(self.app.frame, LoginWindow))
        self.assertFalse(self.controller.is_logged_in)
        self.assertEqual(self.service.active_sessions("alice"), 0)

    def test_session_expiry_returns_to_login_with_message(self):
        from gui.login_window import LoginWindow
        from gui.main_window import MainWindow
        self.controller.register("alice", PASSWORD)
        self.controller.login("alice", PASSWORD)
        self.app.show_main()
        self.assertIsInstance(self.app.frame, MainWindow)
        self.controller.session_expired()
        self.wait_until(lambda: isinstance(self.app.frame, LoginWindow))
        self.assertIn("session expired", self.status())

    def test_closing_window_logs_out(self):
        self.controller.register("alice", PASSWORD)
        self.controller.login("alice", PASSWORD)
        self.controller.logout = self._wrap(self.controller.logout)
        root = self.root
        self.app.root = _NoDestroy(root)
        self.app.close()
        self.assertTrue(self.logged_out)
        self.assertFalse(self.controller.is_logged_in)

    def _wrap(self, fn):
        self.logged_out = False

        def wrapper():
            self.logged_out = True
            return fn()
        return wrapper


class _NoDestroy:
    """Lets app.close() run without destroying the shared test root."""

    def __init__(self, root):
        self._root = root

    def destroy(self):
        pass


if __name__ == "__main__":
    unittest.main()
