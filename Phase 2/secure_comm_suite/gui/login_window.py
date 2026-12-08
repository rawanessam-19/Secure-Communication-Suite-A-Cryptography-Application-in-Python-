"""
login_window.py - Login and registration window (CSE461, Phase 4)

Two tabs:
  Log in          username + password -> controller.login()
  Create account  username + password + confirm -> controller.register()

Registration and login are slow on purpose (RSA key generation, PBKDF2 with
600,000 iterations, scrypt), so they run in a background thread while the
window shows what is happening; the window never freezes.

Messages come straight from the modules: the specific credential rules on
registration, the generic "Invalid username or password" on a failed login,
and the lockout message after 5 failures.
"""

import tkinter as tk
from tkinter import ttk

from auth.auth_client import AuthClientError
from gui.background import BackgroundRunner

ERROR_COLOR = "#b3261e"
OK_COLOR = "#1e6b33"
INFO_COLOR = "#555555"

RULES_TEXT = ("Username: 3-20 letters, digits or underscore.\n"
              "Password: at least 8 characters, with a letter and a digit.")


class LoginWindow(ttk.Frame):
    def __init__(self, master, controller, on_login):
        super().__init__(master, padding=24)
        self.controller = controller
        self.on_login = on_login
        self.runner = BackgroundRunner(self)
        self.busy = False

        ttk.Label(self, text="SecureChat", font=("Segoe UI", 18, "bold")) \
            .pack(anchor="w")
        ttk.Label(self, text="Secure Communication Suite",
                  foreground=INFO_COLOR).pack(anchor="w", pady=(0, 16))

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="x")
        self.login_tab = self._build_login_tab()
        self.register_tab = self._build_register_tab()
        self.tabs.add(self.login_tab, text="Log in")
        self.tabs.add(self.register_tab, text="Create account")

        self.status = ttk.Label(self, text="", wraplength=380,
                                justify="left")
        self.status.pack(anchor="w", fill="x", pady=(14, 0))

        self.login_user.focus_set()

    # ---- layout ----------------------------------------------------------
    @staticmethod
    def _field(parent, row, label, secret=False):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w",
                                           pady=(8, 2))
        var = tk.StringVar()
        entry = ttk.Entry(parent, textvariable=var, width=34,
                          show="•" if secret else "")
        entry.grid(row=row + 1, column=0, sticky="ew")
        return var, entry

    def _build_login_tab(self):
        tab = ttk.Frame(self.tabs, padding=12)
        tab.columnconfigure(0, weight=1)
        self.login_user_var, self.login_user = self._field(tab, 0, "Username")
        self.login_pass_var, self.login_pass = self._field(tab, 2, "Password",
                                                           secret=True)
        self.login_button = ttk.Button(tab, text="Log in",
                                       command=self.submit_login)
        self.login_button.grid(row=4, column=0, sticky="e", pady=(14, 0))
        for entry in (self.login_user, self.login_pass):
            entry.bind("<Return>", lambda _e: self.submit_login())
        return tab

    def _build_register_tab(self):
        tab = ttk.Frame(self.tabs, padding=12)
        tab.columnconfigure(0, weight=1)
        self.reg_user_var, self.reg_user = self._field(tab, 0, "Username")
        self.reg_pass_var, self.reg_pass = self._field(tab, 2, "Password",
                                                       secret=True)
        self.reg_confirm_var, self.reg_confirm = self._field(
            tab, 4, "Confirm password", secret=True)
        ttk.Label(tab, text=RULES_TEXT, foreground=INFO_COLOR,
                  justify="left").grid(row=6, column=0, sticky="w",
                                       pady=(10, 0))
        self.register_button = ttk.Button(tab, text="Create account",
                                          command=self.submit_register)
        self.register_button.grid(row=7, column=0, sticky="e", pady=(14, 0))
        for entry in (self.reg_user, self.reg_pass, self.reg_confirm):
            entry.bind("<Return>", lambda _e: self.submit_register())
        return tab

    # ---- helpers ---------------------------------------------------------
    def show(self, text, color=INFO_COLOR):
        self.status.configure(text=text, foreground=color)

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for widget in (self.login_button, self.register_button):
            widget.configure(state=state)
        self.configure(cursor="watch" if busy else "")

    @staticmethod
    def _error_text(error):
        if isinstance(error, AuthClientError):
            return str(error)
        return "Something went wrong. Please try again."

    # ---- login -----------------------------------------------------------
    def submit_login(self):
        if self.busy:
            return
        username = self.login_user_var.get().strip()
        password = self.login_pass_var.get()
        if not username or not password:
            self.show("Enter your username and password", ERROR_COLOR)
            return
        self._set_busy(True)
        self.show("Checking your password and unlocking your key…")
        self.runner.run(lambda: self.controller.login(username, password),
                        self._login_done)

    def _login_done(self, session, error):
        self._set_busy(False)
        self.login_pass_var.set("")          # never keep a password around
        if error is not None:
            self.show(self._error_text(error), ERROR_COLOR)
            self.login_pass.focus_set()
            return
        self.show("")
        self.on_login(session)

    # ---- registration ----------------------------------------------------
    def submit_register(self):
        if self.busy:
            return
        username = self.reg_user_var.get().strip()
        password = self.reg_pass_var.get()
        confirm = self.reg_confirm_var.get()
        self._set_busy(True)
        self.show("Creating your RSA key pair and account. This takes a "
                  "few seconds…")
        self.runner.run(
            lambda: self.controller.register(username, password, confirm),
            lambda fp, error: self._register_done(username, fp, error))

    def _register_done(self, username, fp, error):
        self._set_busy(False)
        self.reg_pass_var.set("")
        self.reg_confirm_var.set("")
        if error is not None:
            self.show(self._error_text(error), ERROR_COLOR)
            return
        self.reg_user_var.set("")
        self.tabs.select(self.login_tab)
        self.login_user_var.set(username)
        self.login_pass_var.set("")
        self.login_pass.focus_set()
        self.show(f"Account '{username}' created. Your key fingerprint is:"
                  f"\n{fp}\nCompare it with your contacts in person. "
                  "You can log in now.", OK_COLOR)
