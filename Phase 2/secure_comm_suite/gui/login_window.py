"""Split-panel SecureChat sign-in and registration experience."""
import tkinter as tk
from tkinter import ttk
from auth.auth_client import AuthClientError
from gui.background import BackgroundRunner

ERROR_COLOR = "#FF929C"
OK_COLOR = "#65E0BE"
INFO_COLOR = "#9BB0C5"
RULES_TEXT = "Use 3–20 letters, digits or underscores. Passwords need at least 8 characters, including a letter and a digit."


class LoginWindow(ttk.Frame):
    def __init__(self, master, controller, on_login):
        super().__init__(master, style="App.TFrame", padding=28)
        self.controller, self.on_login = controller, on_login
        self.runner = BackgroundRunner(self)
        self.busy = False
        self.columnconfigure(0, weight=11, uniform="auth")
        self.columnconfigure(1, weight=10, uniform="auth")
        self.rowconfigure(0, weight=1)

        hero = ttk.Frame(self, style="Hero.TFrame", padding=34)
        hero.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        hero.columnconfigure(0, weight=1)
        ttk.Label(hero, text="◈  SECURECHAT", style="HeroBrand.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(hero, text="Privacy is not\nan afterthought.", style="HeroTitle.TLabel", justify="left").grid(row=1, column=0, sticky="w", pady=(54, 16))
        ttk.Label(hero, text="A focused workspace for trusted identities, protected conversations and files you control.",
                  style="HeroSub.TLabel", wraplength=390, justify="left").grid(row=2, column=0, sticky="w")
        ttk.Separator(hero).grid(row=3, column=0, sticky="ew", pady=(34, 24))
        for i, (head, desc) in enumerate([
            ("01  IDENTITY", "RSA-based account identity and fingerprint verification"),
            ("02  CONFIDENTIALITY", "AES encryption for protected data"),
            ("03  INTEGRITY", "SHA-256 digests to detect unwanted changes"),
        ]):
            item = ttk.Frame(hero, style="Hero.TFrame")
            item.grid(row=4 + i, column=0, sticky="ew", pady=9)
            ttk.Label(item, text=head, style="HeroBrand.TLabel").pack(anchor="w")
            ttk.Label(item, text=desc, style="HeroSub.TLabel", wraplength=390).pack(anchor="w", pady=(3, 0))
        ttk.Label(hero, text="AES  •  RSA  •  SHA-256", style="HeroBadge.TLabel").grid(row=7, column=0, sticky="w", pady=(30, 0))

        right = ttk.Frame(self, style="App.TFrame", padding=(20, 8, 8, 8))
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)
        ttk.Label(right, text="SECURE ACCESS", style="Eyebrow.TLabel").grid(row=0, column=0, sticky="w", pady=(10, 5))
        card = ttk.Frame(right, style="Card.TFrame", padding=26)
        card.grid(row=1, column=0, sticky="nsew")
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="Welcome back", style="PageTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(card, text="Sign in or create an account to continue.", style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(5, 22))
        self.tabs = ttk.Notebook(card, style="Auth.TNotebook")
        self.tabs.grid(row=2, column=0, sticky="ew")
        self.login_tab = self._build_login_tab()
        self.register_tab = self._build_register_tab()
        self.tabs.add(self.login_tab, text="  Sign in  ")
        self.tabs.add(self.register_tab, text="  Create account  ")
        self.status = ttk.Label(card, text="", style="Status.TLabel", wraplength=480, justify="left")
        self.status.grid(row=3, column=0, sticky="ew", pady=(18, 0))
        ttk.Label(right, text="Your private keys remain under your control.", style="Footer.TLabel").grid(row=2, column=0, sticky="w", pady=(14, 0))
        self.login_user.focus_set()

    @staticmethod
    def _field(parent, row, label, secret=False):
        ttk.Label(parent, text=label, style="FieldLabel.TLabel").grid(row=row, column=0, sticky="w", pady=(13, 6))
        var = tk.StringVar()
        entry = ttk.Entry(parent, textvariable=var, show="•" if secret else "")
        entry.grid(row=row + 1, column=0, sticky="ew", ipady=5)
        return var, entry

    def _build_login_tab(self):
        tab = ttk.Frame(self.tabs, style="Card.TFrame", padding=(8, 16, 8, 10))
        tab.columnconfigure(0, weight=1)
        self.login_user_var, self.login_user = self._field(tab, 0, "Username")
        self.login_pass_var, self.login_pass = self._field(tab, 2, "Password", True)
        self.login_button = ttk.Button(tab, text="Sign in securely   →", style="Accent.TButton", command=self.submit_login)
        self.login_button.grid(row=4, column=0, sticky="ew", pady=(24, 4), ipady=5)
        for entry in (self.login_user, self.login_pass):
            entry.bind("<Return>", lambda _e: self.submit_login())
        return tab

    def _build_register_tab(self):
        tab = ttk.Frame(self.tabs, style="Card.TFrame", padding=(8, 16, 8, 10))
        tab.columnconfigure(0, weight=1)
        self.reg_user_var, self.reg_user = self._field(tab, 0, "Username")
        self.reg_pass_var, self.reg_pass = self._field(tab, 2, "Password", True)
        self.reg_confirm_var, self.reg_confirm = self._field(tab, 4, "Confirm password", True)
        ttk.Label(tab, text=RULES_TEXT, style="Muted.TLabel", wraplength=430).grid(row=6, column=0, sticky="w", pady=(13, 0))
        self.register_button = ttk.Button(tab, text="Create secure account   →", style="Accent.TButton", command=self.submit_register)
        self.register_button.grid(row=7, column=0, sticky="ew", pady=(22, 4), ipady=5)
        for entry in (self.reg_user, self.reg_pass, self.reg_confirm):
            entry.bind("<Return>", lambda _e: self.submit_register())
        return tab

    def show(self, text, color=INFO_COLOR):
        self.status.configure(text=text, foreground=color)

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.login_button.configure(state=state)
        self.register_button.configure(state=state)
        self.configure(cursor="watch" if busy else "")

    @staticmethod
    def _error_text(error):
        return str(error) if isinstance(error, AuthClientError) else "Something went wrong. Please try again."

    def submit_login(self):
        if self.busy:
            return
        username, password = self.login_user_var.get().strip(), self.login_pass_var.get()
        if not username or not password:
            self.show("Enter your username and password.", ERROR_COLOR)
            return
        self._set_busy(True)
        self.show("Verifying credentials and unlocking your private key…")
        self.runner.run(lambda: self.controller.login(username, password), self._login_done)

    def _login_done(self, session, error):
        self._set_busy(False)
        self.login_pass_var.set("")
        if error is not None:
            self.show(self._error_text(error), ERROR_COLOR)
            self.login_pass.focus_set()
            return
        self.show("")
        self.on_login(session)

    def submit_register(self):
        if self.busy:
            return
        username = self.reg_user_var.get().strip()
        password = self.reg_pass_var.get()
        confirm = self.reg_confirm_var.get()
        self._set_busy(True)
        self.show("Generating your RSA identity and creating the account. Please wait…")
        self.runner.run(lambda: self.controller.register(username, password, confirm),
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
        self.show(f"Account '{username}' created successfully.\nFingerprint: {fp}\nCompare this fingerprint with your contact through a trusted channel before trusting the key.", OK_COLOR)
