
"""SecureChat — Premium light login and registration experience."""

import tkinter as tk
from tkinter import ttk

from auth.auth_client import AuthClientError
from gui.background import BackgroundRunner


# ---------------------------------------------------------
# Design system — matches the light SecureChat dashboard
# ---------------------------------------------------------

C = {
    "bg": "#F2F5F7",
    "white": "#FFFFFF",
    "navy": "#122A35",
    "navy_soft": "#244653",
    "text": "#1D2D38",
    "muted": "#71808C",
    "border": "#E3E9ED",
    "accent": "#168A78",
    "accent_hover": "#117362",
    "accent_light": "#E4F4F0",
    "error": "#B3261E",
    "success": "#287A55",
    "info": "#60717C",
}

ERROR_COLOR = C["error"]
OK_COLOR = C["success"]
INFO_COLOR = C["info"]

RULES_TEXT = (
    "USERNAME\n"
    "3–20 characters · Letters, numbers and underscores\n\n"
    "PASSWORD\n"
    "At least 8 characters · Must contain a letter and a digit"
)


class LoginWindow(tk.Frame):
    """Login and registration screen."""

    def __init__(self, master, controller, on_login):
        super().__init__(master, bg=C["bg"])

        self.controller = controller
        self.on_login = on_login
        self.runner = BackgroundRunner(self)
        self.busy = False
        self.current_view = "login"

        self._configure_styles()
        self._build_layout()
        self._show_view("login")

        self.login_user.focus_set()

    # -----------------------------------------------------
    # Styles
    # -----------------------------------------------------

    def _configure_styles(self):
        style = ttk.Style(self)

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "Auth.TEntry",
            fieldbackground=C["white"],
            foreground=C["text"],
            padding=(12, 11),
            bordercolor=C["border"],
            lightcolor=C["border"],
            darkcolor=C["border"],
            insertcolor=C["text"],
            font=("Segoe UI", 10),
        )

        style.map(
            "Auth.TEntry",
            bordercolor=[
                ("focus", C["accent"]),
                ("!focus", C["border"])
            ]
        )

    # -----------------------------------------------------
    # Main layout
    # -----------------------------------------------------

    def _build_layout(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        # Centered authentication workspace
        self.workspace = tk.Frame(self, bg=C["bg"])
        self.workspace.grid(row=0, column=0, sticky="nsew")
        self.workspace.grid_columnconfigure(0, weight=1)
        self.workspace.grid_rowconfigure(0, weight=1)

        self.card = tk.Frame(
            self.workspace,
            bg=C["white"],
            highlightbackground=C["border"],
            highlightthickness=1,
        )
        self.card.place(
            relx=0.5,
            rely=0.5,
            anchor="center",
            relwidth=0.88,
            relheight=0.76,
        )

        self.card.grid_columnconfigure(0, weight=5)
        self.card.grid_columnconfigure(1, weight=6)
        self.card.grid_rowconfigure(0, weight=1)

        self._build_brand_panel()
        self._build_form_panel()

    def _build_brand_panel(self):
        panel = tk.Frame(self.card, bg=C["navy"])
        panel.grid(row=0, column=0, sticky="nsew")

        panel.grid_columnconfigure(0, weight=1)

        # Brand
        brand = tk.Frame(panel, bg=C["navy"])
        brand.pack(anchor="w", padx=34, pady=(34, 0))

        logo = tk.Label(
            brand,
            text="S",
            bg=C["accent"],
            fg=C["white"],
            font=("Segoe UI Semibold", 18),
            width=2,
            height=1,
        )
        logo.pack(side="left", padx=(0, 11))

        brand_info = tk.Frame(brand, bg=C["navy"])
        brand_info.pack(side="left")

        tk.Label(
            brand_info,
            text="SecureChat",
            bg=C["navy"],
            fg=C["white"],
            font=("Segoe UI Semibold", 16),
        ).pack(anchor="w")

        tk.Label(
            brand_info,
            text="SECURE COMMUNICATION SUITE",
            bg=C["navy"],
            fg="#A8BEC2",
            font=("Segoe UI", 7, "bold"),
        ).pack(anchor="w", pady=(3, 0))

        # Main brand message
        message = tk.Frame(panel, bg=C["navy"])
        message.pack(
            fill="both",
            expand=True,
            padx=38,
            pady=(45, 25),
        )

        tk.Label(
            message,
            text="Your conversations.\nYour privacy.",
            bg=C["navy"],
            fg=C["white"],
            font=("Segoe UI Semibold", 27),
            justify="left",
            anchor="w",
        ).pack(anchor="w")

        tk.Label(
            message,
            text=(
                "A secure environment for private communication, "
                "trusted identities and protected files."
            ),
            bg=C["navy"],
            fg="#B6C7CC",
            font=("Segoe UI", 10),
            justify="left",
            wraplength=310,
        ).pack(anchor="w", pady=(17, 30))

        # Security feature list
        features = [
            ("01", "Encrypted communication"),
            ("02", "Trusted public-key identities"),
            ("03", "File integrity and protection"),
        ]

        for number, label in features:
            row = tk.Frame(message, bg=C["navy"])
            row.pack(fill="x", pady=8)

            tk.Label(
                row,
                text=number,
                bg="#29434C",
                fg="#A9D7C9",
                font=("Segoe UI Semibold", 9),
                padx=8,
                pady=5,
            ).pack(side="left")

            tk.Label(
                row,
                text=label,
                bg=C["navy"],
                fg="#E0EAEC",
                font=("Segoe UI", 9),
            ).pack(side="left", padx=12)

        # Footer
        tk.Label(
            panel,
            text="PRIVATE BY DESIGN  ·  SECURE BY DEFAULT",
            bg=C["navy"],
            fg="#91A9AF",
            font=("Segoe UI", 7, "bold"),
        ).pack(anchor="w", padx=38, pady=(0, 25))

    def _build_form_panel(self):
        panel = tk.Frame(self.card, bg=C["white"])
        panel.grid(
            row=0,
            column=1,
            sticky="nsew",
            padx=45,
            pady=35,
        )

        panel.grid_columnconfigure(0, weight=1)

        self.form_panel = panel

        # Top label
        tk.Label(
            panel,
            text="SECURE ACCESS",
            bg=C["white"],
            fg=C["accent"],
            font=("Segoe UI", 8, "bold"),
        ).grid(row=0, column=0, sticky="w")

        self.heading = tk.Label(
            panel,
            text="Welcome back",
            bg=C["white"],
            fg=C["text"],
            font=("Segoe UI Semibold", 23),
        )
        self.heading.grid(
            row=1, column=0, sticky="w", pady=(13, 5)
        )

        self.description = tk.Label(
            panel,
            text="Sign in to access your secure workspace.",
            bg=C["white"],
            fg=C["muted"],
            font=("Segoe UI", 9),
        )
        self.description.grid(
            row=2, column=0, sticky="w", pady=(0, 24)
        )

        # View switcher
        switcher = tk.Frame(panel, bg="#F1F4F5")
        switcher.grid(row=3, column=0, sticky="ew", pady=(0, 22))
        switcher.grid_columnconfigure((0, 1), weight=1)

        self.login_switch = tk.Button(
            switcher,
            text="Sign in",
            command=lambda: self._show_view("login"),
            relief="flat",
            bd=0,
            cursor="hand2",
            font=("Segoe UI Semibold", 9),
            padx=10,
            pady=10,
        )
        self.login_switch.grid(row=0, column=0, sticky="ew")

        self.register_switch = tk.Button(
            switcher,
            text="Create account",
            command=lambda: self._show_view("register"),
            relief="flat",
            bd=0,
            cursor="hand2",
            font=("Segoe UI Semibold", 9),
            padx=10,
            pady=10,
        )
        self.register_switch.grid(row=0, column=1, sticky="ew")

        # Dynamic form container
        self.fields = tk.Frame(panel, bg=C["white"])
        self.fields.grid(row=4, column=0, sticky="nsew")
        self.fields.grid_columnconfigure(0, weight=1)

        self.status = tk.Label(
            panel,
            text="",
            bg=C["white"],
            fg=C["info"],
            font=("Segoe UI", 9),
            wraplength=410,
            justify="left",
            anchor="w",
        )
        self.status.grid(
            row=5, column=0, sticky="ew", pady=(15, 0)
        )

        tk.Label(
            panel,
            text="SecureChat  ·  Secure Communication Suite",
            bg=C["white"],
            fg="#9AA6AE",
            font=("Segoe UI", 8),
        ).grid(row=6, column=0, sticky="w", pady=(24, 0))

    # -----------------------------------------------------
    # Form helpers
    # -----------------------------------------------------

    def _field(self, parent, label, secret=False):
        container = tk.Frame(parent, bg=C["white"])
        container.pack(fill="x", pady=(0, 15))

        tk.Label(
            container,
            text=label.upper(),
            bg=C["white"],
            fg=C["text"],
            font=("Segoe UI Semibold", 8),
        ).pack(anchor="w", pady=(0, 7))

        variable = tk.StringVar()

        entry = ttk.Entry(
            container,
            textvariable=variable,
            style="Auth.TEntry",
            show="•" if secret else "",
        )
        entry.pack(fill="x", ipady=2)

        return variable, entry

    def _button(self, parent, label, command):
        button = tk.Button(
            parent,
            text=label,
            command=command,
            bg=C["accent"],
            fg=C["white"],
            activebackground=C["accent_hover"],
            activeforeground=C["white"],
            relief="flat",
            bd=0,
            cursor="hand2",
            font=("Segoe UI Semibold", 10),
            padx=15,
            pady=12,
        )
        button.pack(fill="x", pady=(7, 0))
        return button

    def _clear_fields(self):
        for child in self.fields.winfo_children():
            child.destroy()

    def _show_view(self, view):
        if self.busy:
            return

        self.current_view = view
        self._clear_fields()
        self.show("")

        if view == "login":
            self.heading.configure(text="Welcome back")
            self.description.configure(
                text="Sign in to access your secure workspace."
            )

            self.login_switch.configure(
                bg=C["white"], fg=C["accent"]
            )
            self.register_switch.configure(
                bg="#F1F4F5", fg=C["muted"]
            )

            self.login_user_var, self.login_user = self._field(
                self.fields, "Username"
            )
            self.login_pass_var, self.login_pass = self._field(
                self.fields, "Password", secret=True
            )

            self.login_button = self._button(
                self.fields, "Sign in securely", self.submit_login
            )

            self.login_user.bind(
                "<Return>", lambda _event: self.login_pass.focus_set()
            )
            self.login_pass.bind(
                "<Return>", lambda _event: self.submit_login()
            )

            self.login_user.focus_set()

        else:
            self.heading.configure(text="Create your account")
            self.description.configure(
                text="Set up your identity and join SecureChat."
            )

            self.register_switch.configure(
                bg=C["white"], fg=C["accent"]
            )
            self.login_switch.configure(
                bg="#F1F4F5", fg=C["muted"]
            )

            self.reg_user_var, self.reg_user = self._field(
                self.fields, "Username"
            )
            self.reg_pass_var, self.reg_pass = self._field(
                self.fields, "Password", secret=True
            )
            self.reg_confirm_var, self.reg_confirm = self._field(
                self.fields, "Confirm password", secret=True
            )

            rules = tk.Label(
                self.fields,
                text=RULES_TEXT,
                bg="#F5F8F7",
                fg=C["muted"],
                font=("Segoe UI", 8),
                justify="left",
                anchor="w",
                padx=12,
                pady=10,
            )
            rules.pack(fill="x", pady=(0, 9))

            self.register_button = self._button(
                self.fields, "Create secure account",
                self.submit_register
            )

            self.reg_user.bind(
                "<Return>", lambda _event: self.reg_pass.focus_set()
            )
            self.reg_pass.bind(
                "<Return>", lambda _event: self.reg_confirm.focus_set()
            )
            self.reg_confirm.bind(
                "<Return>", lambda _event: self.submit_register()
            )

            self.reg_user.focus_set()

    # -----------------------------------------------------
    # Status and busy state
    # -----------------------------------------------------

    def show(self, text, color=INFO_COLOR):
        self.status.configure(text=text, fg=color)

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"

        for name in ("login_button", "register_button"):
            button = getattr(self, name, None)
            if button is not None:
                try:
                    button.configure(state=state)
                except tk.TclError:
                    pass

        self.configure(cursor="watch" if busy else "")

        if busy:
            self.show(
                "Please wait. SecureChat is processing your request…",
                C["info"],
            )

    @staticmethod
    def _error_text(error):
        if isinstance(error, AuthClientError):
            return str(error)
        return "Something went wrong. Please try again."

    # -----------------------------------------------------
    # Login
    # -----------------------------------------------------

    def submit_login(self):
        if self.busy:
            return

        username = self.login_user_var.get().strip()
        password = self.login_pass_var.get()

        if not username or not password:
            self.show(
                "Enter your username and password.",
                ERROR_COLOR,
            )
            return

        self._set_busy(True)

        self.runner.run(
            lambda: self.controller.login(username, password),
            self._login_done,
        )

    def _login_done(self, session, error):
        self._set_busy(False)
        self.login_pass_var.set("")

        if error is not None:
            self.show(self._error_text(error), ERROR_COLOR)
            self.login_pass.focus_set()
            return

        self.show("")
        self.on_login(session)

    # -----------------------------------------------------
    # Registration
    # -----------------------------------------------------

    def submit_register(self):
        if self.busy:
            return

        username = self.reg_user_var.get().strip()
        password = self.reg_pass_var.get()
        confirm = self.reg_confirm_var.get()

        if not username or not password or not confirm:
            self.show(
                "Complete all fields before creating your account.",
                ERROR_COLOR,
            )
            return

        if password != confirm:
            self.show(
                "The passwords do not match.",
                ERROR_COLOR,
            )
            self.reg_confirm.focus_set()
            return

        self._set_busy(True)

        self.runner.run(
            lambda: self.controller.register(
                username, password, confirm
            ),
            lambda fp, error: self._register_done(
                username, fp, error
            ),
        )

    def _register_done(self, username, fp, error):
        self._set_busy(False)

        self.reg_pass_var.set("")
        self.reg_confirm_var.set("")

        if error is not None:
            self.show(self._error_text(error), ERROR_COLOR)
            return

        self._show_view("login")
        self.login_user_var.set(username)
        self.login_pass_var.set("")
        self.login_pass.focus_set()

        self.show(
            f"Account '{username}' created successfully.\n"
            f"Your public-key fingerprint:\n{fp}\n"
            "Compare this fingerprint with your contacts "
            "through a trusted channel before communicating.",
            OK_COLOR,
        )
