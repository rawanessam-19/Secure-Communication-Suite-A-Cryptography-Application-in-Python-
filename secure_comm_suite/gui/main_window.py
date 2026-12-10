
"""SecureChat — Professional light desktop workspace."""

import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

from keys import key_manager as km
from crypto.hashing import (
    sha256_hex, sha256_file, verify_digest, verify_file_digest
)
from crypto.public_key import import_public
from storage.file_vault import encrypt_file, decrypt_file
from app.crypto_tool import (
    CryptoToolError, new_key_hex, encrypt_text, decrypt_text, flip_bit
)


# ---------------------------------------------------------
# Design system
# ---------------------------------------------------------

C = {
    "bg": "#F3F5F8",
    "surface": "#FFFFFF",
    "surface_alt": "#F8FAFC",
    "sidebar": "#172B35",
    "sidebar_hover": "#29434C",
    "sidebar_active": "#315D55",
    "nav_text": "#DCE7E8",
    "nav_muted": "#A7B9BE",
    "text": "#1D2D38",
    "muted": "#71808C",
    "border": "#E3E9ED",
    "accent": "#287A69",
    "accent_hover": "#206858",
    "accent_light": "#E7F3EF",
    "danger": "#B94B4B",
    "success": "#287A55",
    "warning": "#A8752C",
}


class MainWindow(ttk.Frame):
    def __init__(self, master, controller, on_logout=None):
        super().__init__(master)
        self.controller = controller
        self.on_logout = on_logout
        self.session = controller.require_session()
        self.client_dir = controller.auth_client.client_dir
        self.username = self.session.username

        self.configure(style="App.TFrame")
        self.pack(fill="both", expand=True)

        self.pages = {}
        self.nav_buttons = {}
        self.active_page = None
        from datetime import datetime
        started_at = datetime.now().astimezone().strftime("%H:%M")
        self.activity_events = [
            (started_at, "Session", "SecureChat session started")
        ]

        self._configure_styles()
        self._build_shell()
        self._build_pages()
        self.show_page("dashboard")

    # -----------------------------------------------------
    # Styling
    # -----------------------------------------------------

    def _configure_styles(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "App.TFrame",
            background=C["bg"]
        )
        style.configure(
            "Card.TFrame",
            background=C["surface"],
            relief="flat"
        )
        style.configure(
            "App.TLabel",
            background=C["bg"],
            foreground=C["text"],
            font=("Segoe UI", 10)
        )
        style.configure(
            "Muted.TLabel",
            background=C["surface"],
            foreground=C["muted"],
            font=("Segoe UI", 9)
        )
        style.configure(
            "CardTitle.TLabel",
            background=C["surface"],
            foreground=C["text"],
            font=("Segoe UI Semibold", 14)
        )
        style.configure(
            "PageTitle.TLabel",
            background=C["bg"],
            foreground=C["text"],
            font=("Segoe UI Semibold", 22)
        )
        style.configure(
            "PageSubtitle.TLabel",
            background=C["bg"],
            foreground=C["muted"],
            font=("Segoe UI", 10)
        )
        style.configure(
            "Accent.TButton",
            background=C["accent"],
            foreground="#FFFFFF",
            font=("Segoe UI Semibold", 10),
            padding=(15, 9),
            borderwidth=0
        )
        style.map(
            "Accent.TButton",
            background=[("active", C["accent_hover"]),
                        ("disabled", "#AABDB8")],
            foreground=[("disabled", "#FFFFFF")]
        )
        style.configure(
            "Secondary.TButton",
            background=C["surface"],
            foreground=C["text"],
            font=("Segoe UI", 10),
            padding=(12, 8),
            borderwidth=1,
            relief="solid"
        )
        style.map(
            "Secondary.TButton",
            background=[("active", C["surface_alt"])]
        )
        style.configure(
            "App.TEntry",
            fieldbackground=C["surface"],
            foreground=C["text"],
            padding=9,
            bordercolor=C["border"],
            lightcolor=C["border"],
            darkcolor=C["border"]
        )
        style.configure(
            "App.Treeview",
            background=C["surface"],
            fieldbackground=C["surface"],
            foreground=C["text"],
            rowheight=36,
            font=("Segoe UI", 10),
            borderwidth=0
        )
        style.configure(
            "App.Treeview.Heading",
            background=C["surface_alt"],
            foreground=C["muted"],
            font=("Segoe UI Semibold", 9),
            padding=9,
            relief="flat"
        )
        style.map(
            "App.Treeview",
            background=[("selected", C["accent_light"])],
            foreground=[("selected", C["text"])]
        )

    # -----------------------------------------------------
    # Main shell
    # -----------------------------------------------------

    def _build_shell(self):
        self.sidebar = tk.Frame(self, bg=C["sidebar"], width=225)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=C["sidebar"])
        brand.pack(fill="x", padx=20, pady=(25, 35))

        logo = tk.Label(
            brand, text="S", bg=C["accent"], fg="white",
            font=("Segoe UI Semibold", 17), width=2, height=1
        )
        logo.pack(side="left", padx=(0, 10))

        brand_text = tk.Frame(brand, bg=C["sidebar"])
        brand_text.pack(side="left")
        tk.Label(
            brand_text, text="SecureChat",
            bg=C["sidebar"], fg="#FFFFFF",
            font=("Segoe UI Semibold", 15)
        ).pack(anchor="w")
        tk.Label(
            brand_text, text="SECURE WORKSPACE",
            bg=C["sidebar"], fg=C["nav_muted"],
            font=("Segoe UI", 7, "bold")
        ).pack(anchor="w", pady=(2, 0))

        tk.Label(
            self.sidebar, text="WORKSPACE",
            bg=C["sidebar"], fg=C["nav_muted"],
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w", padx=22, pady=(0, 10))

        nav_items = [
            ("dashboard", "▦", "Overview"),
            ("contacts", "◈", "Trusted contacts"),
            ("chat", "▤", "Messages"),
            ("keys", "⌑", "Key manager"),
            ("integrity", "✓", "Integrity checker"),
            ("crypto", "⇄", "Encrypt / Decrypt"),
            ("vault", "▣", "File vault"),
            ("activity", "◷", "Security activity"),
        ]

        for page_id, symbol, label in nav_items:
            self._nav_item(page_id, symbol, label)

        spacer = tk.Frame(self.sidebar, bg=C["sidebar"])
        spacer.pack(fill="both", expand=True)

        # Session identity at the bottom
        user_card = tk.Frame(self.sidebar, bg="#203943")
        user_card.pack(fill="x", padx=13, pady=14)

        tk.Label(
            user_card, text=self.username[:1].upper(),
            bg=C["sidebar_active"], fg="#FFFFFF",
            font=("Segoe UI Semibold", 12),
            width=3, height=1
        ).pack(side="left", padx=10, pady=10)

        user_info = tk.Frame(user_card, bg="#203943")
        user_info.pack(side="left", fill="x", expand=True, pady=8)

        tk.Label(
            user_info, text=self.username,
            bg="#203943", fg="#FFFFFF",
            font=("Segoe UI Semibold", 9)
        ).pack(anchor="w")
        tk.Label(
            user_info, text="Authenticated",
            bg="#203943", fg="#9BC9B8",
            font=("Segoe UI", 8)
        ).pack(anchor="w")

        # Logout button: return to the login/register screen.
        self.logout_button = tk.Button(
            self.sidebar,
            text="↪  Log out",
            anchor="w",
            relief="flat",
            bd=0,
            padx=18,
            pady=12,
            bg=C["sidebar"],
            fg="#F0B5B5",
            activebackground="#49343A",
            activeforeground="#FFFFFF",
            font=("Segoe UI Semibold", 10),
            cursor="hand2",
            command=self.logout
        )
        self.logout_button.pack(
            fill="x", padx=13, pady=(0, 15)
        )

        self.main_area = tk.Frame(self, bg=C["bg"])
        self.main_area.pack(side="left", fill="both", expand=True)

        self.topbar = tk.Frame(
            self.main_area, bg=C["surface"],
            highlightbackground=C["border"],
            highlightthickness=1, height=62
        )
        self.topbar.pack(fill="x")
        self.topbar.pack_propagate(False)

        self.breadcrumb = tk.Label(
            self.topbar, text="Workspace  /  Trusted contacts",
            bg=C["surface"], fg=C["muted"],
            font=("Segoe UI", 9)
        )
        self.breadcrumb.pack(side="left", padx=26)

        tk.Label(
            self.topbar, text="●  SESSION ACTIVE",
            bg=C["surface"], fg=C["success"],
            font=("Segoe UI", 8, "bold")
        ).pack(side="right", padx=25)

        self.content = tk.Frame(self.main_area, bg=C["bg"])
        self.content.pack(fill="both", expand=True, padx=28, pady=24)

    def _nav_item(self, page_id, symbol, label):
        button = tk.Button(
            self.sidebar,
            text=f"  {symbol}     {label}",
            anchor="w",
            relief="flat",
            bd=0,
            padx=18,
            pady=12,
            bg=C["sidebar"],
            fg=C["nav_text"],
            activebackground=C["sidebar_hover"],
            activeforeground="#FFFFFF",
            font=("Segoe UI", 10),
            cursor="hand2",
            command=lambda: self.show_page(page_id)
        )
        button.pack(fill="x", padx=10, pady=2)
        self.nav_buttons[page_id] = button

    def show_page(self, page_id):
        if self.active_page == page_id:
            return

        for button in self.nav_buttons.values():
            button.configure(
                bg=C["sidebar"],
                fg=C["nav_text"]
            )

        self.nav_buttons[page_id].configure(
            bg=C["sidebar_active"],
            fg="#FFFFFF"
        )

        for page in self.pages.values():
            page.pack_forget()

        self.pages[page_id].pack(fill="both", expand=True)
        self.active_page = page_id

        labels = {
            "dashboard": "Overview",
            "contacts": "Trusted contacts",
            "chat": "Messages",
            "keys": "Key manager",
            "integrity": "Integrity checker",
            "crypto": "Encrypt / Decrypt",
            "vault": "File vault",
            "activity": "Security activity",
        }
        self.breadcrumb.configure(
            text=f"Workspace  /  {labels[page_id]}"
        )

        if page_id == "dashboard":
            self.refresh_dashboard()
        elif page_id == "activity":
            self.refresh_activity()
        elif page_id == "contacts":
            self.refresh_contacts()
        elif page_id == "keys":
            self.refresh_key_info()

    # -----------------------------------------------------
    # Reusable layout helpers
    # -----------------------------------------------------

    def _new_page(self, page_id, title, subtitle):
        page = tk.Frame(self.content, bg=C["bg"])
        self.pages[page_id] = page

        tk.Label(
            page, text=title,
            bg=C["bg"], fg=C["text"],
            font=("Segoe UI Semibold", 23)
        ).pack(anchor="w")

        tk.Label(
            page, text=subtitle,
            bg=C["bg"], fg=C["muted"],
            font=("Segoe UI", 10)
        ).pack(anchor="w", pady=(5, 20))

        return page

    def _card(self, parent, padding=20):
        card = tk.Frame(
            parent, bg=C["surface"],
            highlightbackground=C["border"],
            highlightthickness=1
        )
        card.pack(fill="both", expand=True, pady=(0, 12))
        inner = tk.Frame(card, bg=C["surface"])
        inner.pack(fill="both", expand=True, padx=padding, pady=padding)
        return inner

    def _label(self, parent, text, muted=False, size=10, bold=False):
        return tk.Label(
            parent, text=text,
            bg=C["surface"],
            fg=C["muted"] if muted else C["text"],
            font=("Segoe UI Semibold" if bold else "Segoe UI", size)
        )

    def _entry(self, parent, variable=None, width=35, show=None):
        entry = ttk.Entry(
            parent, textvariable=variable,
            width=width, style="App.TEntry",
            show=show or ""
        )
        return entry

    def _status(self, parent, text="", color=None):
        label = tk.Label(
            parent, text=text,
            bg=C["surface"], fg=color or C["muted"],
            font=("Segoe UI", 9),
            anchor="w", justify="left",
            wraplength=760
        )
        label.pack(fill="x", pady=(12, 0))
        return label

    # -----------------------------------------------------
    # Overview dashboard and security activity
    # -----------------------------------------------------

    def _record_activity(self, category, detail):
        """Record a short, non-secret event for this signed-in UI session."""
        from datetime import datetime
        stamp = datetime.now().astimezone().strftime("%H:%M")
        safe_detail = str(detail).replace("\\n", " ")[:120]
        self.activity_events.insert(0, (stamp, str(category)[:28], safe_detail))
        self.activity_events = self.activity_events[:100]
        if hasattr(self, "activity_table"):
            self.refresh_activity()
        if hasattr(self, "dashboard_activity"):
            self.refresh_dashboard_activity()

    def _build_dashboard(self):
        page = self._new_page(
            "dashboard",
            "Good to see you, " + self.username,
            "Your secure communication workspace at a glance."
        )
        top = tk.Frame(page, bg=C["bg"])
        top.pack(fill="x", pady=(0, 14))
        tk.Label(
            top, text="●  SESSION ACTIVE", bg=C["accent_light"],
            fg=C["accent"], font=("Segoe UI Semibold", 9),
            padx=12, pady=7
        ).pack(side="left")
        tk.Label(
            top, text="Your private workspace",
            bg=C["bg"], fg=C["muted"], font=("Segoe UI", 9)
        ).pack(side="right")

        stats = tk.Frame(page, bg=C["bg"])
        stats.pack(fill="x", pady=(0, 14))
        self.dashboard_stat_vars = {
            "contacts": tk.StringVar(value="—"),
            "keys": tk.StringVar(value="—"),
            "fingerprint": tk.StringVar(value="Available"),
        }
        stat_items = [
            ("TRUSTED CONTACTS", self.dashboard_stat_vars["contacts"], "People in your trusted list"),
            ("ACTIVE SESSION KEYS", self.dashboard_stat_vars["keys"], "Temporary conversation keys"),
            ("IDENTITY FINGERPRINT", self.dashboard_stat_vars["fingerprint"], "Public-key identity status"),
        ]
        for title, variable, subtitle in stat_items:
            card = tk.Frame(
                stats, bg=C["surface"], highlightbackground=C["border"],
                highlightthickness=1, padx=17, pady=15
            )
            card.pack(side="left", fill="both", expand=True, padx=(0, 10))
            tk.Label(card, text=title, bg=C["surface"], fg=C["muted"],
                     font=("Segoe UI Semibold", 8)).pack(anchor="w")
            tk.Label(card, textvariable=variable, bg=C["surface"], fg=C["text"],
                     font=("Segoe UI Semibold", 22)).pack(anchor="w", pady=(8, 2))
            tk.Label(card, text=subtitle, bg=C["surface"], fg=C["muted"],
                     font=("Segoe UI", 8)).pack(anchor="w")

        quick = self._card(page, padding=18)
        self._label(quick, "Quick actions", size=14, bold=True).pack(anchor="w")
        self._label(
            quick, "Jump directly to the tools you use most.",
            muted=True
        ).pack(anchor="w", pady=(4, 13))
        action_row = tk.Frame(quick, bg=C["surface"])
        action_row.pack(fill="x")
        for label, page_id in (
            ("Open messages", "chat"),
            ("Manage keys", "keys"),
            ("Verify integrity", "integrity"),
            ("Encrypt text", "crypto"),
            ("Open file vault", "vault"),
        ):
            ttk.Button(
                action_row, text=label, style="Secondary.TButton",
                command=lambda target=page_id: self.show_page(target)
            ).pack(side="left", padx=(0, 8))

        activity = self._card(page, padding=18)
        header = tk.Frame(activity, bg=C["surface"])
        header.pack(fill="x")
        self._label(header, "Recent activity", size=14, bold=True).pack(side="left")
        ttk.Button(
            header, text="View all", style="Secondary.TButton",
            command=lambda: self.show_page("activity")
        ).pack(side="right")
        self.dashboard_activity = tk.Frame(activity, bg=C["surface"])
        self.dashboard_activity.pack(fill="x", pady=(10, 0))
        self.refresh_dashboard()

    def refresh_dashboard_activity(self):
        if not hasattr(self, "dashboard_activity"):
            return
        for child in self.dashboard_activity.winfo_children():
            child.destroy()
        for stamp, category, detail in self.activity_events[:5]:
            row = tk.Frame(self.dashboard_activity, bg=C["surface"])
            row.pack(fill="x", pady=5)
            tk.Label(row, text="•", bg=C["surface"], fg=C["accent"],
                     font=("Segoe UI Semibold", 14)).pack(side="left", padx=(0, 9))
            body = tk.Frame(row, bg=C["surface"])
            body.pack(side="left", fill="x", expand=True)
            tk.Label(body, text=f"{category}  ·  {detail}", bg=C["surface"],
                     fg=C["text"], font=("Segoe UI", 9), anchor="w").pack(fill="x")
            tk.Label(row, text=stamp, bg=C["surface"], fg=C["muted"],
                     font=("Segoe UI", 8)).pack(side="right")

    def refresh_dashboard(self):
        if not hasattr(self, "dashboard_stat_vars"):
            return
        try:
            contacts = km.list_contacts(self.username, self.client_dir)
            self.dashboard_stat_vars["contacts"].set(str(len(contacts)))
        except Exception:
            self.dashboard_stat_vars["contacts"].set("—")
        manager = self.controller.session_keys
        self.dashboard_stat_vars["keys"].set(str(len(manager)) if manager is not None else "0")
        self.dashboard_stat_vars["fingerprint"].set("Available" if self.session.fingerprint else "Unavailable")
        self.refresh_dashboard_activity()

    def _build_activity(self):
        page = self._new_page(
            "activity", "Security activity",
            "A session-local record of actions in this SecureChat window. Secrets and message contents are never recorded here."
        )
        card = self._card(page, padding=18)
        top = tk.Frame(card, bg=C["surface"])
        top.pack(fill="x", pady=(0, 12))
        self._label(top, "Recent events", size=14, bold=True).pack(side="left")
        ttk.Button(
            top, text="Refresh", style="Secondary.TButton",
            command=self.refresh_activity
        ).pack(side="right")
        self.activity_table = ttk.Treeview(
            card, columns=("time", "category", "detail"),
            show="headings", style="App.Treeview", height=14
        )
        for col, title, width in (
            ("time", "TIME", 90), ("category", "EVENT", 160),
            ("detail", "DETAIL", 520)
        ):
            self.activity_table.heading(col, text=title)
            self.activity_table.column(col, width=width, anchor="w")
        self.activity_table.pack(fill="both", expand=True)
        self.refresh_activity()

    def refresh_activity(self):
        if not hasattr(self, "activity_table"):
            return
        for item in self.activity_table.get_children():
            self.activity_table.delete(item)
        for stamp, category, detail in self.activity_events:
            self.activity_table.insert("", "end", values=(stamp, category, detail))

    # -----------------------------------------------------
    # Contacts
    # -----------------------------------------------------

    def _build_pages(self):
        self._build_dashboard()
        self._build_contacts()
        self._build_chat()
        self._build_keys()
        self._build_integrity()
        self._build_crypto()
        self._build_vault()
        self._build_activity()

    def _build_contacts(self):
        page = self._new_page(
            "contacts",
            "Trusted contacts",
            "Add people you trust and verify their public keys before starting secure conversations."
        )

        card = self._card(page, padding=22)
        self._label(card, "Add a trusted contact", size=14, bold=True).pack(anchor="w")
        self._label(
            card,
            "A public key identifies the contact. Ask them to share their PUBLIC key, then compare its fingerprint with them through a trusted channel.",
            muted=True
        ).pack(anchor="w", pady=(5, 16))

        self._label(card, "CONTACT USERNAME", muted=True, size=8, bold=True).pack(anchor="w")
        self.contact_name = tk.StringVar()
        self.contact_name_entry = self._entry(card, self.contact_name, width=38)
        self.contact_name_entry.pack(
            anchor="w", fill="x", ipady=3, pady=(5, 14)
        )

        self._label(card, "CONTACT PUBLIC KEY (PEM)", muted=True, size=8, bold=True).pack(anchor="w")
        key_wrap = tk.Frame(card, bg=C["surface"])
        key_wrap.pack(fill="x", pady=(5, 10))
        self.contact_public_key = tk.Text(
            key_wrap, height=7, wrap="word", undo=True,
            font=("Consolas", 9),
            bg=C["surface_alt"], fg=C["text"],
            relief="solid", bd=1, padx=10, pady=8,
            highlightthickness=1,
            highlightbackground=C["border"]
        )
        key_scroll = ttk.Scrollbar(
            key_wrap, orient="vertical", command=self.contact_public_key.yview
        )
        self.contact_public_key.configure(yscrollcommand=key_scroll.set)
        self.contact_public_key.pack(side="left", fill="both", expand=True)
        key_scroll.pack(side="right", fill="y")

        actions = tk.Frame(card, bg=C["surface"])
        actions.pack(fill="x", pady=(2, 0))
        ttk.Button(
            actions, text="Add trusted contact",
            style="Accent.TButton", command=self.add_contact
        ).pack(side="left")
        ttk.Button(
            actions, text="Clear fields",
            style="Secondary.TButton", command=self.clear_contact_fields
        ).pack(side="left", padx=8)

        self.contacts_status = self._status(card)

        self._label(card, "Your trusted identities", size=14, bold=True).pack(
            anchor="w", pady=(24, 10)
        )
        table_wrap = tk.Frame(card, bg=C["surface"])
        table_wrap.pack(fill="both", expand=True)

        self.contacts_list = ttk.Treeview(
            table_wrap,
            columns=("username", "fingerprint", "trust"),
            show="headings",
            style="App.Treeview",
            height=6
        )
        self.contacts_list.heading("username", text="CONTACT")
        self.contacts_list.heading("fingerprint", text="PUBLIC KEY FINGERPRINT")
        self.contacts_list.heading("trust", text="VERIFICATION")
        self.contacts_list.column("username", width=150, anchor="w")
        self.contacts_list.column("fingerprint", width=390, anchor="w")
        self.contacts_list.column("trust", width=160, anchor="w")
        self.contacts_list.pack(fill="both", expand=True)

        table_actions = tk.Frame(card, bg=C["surface"])
        table_actions.pack(fill="x", pady=(10, 0))
        ttk.Button(
            table_actions, text="Remove selected contact",
            style="Secondary.TButton", command=self.remove_contact
        ).pack(side="left")
        ttk.Button(
            table_actions, text="Refresh list",
            style="Secondary.TButton", command=self.refresh_contacts
        ).pack(side="left", padx=8)

        self.refresh_contacts()

    def clear_contact_fields(self):
        self.contact_name.set("")
        self.contact_public_key.delete("1.0", "end")
        self.contact_name_entry.focus_set()

    def refresh_contacts(self):
        if not hasattr(self, "contacts_list"):
            return
        for item in self.contacts_list.get_children():
            self.contacts_list.delete(item)
        try:
            contacts = km.list_contacts(self.username, self.client_dir)
            for name, record in sorted(contacts.items()):
                verified = (
                    "Verified in person"
                    if record.get("verified_in_person")
                    else "Fingerprint pinned"
                )
                self.contacts_list.insert(
                    "", "end",
                    values=(name, record["fingerprint"], verified)
                )
        except Exception as exc:
            self.contacts_status.configure(
                text=f"Could not load contacts: {exc}",
                fg=C["danger"]
            )

    def add_contact(self):
        """Add a trusted contact using the username and multiline PEM on this page."""
        name = self.contact_name.get().strip()
        pem = self.contact_public_key.get("1.0", "end-1c").strip()

        if not name:
            messagebox.showerror(
                "Username required", "Enter the contact's username.", parent=self
            )
            self.contact_name_entry.focus_set()
            return

        if name == self.username:
            messagebox.showerror(
                "Invalid contact", "You cannot add your own account as a contact.", parent=self
            )
            return

        if not pem:
            messagebox.showerror(
                "Public key required",
                "Paste the contact's complete RSA public key into the box.",
                parent=self
            )
            self.contact_public_key.focus_set()
            return

        if "-----BEGIN PUBLIC KEY-----" not in pem or "-----END PUBLIC KEY-----" not in pem:
            messagebox.showerror(
                "Invalid PEM format",
                "The key must include both lines:\n"
                "-----BEGIN PUBLIC KEY-----\n"
                "...\n"
                "-----END PUBLIC KEY-----",
                parent=self
            )
            self.contact_public_key.focus_set()
            return

        try:
            key = import_public(pem.encode("utf-8"))
            result = km.check_contact(
                self.username, name, key, self.client_dir
            )
            self.refresh_contacts()
            self.contacts_status.configure(
                text=f"{name} added. Fingerprint: {result['fingerprint']}",
                fg=C["success"]
            )
            self.clear_contact_fields()
            messagebox.showinfo(
                "Trusted contact added",
                f"{name}'s public key has been added.\n\n"
                f"Fingerprint:\n{result['fingerprint']}\n\n"
                "Compare this fingerprint with your contact through a trusted channel.",
                parent=self
            )
        except Exception as exc:
            self.contacts_status.configure(
                text=f"Could not add {name}: {exc}", fg=C["danger"]
            )
            messagebox.showerror(
                "Could not add contact", str(exc), parent=self
            )

    def remove_contact(self):
        selected = self.contacts_list.selection()
        if not selected:
            messagebox.showinfo(
                "Remove contact", "Select a contact first.", parent=self
            )
            return

        values = self.contacts_list.item(selected[0], "values")
        name = values[0]

        if not messagebox.askyesno(
            "Remove contact",
            f"Remove {name} from your trusted contacts?",
            parent=self
        ):
            return

        if km.remove_contact(self.username, name, self.client_dir):
            self.refresh_contacts()
            self.contacts_status.configure(
                text=f"{name} was removed.",
                fg=C["success"]
            )

    # -----------------------------------------------------
    # Chat
    # -----------------------------------------------------

    def _build_chat(self):
        page = self._new_page(
            "chat", "Messages",
            "Secure conversations with your trusted contacts."
        )
        card = self._card(page)

        self._label(card, "Conversation", size=13, bold=True).pack(anchor="w")
        row = tk.Frame(card, bg=C["surface"])
        row.pack(fill="x", pady=(12, 10))

        self.chat_recipient = tk.StringVar()
        self._label(row, "TO", muted=True, size=8, bold=True).pack(side="left")
        self._entry(row, self.chat_recipient, width=28).pack(
            side="left", padx=(12, 0), ipady=3
        )
        ttk.Button(
            row, text="Load conversation", style="Secondary.TButton",
            command=self.load_chat_history
        ).pack(side="left", padx=(10, 0))

        self._displayed_message_ids = set()
        self._chat_messages = {}
        self.reply_to_message = None

        # Scrollable conversation area. Each message gets its own bubble and
        # its own reply/reaction controls, rather than a shared toolbar.
        history_shell = tk.Frame(
            card, bg=C["surface_alt"], highlightthickness=1,
            highlightbackground=C["border"]
        )
        history_shell.pack(fill="both", expand=True, pady=(2, 9))
        self.chat_canvas = tk.Canvas(
            history_shell, bg=C["surface_alt"], highlightthickness=0,
            bd=0, yscrollincrement=24
        )
        chat_scrollbar = ttk.Scrollbar(
            history_shell, orient="vertical", command=self.chat_canvas.yview
        )
        self.chat_canvas.configure(yscrollcommand=chat_scrollbar.set)
        chat_scrollbar.pack(side="right", fill="y")
        self.chat_canvas.pack(side="left", fill="both", expand=True)
        self.chat_messages_frame = tk.Frame(self.chat_canvas, bg=C["surface_alt"])
        self._chat_canvas_window = self.chat_canvas.create_window(
            (0, 0), window=self.chat_messages_frame, anchor="nw"
        )
        self.chat_messages_frame.bind(
            "<Configure>",
            lambda event: self.chat_canvas.configure(
                scrollregion=self.chat_canvas.bbox("all")
            )
        )
        self.chat_canvas.bind(
            "<Configure>",
            lambda event: self.chat_canvas.itemconfigure(
                self._chat_canvas_window, width=event.width
            )
        )
        self.chat_canvas.bind(
            "<MouseWheel>",
            lambda event: self.chat_canvas.yview_scroll(
                int(-1 * (event.delta / 120)), "units"
            )
        )
        self._chat_empty_label = tk.Label(
            self.chat_messages_frame,
            text="Choose a contact and load the conversation to view messages.",
            bg=C["surface_alt"], fg=C["muted"],
            font=("Segoe UI", 10), pady=35
        )
        self._chat_empty_label.pack(fill="x")

        self.reply_preview = tk.Label(
            card, text="", bg=C["accent_light"], fg=C["text"],
            anchor="w", padx=10, pady=7, font=("Segoe UI", 9)
        )
        self.reply_preview.pack(fill="x", pady=(0, 7))
        self.reply_preview.pack_forget()

        compose = tk.Frame(card, bg=C["surface"])
        self.chat_compose = compose
        compose.pack(fill="x")
        self.chat_message = tk.StringVar()
        self.chat_message_entry = self._entry(compose, self.chat_message, width=60)
        self.chat_message_entry.pack(
            side="left", fill="x", expand=True, ipady=6
        )
        ttk.Button(
            compose, text="Send message",
            style="Accent.TButton", command=self.send_chat_message
        ).pack(side="left", padx=(10, 0))

        self.chat_status = self._status(
            card, "Messages are sent through the secure server connection."
        )
        self.after(300, self.poll_chat_messages)

    def _chat_message_text(self, item):
        return item.get("body") if "body" in item else item.get("text", "")

    def _render_chat_message(self, item, append=True):
        """Render one compact, individually actionable chat bubble."""
        message_id = item.get("message_id")
        if not message_id or message_id in self._displayed_message_ids:
            return
        self._displayed_message_ids.add(message_id)
        self._chat_messages[message_id] = dict(item)

        sender = item.get("sender") or item.get("from") or "Unknown"
        own_message = sender.casefold() == self.username.casefold()
        display_sender = "You" if own_message else sender
        bubble_bg = "#EAF5F1" if own_message else "#FFFFFF"
        bubble_edge = "#D4E8E0" if own_message else "#E2E8EE"
        accent = C["accent"] if own_message else "#526579"

        row = tk.Frame(self.chat_messages_frame, bg=C["surface_alt"])
        row.pack(fill="x", padx=20, pady=(8, 5))

        # Keep bubbles readable and compact instead of stretching them across
        # the entire conversation panel. Width adapts to the available space.
        available = max(520, self.chat_canvas.winfo_width() or 900)
        bubble_width = min(660, max(360, int(available * 0.70)))
        bubble = tk.Frame(
            row, bg=bubble_bg, padx=15, pady=11,
            highlightthickness=1, highlightbackground=bubble_edge,
            width=bubble_width
        )
        bubble.pack(anchor="e" if own_message else "w")
        # Let Tk calculate the bubble height from its children. Disabling
        # geometry propagation here caused the content to be clipped on
        # some Windows scaling/DPI configurations.
        bubble.pack_propagate(True)

        header = tk.Frame(bubble, bg=bubble_bg)
        header.pack(fill="x")
        tk.Label(
            header, text=display_sender, bg=bubble_bg, fg=accent,
            font=("Segoe UI Semibold", 9)
        ).pack(side="left")
        tk.Label(
            header, text=self._format_message_time(item.get("sent_at")),
            bg=bubble_bg, fg="#8492A0", font=("Segoe UI", 8)
        ).pack(side="right")
        is_deleted = bool(item.get("deleted_at"))
        if not is_deleted:
            verification = item.get("verification_status", "Unverified — legacy message")
            verify_color = (C["success"] if verification == "Verified" else
                            C["danger"] if verification.startswith("Verification failed") else
                            C["warning"])
            tk.Label(
                bubble, text=f"🔏  {verification}", bg=bubble_bg,
                fg=verify_color, font=("Segoe UI Semibold", 8), anchor="w"
            ).pack(fill="x", pady=(4, 0))
            encryption = item.get("encryption_status")
            if encryption:
                tk.Label(
                    bubble, text=f"🔒  {encryption}", bg=bubble_bg,
                    fg=(C["success"] if encryption == "End-to-end encrypted"
                        else C["warning"]),
                    font=("Segoe UI Semibold", 8), anchor="w"
                ).pack(fill="x")
        else:
            tk.Label(
                bubble, text="Message deleted", bg=bubble_bg,
                fg="#8492A0", font=("Segoe UI", 8, "italic"), anchor="w"
            ).pack(fill="x", pady=(4, 0))

        reply_to = item.get("reply_to")
        if reply_to:
            original = self._chat_messages.get(reply_to)
            original_sender = (
                original.get("sender") or original.get("from") or "message"
                if original else "an earlier message"
            )
            original_body = self._chat_message_text(original) if original else ""
            quote = tk.Frame(bubble, bg="#F0F4F6", padx=9, pady=6)
            quote.pack(fill="x", pady=(9, 2))
            tk.Frame(quote, bg=C["accent"], width=3).pack(side="left", fill="y", padx=(0, 8))
            quote_text = tk.Frame(quote, bg="#F0F4F6")
            quote_text.pack(side="left", fill="x", expand=True)
            tk.Label(
                quote_text, text=f"Replying to {original_sender}",
                bg="#F0F4F6", fg=C["accent"],
                font=("Segoe UI Semibold", 8), anchor="w"
            ).pack(fill="x")
            tk.Label(
                quote_text, text=original_body[:140] or "Original message",
                bg="#F0F4F6", fg="#657482", font=("Segoe UI", 8),
                anchor="w", justify="left", wraplength=bubble_width - 75
            ).pack(fill="x", pady=(2, 0))

        body_label = tk.Label(
            bubble, text=self._chat_message_text(item), bg=bubble_bg,
            fg=C["text"], justify="left", anchor="w", wraplength=bubble_width - 38,
            font=("Segoe UI", 10), padx=0, pady=9
        )
        body_label.pack(fill="x", anchor="w")

        # Deleted messages are immutable tombstones: no reply, reaction,
        # verification badge, or further delete actions are offered.
        if is_deleted:
            if append:
                self.chat_canvas.update_idletasks()
                self.chat_canvas.yview_moveto(1.0)
            return

        # Reactions are small count chips, visually separated from the message.
        reactions = item.get("reactions") or []
        reaction_counts = {}
        for reaction in reactions:
            emoji = reaction.get("emoji")
            if emoji:
                reaction_counts[emoji] = reaction_counts.get(emoji, 0) + 1
        if reaction_counts:
            chips = tk.Frame(bubble, bg=bubble_bg)
            chips.pack(fill="x", pady=(0, 5))
            for emoji, count in reaction_counts.items():
                tk.Label(
                    chips, text=f"{emoji}  {count}", bg="#FFFFFF", fg="#425466",
                    padx=8, pady=3, font=("Segoe UI", 8),
                    highlightthickness=1, highlightbackground="#DCE5E9"
                ).pack(side="left", padx=(0, 5))

        # Lightweight action toolbar: controls belong to this message only.
        actions = tk.Frame(bubble, bg=bubble_bg)
        actions.pack(fill="x", pady=(3, 0))
        tk.Frame(actions, bg=bubble_edge, height=1).pack(fill="x", pady=(0, 6))

        def action_button(parent, label, callback, *, primary=False, width=None):
            normal_bg = C["accent_light"] if primary else bubble_bg
            normal_fg = C["accent"] if primary else "#657482"
            button = tk.Button(
                parent, text=label, command=callback,
                bg=normal_bg, fg=normal_fg,
                activebackground="#DCECE6", activeforeground=C["accent"],
                relief="flat", bd=0, highlightthickness=0,
                padx=9 if width is None else 5, pady=4,
                font=("Segoe UI Semibold" if primary else "Segoe UI", 8),
                cursor="hand2"
            )
            button.pack(side="left", padx=(0, 4))
            button.bind("<Enter>", lambda _e, b=button: b.configure(bg="#DCECE6"))
            button.bind("<Leave>", lambda _e, b=button, bg=normal_bg: b.configure(bg=bg))
            return button

        action_button(
            actions, "↩  Reply",
            lambda mid=message_id: self.begin_message_reply(mid), primary=True
        )
        for emoji in ("👍", "❤️", "😂", "😮", "😢", "🙏"):
            action_button(
                actions, emoji,
                lambda mid=message_id, value=emoji: self.react_to_message(mid, value)
            )
        action_button(
            actions, "Remove reaction",
            lambda mid=message_id: self.react_to_message(mid, None)
        )
        action_button(
            actions, "Delete for me",
            lambda mid=message_id: self.delete_chat_message(mid, "me")
        )
        if own_message:
            action_button(
                actions, "Delete for everyone",
                lambda mid=message_id: self.delete_chat_message(mid, "everyone")
            )

        # Recalculate natural geometry after all children are packed. Keep
        # text wrapping responsive to the available conversation width.
        bubble.update_idletasks()
        body_label.configure(wraplength=max(240, bubble_width - 38))

        if append:
            self.chat_canvas.update_idletasks()
            self.chat_canvas.yview_moveto(1.0)

    def _redraw_chat_history(self, messages):
        for child in self.chat_messages_frame.winfo_children():
            child.destroy()
        self._displayed_message_ids.clear()
        self._chat_messages.clear()
        # Populate first so replies can always resolve their original message,
        # even when a history page is rendered in one pass.
        for item in messages:
            if item.get("message_id"):
                self._chat_messages[item["message_id"]] = dict(item)
        if not messages:
            self._chat_empty_label = tk.Label(
                self.chat_messages_frame, text="No messages in this conversation yet.",
                bg=C["surface_alt"], fg=C["muted"],
                font=("Segoe UI", 10), pady=35
            )
            self._chat_empty_label.pack(fill="x")
        else:
            for item in messages:
                self._render_chat_message(item, append=False)
        self.chat_canvas.update_idletasks()
        self.chat_canvas.configure(scrollregion=self.chat_canvas.bbox("all"))
        self.chat_canvas.yview_moveto(1.0)

    def begin_message_reply(self, message_id):
        original = self._chat_messages.get(message_id)
        if not original:
            return
        self.reply_to_message = message_id
        sender = original.get("sender") or original.get("from") or "Unknown"
        body = self._chat_message_text(original)
        self.reply_preview.configure(
            text=f"Replying to {sender}: {body[:120]}   ·   Click here to cancel"
        )
        self.reply_preview.pack(fill="x", pady=(0, 7), before=self.chat_compose)
        self.reply_preview.bind("<Button-1>", lambda event: self._clear_reply())
        self.chat_status.configure(text="Your next message will reply to this message.", fg=C["accent"])
        self.chat_message_entry.focus_set()

    def _clear_reply(self):
        self.reply_to_message = None
        if hasattr(self, "reply_preview"):
            self.reply_preview.pack_forget()

    def react_to_message(self, message_id, emoji):
        if not message_id:
            return
        try:
            self.controller.set_message_reaction(message_id, emoji)
            self.load_chat_history()
            self.chat_status.configure(
                text="Reaction updated." if emoji else "Your reaction was removed.",
                fg=C["success"]
            )
        except Exception as exc:
            self.chat_status.configure(
                text=f"Could not update reaction: {exc}", fg=C["danger"]
            )

    def poll_chat_messages(self):
        """Display pushed chat messages and asynchronous relay errors."""
        import queue
        try:
            transport = self.controller.auth_client.transport
            while True:
                try:
                    packet = transport.inbound.get_nowait()
                except queue.Empty:
                    break
                kind = packet.get("type") if isinstance(packet, dict) else None
                if kind == "CHAT":
                    message_id = packet.get("message_id")
                    if message_id in self._displayed_message_ids:
                        self.controller.acknowledge_message(message_id)
                        continue
                    packet["sender"] = packet.get("from")
                    packet["recipient"] = self.username
                    packet["body"] = packet.get("text", "")
                    packet["verification_status"] = self.controller.verify_message(packet)
                    packet = self.controller.open_message(packet)   # decrypt (E2E)
                    self._render_chat_message(packet)
                    if message_id:
                        self.controller.acknowledge_message(message_id)
                    self.chat_status.configure(
                        text=f"Message received from {packet.get('from', 'Unknown')}.",
                        fg=C["success"]
                    )
                elif kind in ("REACTION_UPDATE", "MESSAGE_DELETED"):
                    current_peer = self.chat_recipient.get().strip()
                    if current_peer:
                        # Reload from the authoritative server history so a
                        # delete-for-everyone tombstone appears immediately.
                        self.load_chat_history()
                    else:
                        self.chat_status.configure(
                            text=("A contact deleted a message. Load the conversation to view the update."
                                  if kind == "MESSAGE_DELETED" else
                                  "A contact updated a message reaction. Load the conversation to view it."),
                            fg=C["accent"]
                        )
                elif kind == "ERROR":
                    self.chat_status.configure(
                        text=f"Message not delivered: {packet.get('message', 'Server error')}",
                        fg=C["danger"]
                    )
        except Exception as exc:
            if hasattr(self, "chat_status"):
                self.chat_status.configure(
                    text=f"Message receive error: {exc}", fg=C["danger"]
                )
        finally:
            try:
                if self.winfo_exists():
                    self.after(300, self.poll_chat_messages)
            except tk.TclError:
                pass

    @staticmethod
    def _format_message_time(value):
        from datetime import datetime
        if not isinstance(value, str) or not value:
            return "Time unavailable"
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.astimezone().strftime("%Y-%m-%d %H:%M")
        except ValueError:
            return value

    def delete_chat_message(self, message_id, scope):
        label = "for everyone" if scope == "everyone" else "for you"
        if not messagebox.askyesno(
            "Delete message", f"Are you sure you want to delete this message {label}?"
        ):
            return
        try:
            self.controller.delete_message(message_id, scope)
            self.load_chat_history()
            self.chat_status.configure(
                text="Message deleted.", fg=C["success"]
            )
        except Exception as exc:
            self.chat_status.configure(
                text=f"Could not delete message: {exc}", fg=C["danger"]
            )

    def load_chat_history(self):
        recipient = self.chat_recipient.get().strip()
        if not recipient:
            self.chat_status.configure(
                text="Enter a contact username first.", fg=C["warning"]
            )
            return
        try:
            messages = self.controller.get_conversation_history(recipient)
            self._redraw_chat_history(messages)
            self.chat_status.configure(
                text=f"Loaded {len(messages)} message(s) with {recipient}.",
                fg=C["success"]
            )
        except Exception as exc:
            self.chat_status.configure(
                text=f"Could not load history: {exc}", fg=C["danger"]
            )

    def send_chat_message(self):
        recipient = self.chat_recipient.get().strip()
        message = self.chat_message.get().strip()
        if not recipient or not message:
            self.chat_status.configure(
                text="Enter a recipient and a message.", fg=C["warning"]
            )
            return
        try:
            result = self.controller.send_message(
                recipient, message, reply_to=self.reply_to_message
            )
            local_item = {
                "message_id": result.get("message_id"),
                "sender": self.username, "recipient": recipient,
                "body": message, "sent_at": result.get("sent_at"),
                "reply_to": self.reply_to_message, "reactions": [],
                "message_hash": result.get("message_hash"),
                "signature": result.get("signature"),
                "signature_algorithm": result.get("signature_algorithm"),
                "verification_status": result.get("verification_status", "Unverified"),
                "encryption_status": result.get("encryption_status", ""),
            }
            self._render_chat_message(local_item)
            self.chat_message.set("")
            self._clear_reply()
            self._record_activity("Message", f"Sent a message to {recipient}")
            self.chat_status.configure(
                text=f"Message queued for {recipient}.", fg=C["success"]
            )
        except Exception as exc:
            self.chat_status.configure(
                text=f"Message failed: {exc}", fg=C["danger"]
            )

    # -----------------------------------------------------
    # Key manager
    # -----------------------------------------------------

    def _build_keys(self):
        page = self._new_page(
            "keys", "Key manager",
            "Manage your public identity and monitor temporary conversation keys."
        )

        identity = self._card(page)
        header = tk.Frame(identity, bg=C["surface"])
        header.pack(fill="x")
        self._label(
            header, "Public identity", size=14, bold=True
        ).pack(side="left")
        tk.Label(
            header, text="RSA IDENTITY", bg=C["accent_light"],
            fg=C["accent"], font=("Segoe UI Semibold", 8),
            padx=9, pady=4
        ).pack(side="right")

        self._label(
            identity, "Your SHA-256 public-key fingerprint",
            muted=True
        ).pack(anchor="w", pady=(16, 6))
        self.fingerprint_var = tk.StringVar(value=self.session.fingerprint)
        self._entry(identity, self.fingerprint_var, width=75).pack(
            fill="x", ipady=5
        )

        identity_actions = tk.Frame(identity, bg=C["surface"])
        identity_actions.pack(fill="x", pady=(10, 14))
        ttk.Button(
            identity_actions, text="Copy fingerprint",
            style="Secondary.TButton",
            command=lambda: self._copy(self.session.fingerprint)
        ).pack(side="left")
        ttk.Button(
            identity_actions, text="Copy public key",
            style="Accent.TButton", command=self.copy_own_public_key
        ).pack(side="left", padx=8)
        ttk.Button(
            identity_actions, text="Save public key",
            style="Secondary.TButton", command=self.save_own_public_key
        ).pack(side="left")
        ttk.Button(
            identity_actions, text="Import contact key",
            style="Secondary.TButton", command=self.import_contact_public_key
        ).pack(side="left", padx=(8, 0))

        self._label(identity, "Public key (PEM)", muted=True).pack(
            anchor="w", pady=(2, 6)
        )
        self.own_public_key_box = tk.Text(
            identity, height=5, wrap="word",
            bg=C["surface_alt"], fg=C["text"], relief="flat", bd=0,
            font=("Consolas", 9), padx=10, pady=8, state="disabled",
            highlightthickness=1, highlightbackground=C["border"]
        )
        self.own_public_key_box.pack(fill="x")
        self.refresh_own_public_key()

        sessions = self._card(page)
        session_header = tk.Frame(sessions, bg=C["surface"])
        session_header.pack(fill="x")
        self._label(
            session_header, "Active conversation keys",
            size=14, bold=True
        ).pack(side="left")
        tk.Label(
            session_header, text="SESSION ONLY",
            bg="#EEF2F6", fg=C["muted"],
            font=("Segoe UI Semibold", 8), padx=9, pady=4
        ).pack(side="right")
        self._label(
            sessions,
            "Temporary keys are held in memory and destroyed when you log out.",
            muted=True
        ).pack(anchor="w", pady=(5, 12))

        columns = ("contact", "version", "messages")
        self.key_table = ttk.Treeview(
            sessions, columns=columns, show="headings", height=5
        )
        self.key_table.heading("contact", text="CONTACT")
        self.key_table.heading("version", text="KEY VERSION")
        self.key_table.heading("messages", text="MESSAGES USED")
        self.key_table.column("contact", width=220, anchor="w")
        self.key_table.column("version", width=130, anchor="center")
        self.key_table.column("messages", width=150, anchor="center")
        self.key_table.pack(fill="x")
        self.key_info = self.key_table
        self.refresh_key_info()

    def _own_public_key_path(self):
        return os.path.join(
            self.client_dir, self.username, "public_key.pem"
        )

    def _read_own_public_key(self):
        path = self._own_public_key_path()
        with open(path, "rb") as key_file:
            return key_file.read().decode("ascii").strip() + "\n"

    def refresh_own_public_key(self):
        if not hasattr(self, "own_public_key_box"):
            return
        self.own_public_key_box.configure(state="normal")
        self.own_public_key_box.delete("1.0", "end")
        try:
            pem = self._read_own_public_key()
            self.own_public_key_box.insert("1.0", pem)
        except (OSError, UnicodeError) as exc:
            self.own_public_key_box.insert(
                "1.0", f"Could not load your public key: {exc}"
            )
        self.own_public_key_box.configure(state="disabled")

    def copy_own_public_key(self):
        try:
            self._copy(self._read_own_public_key())
            messagebox.showinfo(
                "Public key copied",
                "Your RSA public key was copied. You can share it with a contact.",
                parent=self
            )
        except (OSError, UnicodeError) as exc:
            messagebox.showerror("Public key unavailable", str(exc), parent=self)

    def save_own_public_key(self):
        try:
            pem = self._read_own_public_key()
        except (OSError, UnicodeError) as exc:
            messagebox.showerror("Public key unavailable", str(exc), parent=self)
            return
        destination = filedialog.asksaveasfilename(
            parent=self,
            title="Save RSA public key",
            defaultextension=".pem",
            initialfile=f"{self.username}_public_key.pem",
            filetypes=[("PEM public key", "*.pem"), ("All files", "*.*")]
        )
        if not destination:
            return
        try:
            with open(destination, "w", encoding="ascii", newline="\n") as key_file:
                key_file.write(pem)
            messagebox.showinfo(
                "Public key saved", f"Public key saved to:\n{destination}",
                parent=self
            )
        except OSError as exc:
            messagebox.showerror("Could not save public key", str(exc), parent=self)

    def import_contact_public_key(self):
        """Import a contact's PEM public key and pin its fingerprint as trusted."""
        contact_name = simpledialog.askstring(
            "Import contact public key",
            "Enter the contact's SecureChat username:",
            parent=self
        )
        if contact_name is None:
            return
        contact_name = contact_name.strip()

        if not contact_name:
            messagebox.showerror(
                "Username required",
                "Enter the username associated with this public key.",
                parent=self
            )
            return
        if contact_name.casefold() == self.username.casefold():
            messagebox.showerror(
                "Invalid contact",
                "You cannot import your own public key as a contact.",
                parent=self
            )
            return

        source_path = filedialog.askopenfilename(
            parent=self,
            title=f"Select {contact_name}'s public key",
            filetypes=[
                ("PEM public key", "*.pem"),
                ("Public key files", "*.pub"),
                ("All files", "*.*")
            ]
        )
        if not source_path:
            return

        try:
            with open(source_path, "rb") as key_file:
                pem = key_file.read()

            # import_public validates that this is a supported RSA public key,
            # and rejects private keys and malformed PEM content.
            public_key = import_public(pem)
            result = km.check_contact(
                self.username, contact_name, public_key, self.client_dir
            )

            fingerprint_value = result.get("fingerprint", "Unavailable")
            if hasattr(self, "contacts_list"):
                self.refresh_contacts()
            if hasattr(self, "contacts_status"):
                self.contacts_status.configure(
                    text=f"{contact_name} imported. Fingerprint: {fingerprint_value}",
                    fg=C["success"]
                )

            self._record_activity("Key manager", f"Imported public key for {contact_name}")
            messagebox.showinfo(
                "Public key imported",
                f"{contact_name}'s public key was added to Trusted Contacts.\n\n"
                f"SHA-256 fingerprint:\n{fingerprint_value}\n\n"
                "Verify this fingerprint with the contact through a separate "
                "trusted channel before relying on this identity.",
                parent=self
            )
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            messagebox.showerror(
                "Could not import public key",
                f"The selected file could not be imported.\n\n{exc}",
                parent=self
            )
        except Exception as exc:
            messagebox.showerror(
                "Could not add trusted contact",
                str(exc),
                parent=self
            )

    def refresh_key_info(self):
        if not hasattr(self, "key_table"):
            return
        for item in self.key_table.get_children():
            self.key_table.delete(item)
        manager = self.controller.session_keys
        if manager is None or len(manager) == 0:
            self.key_table.insert(
                "", "end", values=("No active conversation keys", "—", "—")
            )
            return
        for partner in manager.partners():
            info = manager.get_key_info(partner)
            self.key_table.insert(
                "", "end",
                values=(partner, info.get("version", "—"),
                        info.get("messages", 0))
            )

    # -----------------------------------------------------
    # Integrity checker
    # -----------------------------------------------------

    # -----------------------------------------------------
    # Encrypt / Decrypt tool (AES-128-EAX)
    # -----------------------------------------------------

    def _build_crypto(self):
        page = self._new_page(
            "crypto",
            "Encrypt / Decrypt",
            "Encrypt text with AES-128-EAX, inspect the nonce, ciphertext "
            "and tag, then decrypt it or see tampering being detected."
        )
        card = self._card(page, padding=18)

        key_row = tk.Frame(card, bg=C["surface"])
        key_row.pack(fill="x")
        self._label(key_row, "Key (32 hex characters, 128-bit)",
                    bold=True).pack(anchor="w")
        key_line = tk.Frame(key_row, bg=C["surface"])
        key_line.pack(fill="x", pady=(6, 0))
        self.crypto_key = tk.StringVar()
        self.crypto_key_show = tk.BooleanVar(value=False)
        self.crypto_key_entry = self._entry(
            key_line, self.crypto_key, width=48, show="•"
        )
        self.crypto_key_entry.pack(side="left", fill="x", expand=True, ipady=3)
        ttk.Checkbutton(
            key_line, text="Show", variable=self.crypto_key_show,
            command=self._toggle_crypto_key
        ).pack(side="left", padx=(8, 0))
        ttk.Button(
            key_line, text="Generate key", style="Secondary.TButton",
            command=self.crypto_generate_key
        ).pack(side="left", padx=(8, 0))

        aad_row = tk.Frame(card, bg=C["surface"])
        aad_row.pack(fill="x", pady=(10, 0))
        self._label(aad_row, "Associated data (optional, authenticated "
                    "but not encrypted)", muted=True).pack(side="left")
        self.crypto_aad = tk.StringVar()
        self._entry(aad_row, self.crypto_aad, width=30).pack(
            side="left", fill="x", expand=True, padx=(10, 0), ipady=2)

        self._label(card, "Message", bold=True).pack(anchor="w", pady=(10, 4))
        self.crypto_message = self._crypto_text(card, height=3)

        actions = tk.Frame(card, bg=C["surface"])
        actions.pack(fill="x", pady=(10, 0))
        ttk.Button(actions, text="Encrypt", style="Accent.TButton",
                   command=self.crypto_encrypt).pack(side="left")
        ttk.Button(actions, text="Decrypt", style="Accent.TButton",
                   command=self.crypto_decrypt).pack(side="left", padx=8)
        ttk.Button(actions, text="Tamper (flip one bit)",
                   style="Secondary.TButton",
                   command=self.crypto_tamper).pack(side="left")
        ttk.Button(actions, text="Clear", style="Secondary.TButton",
                   command=self.crypto_clear).pack(side="left", padx=8)

        fields = tk.Frame(card, bg=C["surface"])
        fields.pack(fill="x", pady=(12, 0))
        fields.columnconfigure(1, weight=1)
        fields.columnconfigure(3, weight=1)
        self.crypto_nonce = tk.StringVar()
        self.crypto_tag = tk.StringVar()
        for column, (label, var) in enumerate((
            ("Nonce (Base64)", self.crypto_nonce),
            ("Tag (Base64)", self.crypto_tag),
        )):
            self._label(fields, label, muted=True).grid(
                row=0, column=column * 2, sticky="w",
                padx=(0 if column == 0 else 14, 8))
            self._entry(fields, var, width=26).grid(
                row=0, column=column * 2 + 1, sticky="ew", ipady=2)

        self._label(card, "Ciphertext (Base64)", muted=True).pack(
            anchor="w", pady=(10, 4))
        self.crypto_ciphertext = self._crypto_text(card, height=2)

        self.crypto_status = self._status(
            card, "Generate or enter a key, type a message, then press Encrypt."
        )

    def _crypto_text(self, parent, height):
        box = tk.Text(
            parent, height=height, wrap="char",
            bg=C["surface_alt"], fg=C["text"],
            relief="flat", bd=0,
            font=("Segoe UI", 10),
            padx=10, pady=8,
            highlightthickness=1,
            highlightbackground=C["border"]
        )
        box.pack(fill="x")
        return box

    def _set_text(self, box, value):
        box.delete("1.0", "end")
        box.insert("1.0", value)

    def _crypto_fail(self, error):
        self.crypto_status.configure(text=str(error), fg=C["danger"])

    def _toggle_crypto_key(self):
        self.crypto_key_entry.configure(
            show="" if self.crypto_key_show.get() else "•"
        )

    def crypto_generate_key(self):
        self.crypto_key.set(new_key_hex())
        self.crypto_status.configure(
            text="New random 128-bit key generated.", fg=C["success"]
        )
        self._record_activity("Encryption", "Generated an AES-128 key")

    def crypto_encrypt(self):
        try:
            packet = encrypt_text(
                self.crypto_key.get(),
                self.crypto_message.get("1.0", "end-1c"),
                self.crypto_aad.get(),
            )
        except CryptoToolError as error:
            self._crypto_fail(error)
            return
        self.crypto_nonce.set(packet["nonce"])
        self.crypto_tag.set(packet["tag"])
        self._set_text(self.crypto_ciphertext, packet["ciphertext"])
        self.crypto_status.configure(
            text="Encrypted with AES-128-EAX and a fresh random nonce. "
                 "Press Decrypt to check the tag and recover the message.",
            fg=C["success"]
        )
        self._record_activity("Encryption", "Encrypted text with AES-128-EAX")

    def crypto_decrypt(self):
        try:
            message = decrypt_text(
                self.crypto_key.get(),
                self.crypto_nonce.get(),
                self.crypto_ciphertext.get("1.0", "end-1c"),
                self.crypto_tag.get(),
                self.crypto_aad.get(),
            )
        except CryptoToolError as error:
            self._crypto_fail(error)
            self._record_activity("Encryption", "Decryption rejected")
            return
        self._set_text(self.crypto_message, message)
        self.crypto_status.configure(
            text="Tag verified. The message is authentic and was decrypted "
                 "into the Message box.",
            fg=C["success"]
        )
        self._record_activity("Encryption", "Decrypted and verified text")

    def crypto_tamper(self):
        try:
            tampered = flip_bit(self.crypto_ciphertext.get("1.0", "end-1c"))
        except CryptoToolError as error:
            self._crypto_fail(error)
            return
        self._set_text(self.crypto_ciphertext, tampered)
        self.crypto_status.configure(
            text="One bit of the ciphertext was flipped. Press Decrypt: "
                 "the tag check should now fail.",
            fg=C["warning"]
        )

    def crypto_clear(self):
        for var in (self.crypto_key, self.crypto_aad,
                    self.crypto_nonce, self.crypto_tag):
            var.set("")
        self._set_text(self.crypto_message, "")
        self._set_text(self.crypto_ciphertext, "")
        self.crypto_status.configure(
            text="Cleared. The key is no longer shown on this page.",
            fg=C["muted"]
        )

    def _build_integrity(self):
        page = self._new_page(
            "integrity",
            "Integrity checker",
            "Calculate SHA-256 digests and verify that data has not changed."
        )
        card = self._card(page)

        self._label(card, "Message or text content", size=13, bold=True).pack(
            anchor="w"
        )
        self.hash_text = tk.Text(
            card, height=7, wrap="word",
            bg=C["surface_alt"], fg=C["text"],
            relief="flat", bd=0,
            font=("Segoe UI", 10),
            padx=12, pady=12,
            highlightthickness=1,
            highlightbackground=C["border"]
        )
        self.hash_text.pack(fill="x", pady=(10, 14))

        actions = tk.Frame(card, bg=C["surface"])
        actions.pack(fill="x")

        ttk.Button(
            actions, text="Hash message",
            style="Accent.TButton", command=self.hash_message
        ).pack(side="left")
        ttk.Button(
            actions, text="Hash file",
            style="Secondary.TButton", command=self.hash_file
        ).pack(side="left", padx=8)
        ttk.Button(
            actions, text="Verify file",
            style="Secondary.TButton", command=self.verify_file
        ).pack(side="left")

        self._label(
            card, "Expected SHA-256 digest",
            muted=True
        ).pack(anchor="w", pady=(22, 6))

        self.expected_digest = tk.StringVar()
        self._entry(card, self.expected_digest, width=75).pack(
            fill="x", ipady=4
        )

        ttk.Button(
            card, text="Verify message",
            style="Accent.TButton", command=self.verify_message
        ).pack(anchor="e", pady=(12, 0))

        self.integrity_status = self._status(
            card, "Ready to calculate or verify a digest."
        )

    def hash_message(self):
        digest = sha256_hex(self.hash_text.get("1.0", "end-1c"))
        self.expected_digest.set(digest)
        self.integrity_status.configure(
            text=f"SHA-256 digest calculated: {digest}",
            fg=C["success"]
        )

    def hash_file(self):
        path = filedialog.askopenfilename(parent=self)
        if not path:
            return

        digest = sha256_file(path)
        self.expected_digest.set(digest)
        self.integrity_status.configure(
            text=f"{os.path.basename(path)} — SHA-256: {digest}",
            fg=C["success"]
        )

    def verify_message(self):
        valid = verify_digest(
            self.hash_text.get("1.0", "end-1c"),
            self.expected_digest.get()
        )
        self.integrity_status.configure(
            text=(
                "Integrity verified. The digest matches."
                if valid else
                "Integrity check failed. The digest does not match."
            ),
            fg=C["success"] if valid else C["danger"]
        )

    def verify_file(self):
        path = filedialog.askopenfilename(parent=self)
        if not path:
            return

        valid = verify_file_digest(path, self.expected_digest.get())
        self.integrity_status.configure(
            text=(
                f"{os.path.basename(path)} — integrity verified."
                if valid else
                f"{os.path.basename(path)} — integrity check failed."
            ),
            fg=C["success"] if valid else C["danger"]
        )

    # -----------------------------------------------------
    # File vault
    # -----------------------------------------------------

    def _build_vault(self):
        page = self._new_page(
            "vault", "File vault",
            "Protect local files with password-derived authenticated encryption."
        )
        card = self._card(page)
        self._label(card, "File protection", size=13, bold=True).pack(anchor="w")
        self._label(
            card,
            "Encrypt a file into a protected .scvault container, or restore a file from an existing vault.",
            muted=True
        ).pack(anchor="w", pady=(5, 18))

        actions = tk.Frame(card, bg=C["surface"])
        actions.pack(anchor="w")
        ttk.Button(
            actions, text="Encrypt a file",
            style="Accent.TButton", command=self.vault_encrypt
        ).pack(side="left")
        ttk.Button(
            actions, text="Decrypt a vault",
            style="Secondary.TButton", command=self.vault_decrypt
        ).pack(side="left", padx=10)

        tk.Frame(card, bg=C["border"], height=1).pack(
            fill="x", pady=20
        )
        self._label(card, "Decryption preview", size=12, bold=True).pack(
            anchor="w"
        )
        self.vault_selected_label = tk.Label(
            card, text="No encrypted file selected.",
            bg=C["surface_alt"], fg=C["muted"],
            anchor="w", justify="left", padx=12, pady=10,
            font=("Segoe UI", 9), wraplength=700
        )
        self.vault_selected_label.pack(fill="x", pady=(8, 8))
        self.vault_result_label = tk.Label(
            card, text="The restored file will appear here after password verification.",
            bg=C["surface_alt"], fg=C["muted"],
            anchor="w", justify="left", padx=12, pady=10,
            font=("Segoe UI", 9), wraplength=700
        )
        self.vault_result_label.pack(fill="x")

        self._label(
            card, "How vault protection works", size=12, bold=True
        ).pack(anchor="w", pady=(20, 0))
        self._label(
            card,
            "1. Select an encrypted .scvault file.\\n"
            "2. Review its name and size before entering the password.\\n"
            "3. The password is verified before a restored file is written.\\n"
            "4. After success, the restored file location is displayed.",
            muted=True
        ).pack(anchor="w", pady=(8, 0))
        self.vault_status = self._status(card, "Vault is ready.")

    def vault_encrypt(self):
        source = filedialog.askopenfilename(parent=self)
        if not source:
            return

        target = filedialog.asksaveasfilename(
            parent=self,
            defaultextension=".scvault",
            initialfile=os.path.basename(source) + ".scvault"
        )
        if not target:
            return

        password = simpledialog.askstring(
            "Vault password",
            "Choose a strong password for this vault:",
            show="•", parent=self
        )
        if not password:
            return

        try:
            encrypt_file(source, target, password)
            self._record_activity(
                "File Vault", f"Encrypted file: {os.path.basename(source)}"
            )
            self.vault_selected_label.configure(
                text=(
                    f"ENCRYPTED FILE CREATED\\n"
                    f"Name: {os.path.basename(target)}\\n"
                    f"Location: {target}\\n"
                    f"Size: {os.path.getsize(target):,} bytes"
                ),
                fg=C["success"]
            )
            self.vault_result_label.configure(
                text="This file is now protected. Use Decrypt a vault to restore it.",
                fg=C["muted"]
            )
            self.vault_status.configure(
                text=f"File encrypted successfully: {target}",
                fg=C["success"]
            )
            messagebox.showinfo(
                "Encryption complete",
                "Your file has been encrypted successfully.",
                parent=self
            )
        except Exception as exc:
            messagebox.showerror(
                "Vault encryption failed", str(exc), parent=self
            )

    def vault_decrypt(self):
        source = filedialog.askopenfilename(
            parent=self,
            title="Select encrypted vault",
            filetypes=[("Secure vault", "*.scvault"), ("All files", "*.*")]
        )
        if not source:
            return

        try:
            size = os.path.getsize(source)
            self.vault_selected_label.configure(
                text=(
                    f"ENCRYPTED FILE SELECTED\\n"
                    f"Name: {os.path.basename(source)}\\n"
                    f"Location: {source}\\n"
                    f"Size: {size:,} bytes\\n"
                    "Contents remain encrypted until the password is verified."
                ),
                fg=C["text"]
            )
            self.vault_result_label.configure(
                text="Waiting for password verification. No restored file has been created.",
                fg=C["muted"]
            )
            self.vault_status.configure(
                text="Encrypted file selected. Enter its password to continue.",
                fg=C["accent"]
            )
        except OSError as exc:
            self.vault_status.configure(
                text=f"Could not read selected vault: {exc}", fg=C["danger"]
            )
            return

        password = simpledialog.askstring(
            "Vault password",
            "Enter the password used to encrypt this vault:",
            show="•", parent=self
        )
        if not password:
            self.vault_status.configure(
                text="Decryption cancelled. The encrypted file was not changed.",
                fg=C["warning"]
            )
            return

        target = filedialog.asksaveasfilename(
            parent=self,
            title="Save restored file",
            initialfile=os.path.basename(source).removesuffix(".scvault"),
            filetypes=[("All files", "*.*")]
        )
        if not target:
            self.vault_status.configure(
                text="Decryption cancelled. No restored file was created.",
                fg=C["warning"]
            )
            return

        try:
            decrypt_file(source, target, password)
            self._record_activity(
                "File Vault", f"Decrypted file: {os.path.basename(source)}"
            )
            restored_size = os.path.getsize(target)
            self.vault_result_label.configure(
                text=(
                    f"DECRYPTION SUCCESSFUL\\n"
                    f"Restored file: {os.path.basename(target)}\\n"
                    f"Location: {target}\\n"
                    f"Size: {restored_size:,} bytes"
                ),
                fg=C["success"]
            )
            self.vault_status.configure(
                text="Password verified. The original file has been restored.",
                fg=C["success"]
            )
            messagebox.showinfo(
                "Decryption complete",
                f"Your original file has been restored to:\\n{target}",
                parent=self
            )
        except Exception as exc:
            self.vault_result_label.configure(
                text=(
                    "DECRYPTION FAILED\\n"
                    "The password is incorrect or the encrypted file has been modified. "
                    "No valid restored file was produced."
                ),
                fg=C["danger"]
            )
            self.vault_status.configure(
                text=f"Vault decryption failed: {exc}", fg=C["danger"]
            )
            messagebox.showerror(
                "Vault decryption failed",
                "Incorrect password or modified vault file.\\n"
                "The encrypted file remains unchanged.",
                parent=self
            )

    # -----------------------------------------------------
    # Shared actions
    # -----------------------------------------------------

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()

    def logout(self):
        """Close the local session and return to the login screen."""
        if not messagebox.askyesno(
            "Sign out", "Are you sure you want to log out?", parent=self
        ):
            return

        error = None
        try:
            self.controller.logout()
        except Exception as exc:
            error = exc
        finally:
            # Switch screens immediately; do not wait for the session poller.
            if callable(self.on_logout):
                self.on_logout()

        if error is not None:
            messagebox.showwarning(
                "Signed out with a server warning",
                "Your local session was closed, but the server logout reported: "
                f"{error}",
                parent=self.winfo_toplevel(),
            )
