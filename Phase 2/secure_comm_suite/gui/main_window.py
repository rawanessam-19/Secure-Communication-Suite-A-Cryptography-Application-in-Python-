
"""SecureChat — Professional light desktop workspace."""

import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

import key_manager as km
from crypto.hashing import (
    sha256_hex, sha256_file, verify_digest, verify_file_digest
)
from crypto.public_key import import_public
from file_vault import encrypt_file, decrypt_file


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
    def __init__(self, master, controller):
        super().__init__(master)
        self.controller = controller
        self.session = controller.require_session()
        self.client_dir = controller.auth_client.client_dir
        self.username = self.session.username

        self.configure(style="App.TFrame")
        self.pack(fill="both", expand=True)

        self.pages = {}
        self.nav_buttons = {}
        self.active_page = None

        self._configure_styles()
        self._build_shell()
        self._build_pages()
        self.show_page("contacts")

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
            ("contacts", "◈", "Trusted contacts"),
            ("chat", "▤", "Messages"),
            ("keys", "⌑", "Key manager"),
            ("integrity", "✓", "Integrity checker"),
            ("vault", "▣", "File vault"),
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
            "contacts": "Trusted contacts",
            "chat": "Messages",
            "keys": "Key manager",
            "integrity": "Integrity checker",
            "vault": "File vault",
        }
        self.breadcrumb.configure(
            text=f"Workspace  /  {labels[page_id]}"
        )

        if page_id == "contacts":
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
    # Contacts
    # -----------------------------------------------------

    def _build_pages(self):
        self._build_contacts()
        self._build_chat()
        self._build_keys()
        self._build_integrity()
        self._build_vault()

    def _build_contacts(self):
        page = self._new_page(
            "contacts",
            "Trusted contacts",
            "Manage identities whose public keys you have verified."
        )

        card = self._card(page)
        self._label(card, "Add a trusted identity", size=13, bold=True).pack(anchor="w")
        self._label(
            card,
            "Import a contact's RSA public key. Verify the fingerprint with them through a trusted channel.",
            muted=True
        ).pack(anchor="w", pady=(5, 16))

        row = tk.Frame(card, bg=C["surface"])
        row.pack(fill="x")

        self.contact_name = tk.StringVar()
        self._label(row, "USERNAME", muted=True, size=8, bold=True).pack(anchor="w")
        self._entry(row, self.contact_name, width=32).pack(
            side="left", ipady=3, pady=(5, 0)
        )
        ttk.Button(
            row, text="Import public key",
            style="Accent.TButton", command=self.add_contact
        ).pack(side="left", padx=10, pady=(5, 0))

        self._label(card, "Your trusted identities", size=13, bold=True).pack(
            anchor="w", pady=(25, 10)
        )

        table_wrap = tk.Frame(card, bg=C["surface"])
        table_wrap.pack(fill="both", expand=True)

        self.contacts_list = ttk.Treeview(
            table_wrap,
            columns=("username", "fingerprint", "trust"),
            show="headings",
            style="App.Treeview",
            height=7
        )
        self.contacts_list.heading("username", text="CONTACT")
        self.contacts_list.heading("fingerprint", text="PUBLIC KEY FINGERPRINT")
        self.contacts_list.heading("trust", text="VERIFICATION")
        self.contacts_list.column("username", width=150)
        self.contacts_list.column("fingerprint", width=390)
        self.contacts_list.column("trust", width=150)
        self.contacts_list.pack(fill="both", expand=True)

        actions = tk.Frame(card, bg=C["surface"])
        actions.pack(fill="x", pady=(12, 0))
        ttk.Button(
            actions, text="Remove selected",
            style="Secondary.TButton", command=self.remove_contact
        ).pack(side="left")

        self.contacts_status = self._status(card)
        self.refresh_contacts()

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
        name = self.contact_name.get().strip()
        if not name:
            messagebox.showerror(
                "Contact", "Enter a contact username.", parent=self
            )
            return

        pem = simpledialog.askstring(
            "Import public key",
            f"Paste {name}'s RSA public key (PEM):",
            parent=self
        )
        if not pem:
            return

        try:
            key = import_public(pem.encode("utf-8"))
            result = km.check_contact(
                self.username, name, key, self.client_dir
            )
            self.contacts_status.configure(
                text=f"{name}: {result['status']} — {result['fingerprint']}",
                fg=C["success"]
            )
            self.contact_name.set("")
            self.refresh_contacts()
        except Exception as exc:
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
            "chat",
            "Messages",
            "Secure conversations with your trusted contacts."
        )
        card = self._card(page)

        self._label(card, "New message", size=13, bold=True).pack(anchor="w")
        row = tk.Frame(card, bg=C["surface"])
        row.pack(fill="x", pady=(14, 10))

        self.chat_recipient = tk.StringVar()
        self._label(row, "TO", muted=True, size=8, bold=True).pack(side="left")
        self._entry(row, self.chat_recipient, width=28).pack(
            side="left", padx=(12, 0), ipady=3
        )
        ttk.Button(
            row, text="Load history", style="Secondary.TButton",
            command=self.load_chat_history
        ).pack(side="left", padx=(10, 0))

        self._displayed_message_ids = set()

        self.chat_history = tk.Text(
            card, height=13, wrap="word",
            bg=C["surface_alt"], fg=C["text"],
            relief="flat", bd=0,
            font=("Segoe UI", 10),
            padx=14, pady=14,
            state="disabled",
            highlightthickness=1,
            highlightbackground=C["border"]
        )
        self.chat_history.pack(fill="both", expand=True, pady=(5, 12))

        compose = tk.Frame(card, bg=C["surface"])
        compose.pack(fill="x")

        self.chat_message = tk.StringVar()
        self._entry(compose, self.chat_message, width=60).pack(
            side="left", fill="x", expand=True, ipady=5
        )
        ttk.Button(
            compose, text="Send message",
            style="Accent.TButton", command=self.send_chat_message
        ).pack(side="left", padx=(10, 0))

        self.chat_status = self._status(
            card,
            "Messages are sent through the secure server connection."
        )
        self.after(300, self.poll_chat_messages)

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
                    sender = packet.get("from", "Unknown")
                    body = packet.get("text", "")
                    sent_at = self._format_message_time(packet.get("sent_at"))
                    message_id = packet.get("message_id")
                    if message_id and message_id in self._displayed_message_ids:
                        self.controller.acknowledge_message(message_id)
                        continue
                    if message_id:
                        self._displayed_message_ids.add(message_id)
                    self.chat_history.configure(state="normal")
                    self.chat_history.insert(
                        "end", f"{sender}  ·  {body}\n{sent_at}\n\n"
                    )
                    self.chat_history.configure(state="disabled")
                    self.chat_history.see("end")
                    if message_id:
                        self.controller.acknowledge_message(message_id)
                    self.chat_status.configure(
                        text=f"Message received from {sender}.",
                        fg=C["success"]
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
            return parsed.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            return value

    def load_chat_history(self):
        recipient = self.chat_recipient.get().strip()
        if not recipient:
            self.chat_status.configure(
                text="Enter a contact username first.", fg=C["warning"]
            )
            return
        try:
            messages = self.controller.get_conversation_history(recipient)
            self.chat_history.configure(state="normal")
            self.chat_history.delete("1.0", "end")
            self._displayed_message_ids.clear()
            for item in messages:
                if item.get("message_id"):
                    self._displayed_message_ids.add(item["message_id"])
                sender = item.get("sender", "Unknown")
                body = item.get("body", "")
                sent_at = self._format_message_time(item.get("sent_at"))
                label = "You" if sender.casefold() == self.username.casefold() else sender
                self.chat_history.insert(
                    "end", f"{label}  ·  {body}\n{sent_at}\n\n"
                )
            self.chat_history.configure(state="disabled")
            self.chat_history.see("end")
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
                text="Enter a recipient and a message.",
                fg=C["warning"]
            )
            return

        try:
            result = self.controller.send_message(recipient, message)
            sent_at = self._format_message_time(result.get("sent_at"))
            self.chat_history.configure(state="normal")
            self.chat_history.insert(
                "end", f"You  ·  {message}\n{sent_at}\n\n"
            )
            self.chat_history.configure(state="disabled")
            self.chat_history.see("end")
            self.chat_message.set("")
            self.chat_status.configure(
                text=f"Message queued for {recipient}.",
                fg=C["success"]
            )
        except Exception as exc:
            self.chat_status.configure(
                text=f"Message failed: {exc}",
                fg=C["danger"]
            )

    # -----------------------------------------------------
    # Key manager
    # -----------------------------------------------------

    def _build_keys(self):
        page = self._new_page(
            "keys",
            "Key manager",
            "Your cryptographic identity and active conversation keys."
        )
        card = self._card(page)

        self._label(card, "Your cryptographic identity", size=13, bold=True).pack(
            anchor="w"
        )
        self._label(
            card,
            "Public-key fingerprint",
            muted=True
        ).pack(anchor="w", pady=(18, 6))

        self.fingerprint_var = tk.StringVar(
            value=self.session.fingerprint
        )
        self._entry(card, self.fingerprint_var, width=75).pack(
            fill="x", ipady=4
        )

        ttk.Button(
            card, text="Copy fingerprint",
            style="Accent.TButton",
            command=lambda: self._copy(self.session.fingerprint)
        ).pack(anchor="e", pady=(10, 22))

        tk.Frame(card, bg=C["border"], height=1).pack(fill="x")

        self._label(
            card, "Active conversation keys", size=13, bold=True
        ).pack(anchor="w", pady=(20, 5))
        self._label(
            card,
            "Session keys remain in memory and are destroyed when you log out.",
            muted=True
        ).pack(anchor="w", pady=(0, 12))

        self.key_info = tk.Text(
            card, height=8, wrap="word",
            bg=C["surface_alt"], fg=C["text"],
            relief="flat", bd=0,
            font=("Consolas", 10),
            padx=12, pady=12,
            state="disabled",
            highlightthickness=1,
            highlightbackground=C["border"]
        )
        self.key_info.pack(fill="both", expand=True)
        self.refresh_key_info()

    def refresh_key_info(self):
        if not hasattr(self, "key_info"):
            return

        self.key_info.configure(state="normal")
        self.key_info.delete("1.0", "end")

        manager = self.controller.session_keys
        if manager is None or len(manager) == 0:
            self.key_info.insert("end", "No active conversation keys.")
        else:
            for partner in manager.partners():
                info = manager.get_key_info(partner)
                self.key_info.insert(
                    "end",
                    f"{partner}: version {info['version']}, "
                    f"messages used {info['messages']}\n"
                )

        self.key_info.configure(state="disabled")

    # -----------------------------------------------------
    # Integrity checker
    # -----------------------------------------------------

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
            "vault",
            "File vault",
            "Protect local files with password-derived authenticated encryption."
        )
        card = self._card(page)

        self._label(card, "File protection", size=13, bold=True).pack(
            anchor="w"
        )
        self._label(
            card,
            "Encrypt a file into a protected .scvault container, or restore a file from an existing vault.",
            muted=True
        ).pack(anchor="w", pady=(5, 20))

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
            fill="x", pady=24
        )

        self._label(
            card, "How vault protection works", size=12, bold=True
        ).pack(anchor="w")
        self._label(
            card,
            "1. Select a file to protect.\n"
            "2. Choose a vault password.\n"
            "3. SecureChat creates an authenticated encrypted container.\n"
            "4. Use the same password to decrypt it later.",
            muted=True
        ).pack(anchor="w", pady=(10, 0))

        self.vault_status = self._status(
            card, "Vault is ready."
        )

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
            filetypes=[
                ("Secure vault", "*.scvault"),
                ("All files", "*.*")
            ]
        )
        if not source:
            return

        target = filedialog.asksaveasfilename(
            parent=self,
            initialfile=os.path.basename(source).removesuffix(".scvault")
        )
        if not target:
            return

        password = simpledialog.askstring(
            "Vault password",
            "Enter the password used to encrypt this vault:",
            show="•", parent=self
        )
        if not password:
            return

        try:
            decrypt_file(source, target, password)
            self.vault_status.configure(
                text=f"File decrypted successfully: {target}",
                fg=C["success"]
            )
            messagebox.showinfo(
                "Decryption complete",
                "Your original file has been restored.",
                parent=self
            )
        except Exception as exc:
            messagebox.showerror(
                "Vault decryption failed", str(exc), parent=self
            )

    # -----------------------------------------------------
    # Shared actions
    # -----------------------------------------------------

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()

    def logout(self):
        self.controller.logout()
