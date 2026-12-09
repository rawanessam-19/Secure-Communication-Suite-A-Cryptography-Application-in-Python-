
"""Main application workspace for the logged-in SecureChat user."""

import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

import key_manager as km
from crypto.hashing import (
    sha256_hex,
    sha256_file,
    verify_digest,
    verify_file_digest,
)
from crypto.public_key import import_public
from file_vault import encrypt_file, decrypt_file


INFO_COLOR = "#555555"


class MainWindow(ttk.Frame):

    def __init__(self, master, controller):
        super().__init__(master, padding=16)

        self.controller = controller
        self.session = controller.require_session()
        self.client_dir = controller.auth_client.client_dir
        self.username = self.session.username

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(0, 10))

        ttk.Label(
            header,
            text="Secure Communication Suite",
            font=("Segoe UI", 17, "bold"),
        ).pack(side="left")

        ttk.Label(
            header,
            text=f"Logged in: {self.username}",
        ).pack(side="right")

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True)

        self.contacts_tab = ttk.Frame(self.tabs, padding=12)
        self.chat_tab = ttk.Frame(self.tabs, padding=12)
        self.keys_tab = ttk.Frame(self.tabs, padding=12)
        self.integrity_tab = ttk.Frame(self.tabs, padding=12)
        self.vault_tab = ttk.Frame(self.tabs, padding=12)

        for tab, title in (
            (self.contacts_tab, "Contacts"),
            (self.chat_tab, "Chat"),
            (self.keys_tab, "Key Manager"),
            (self.integrity_tab, "Integrity Checker"),
            (self.vault_tab, "File Vault"),
        ):
            self.tabs.add(tab, text=title)

        self._build_contacts()
        self._build_chat()
        self._build_keys()
        self._build_integrity()
        self._build_vault()

        footer = ttk.Frame(self)
        footer.pack(fill="x", pady=(10, 0))

        ttk.Button(
            footer,
            text="Log out",
            command=self.logout,
        ).pack(side="right")

    def _status(self, parent, text=""):
        label = ttk.Label(
            parent,
            text=text,
            foreground=INFO_COLOR,
            wraplength=720,
        )
        label.pack(anchor="w", fill="x", pady=(8, 0))
        return label

    # ---------------------------------------------------------
    # CONTACTS
    # ---------------------------------------------------------

    def _build_contacts(self):

        tab = self.contacts_tab

        ttk.Label(
            tab,
            text="Trusted contacts",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            tab,
            text=(
                "Add a contact using their exported RSA public key. "
                "The key fingerprint is pinned locally."
            ),
        ).pack(anchor="w", pady=(2, 8))

        row = ttk.Frame(tab)
        row.pack(fill="x")

        ttk.Label(row, text="Username").pack(side="left")

        self.contact_name = tk.StringVar()

        ttk.Entry(
            row,
            textvariable=self.contact_name,
            width=22,
        ).pack(side="left", padx=6)

        ttk.Button(
            row,
            text="Paste public key / Add",
            command=self.add_contact,
        ).pack(side="left")

        ttk.Button(
            row,
            text="Remove selected",
            command=self.remove_contact,
        ).pack(side="left", padx=6)

        self.contacts_list = tk.Listbox(tab, height=10)
        self.contacts_list.pack(fill="both", expand=True, pady=10)

        self.contacts_status = self._status(tab)

        self.refresh_contacts()

    def refresh_contacts(self):

        self.contacts_list.delete(0, "end")

        try:
            contacts = km.list_contacts(
                self.username,
                self.client_dir,
            )

            for name, record in sorted(contacts.items()):

                verified = (
                    "verified in person"
                    if record.get("verified_in_person")
                    else "fingerprint pinned"
                )

                self.contacts_list.insert(
                    "end",
                    f"{name} — {record['fingerprint']} ({verified})",
                )

        except Exception as exc:
            self.contacts_status.configure(
                text=f"Could not load contacts: {exc}"
            )

    def add_contact(self):

        name = self.contact_name.get().strip()

        if not name:
            messagebox.showerror(
                "Contact",
                "Enter a contact username.",
                parent=self,
            )
            return

        pem = simpledialog.askstring(
            "Public key",
            f"Paste {name}'s RSA public key (PEM):",
            parent=self,
        )

        if not pem:
            return

        try:
            key = import_public(pem.encode("utf-8"))

            result = km.check_contact(
                self.username,
                name,
                key,
                self.client_dir,
            )

            self.contacts_status.configure(
                text=f"{name}: {result['status']} — {result['fingerprint']}"
            )

            self.contact_name.set()
            self.refresh_contacts()

        except Exception as exc:
            messagebox.showerror(
                "Could not add contact",
                str(exc),
                parent=self,
            )

    def remove_contact(self):

        selected = self.contacts_list.curselection()

        if not selected:
            return

        name = self.contacts_list.get(
            selected[0]
        ).split(" — ", 1)[0]

        if km.remove_contact(
            self.username,
            name,
            self.client_dir,
        ):
            self.refresh_contacts()

            self.contacts_status.configure(
                text=f"{name} removed from trusted contacts."
            )

    # ---------------------------------------------------------
    # CHAT
    # ---------------------------------------------------------

    def _build_chat(self):

        tab = self.chat_tab

        ttk.Label(
            tab,
            text="Secure messaging",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            tab,
            text=(
                "Select a trusted contact and compose a message. "
                "Network delivery requires message_service.py "
                "and relay-server routing."
            ),
        ).pack(anchor="w", pady=(2, 8))

        row = ttk.Frame(tab)
        row.pack(fill="x")

        ttk.Label(row, text="To").pack(side="left")

        self.chat_recipient = tk.StringVar()

        ttk.Entry(
            row,
            textvariable=self.chat_recipient,
            width=24,
        ).pack(side="left", padx=6)

        self.chat_history = tk.Text(
            tab,
            height=16,
            state="disabled",
            wrap="word",
        )
        self.chat_history.pack(fill="both", expand=True, pady=8)

        compose = ttk.Frame(tab)
        compose.pack(fill="x")

        self.chat_message = tk.StringVar()

        ttk.Entry(
            compose,
            textvariable=self.chat_message,
        ).pack(side="left", fill="x", expand=True)

        ttk.Button(
            compose,
            text="Send",
            command=self.send_chat_message,
        ).pack(side="left", padx=(6, 0))

        self.chat_status = self._status(
            tab,
            "Messaging UI is ready; delivery awaits message_service.py "
            "and server routing.",
        )

    def send_chat_message(self):

        recipient = self.chat_recipient.get().strip()
        message = self.chat_message.get()

        if not recipient or not message:
            self.chat_status.configure(
                text="Enter a recipient and a message."
            )
            return

        sender = getattr(
            self.controller,
            "send_message",
            None,
        )

        if sender is None:
            self.chat_status.configure(
                text=(
                    "Message not sent: message_service.py / "
                    "network relay integration is not available yet."
                )
            )
            return

        try:
            sender(recipient, message)

            self.chat_history.configure(state="normal")
            self.chat_history.insert("end", f"You: {message}\n")
            self.chat_history.configure(state="disabled")

            self.chat_message.set("")

            self.chat_status.configure(
                text="Message submitted."
            )

        except Exception as exc:
            self.chat_status.configure(
                text=f"Message failed: {exc}"
            )

    # ---------------------------------------------------------
    # KEY MANAGER
    # ---------------------------------------------------------

    def _build_keys(self):

        tab = self.keys_tab

        ttk.Label(
            tab,
            text="Your cryptographic identity",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            tab,
            text="Public-key fingerprint (share through a trusted channel):",
        ).pack(anchor="w", pady=(10, 2))

        self.fingerprint_var = tk.StringVar(
            value=self.session.fingerprint
        )

        ttk.Entry(
            tab,
            textvariable=self.fingerprint_var,
            state="readonly",
        ).pack(fill="x")

        ttk.Button(
            tab,
            text="Copy fingerprint",
            command=lambda: self._copy(self.session.fingerprint),
        ).pack(anchor="e", pady=6)

        ttk.Label(
            tab,
            text=(
                "Session keys are held in memory and are "
                "destroyed when you log out."
            ),
        ).pack(anchor="w", pady=(10, 2))

        self.key_info = tk.Text(
            tab,
            height=8,
            state="disabled",
        )
        self.key_info.pack(fill="both", expand=True, pady=6)

        self.refresh_key_info()

    def refresh_key_info(self):

        self.key_info.configure(state="normal")
        self.key_info.delete("1.0", "end")

        manager = self.controller.session_keys

        if manager is None or len(manager) == 0:

            self.key_info.insert(
                "end",
                "No active conversation keys.\n",
            )

        else:

            for partner in manager.partners():

                info = manager.get_key_info(partner)

                self.key_info.insert(
                    "end",
                    f"{partner}: version {info['version']}, "
                    f"messages used {info['messages']}\n",
                )

        self.key_info.configure(state="disabled")

    # ---------------------------------------------------------
    # INTEGRITY CHECKER
    # ---------------------------------------------------------

    def _build_integrity(self):

        tab = self.integrity_tab

        ttk.Label(
            tab,
            text="SHA-256 Integrity Checker",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            tab,
            text=(
                "Calculate a message digest or verify a message/file "
                "against a previously shared digest."
            ),
        ).pack(anchor="w", pady=(2, 8))

        ttk.Label(tab, text="Message").pack(anchor="w")

        self.hash_text = tk.Text(
            tab,
            height=6,
            wrap="word",
        )
        self.hash_text.pack(fill="x", pady=4)

        buttons = ttk.Frame(tab)
        buttons.pack(fill="x")

        ttk.Button(
            buttons,
            text="Hash message",
            command=self.hash_message,
        ).pack(side="left")

        ttk.Button(
            buttons,
            text="Hash file",
            command=self.hash_file,
        ).pack(side="left", padx=6)

        ttk.Button(
            buttons,
            text="Verify file",
            command=self.verify_file,
        ).pack(side="left", padx=6)

        ttk.Label(
            tab,
            text="Expected SHA-256 digest",
        ).pack(anchor="w", pady=(10, 2))

        self.expected_digest = tk.StringVar()

        ttk.Entry(
            tab,
            textvariable=self.expected_digest,
        ).pack(fill="x")

        ttk.Button(
            tab,
            text="Verify message",
            command=self.verify_message,
        ).pack(anchor="w", pady=6)

        self.integrity_status = self._status(tab)

    def hash_message(self):

        digest = sha256_hex(
            self.hash_text.get("1.0", "end-1c")
        )

        self.expected_digest.set(digest)

        self.integrity_status.configure(
            text=f"SHA-256: {digest}"
        )

    def hash_file(self):

        path = filedialog.askopenfilename(parent=self)

        if path:
            digest = sha256_file(path)
            self.expected_digest.set(digest)

            self.integrity_status.configure(
                text=f"{os.path.basename(path)} SHA-256: {digest}"
            )

    def verify_message(self):

        valid = verify_digest(
            self.hash_text.get("1.0", "end-1c"),
            self.expected_digest.get(),
        )

        self.integrity_status.configure(
            text=(
                "Integrity verified: digest matches."
                if valid
                else "Integrity check failed: digest does not match."
            )
        )

    def verify_file(self):

        path = filedialog.askopenfilename(parent=self)

        if not path:
            return

        valid = verify_file_digest(
            path,
            self.expected_digest.get(),
        )

        self.integrity_status.configure(
            text=(
                f"{os.path.basename(path)}: integrity verified."
                if valid
                else f"{os.path.basename(path)}: integrity check failed."
            )
        )

    # ---------------------------------------------------------
    # FILE VAULT
    # ---------------------------------------------------------

    def _build_vault(self):

        tab = self.vault_tab

        ttk.Label(
            tab,
            text="Encrypted File Vault",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            tab,
            text=(
                "Encrypt a local file into an authenticated vault file, "
                "or decrypt a vault file using its password."
            ),
        ).pack(anchor="w", pady=(2, 12))

        ttk.Button(
            tab,
            text="Encrypt a file",
            command=self.vault_encrypt,
        ).pack(anchor="w", pady=4)

        ttk.Button(
            tab,
            text="Decrypt a vault file",
            command=self.vault_decrypt,
        ).pack(anchor="w", pady=4)

        self.vault_status = self._status(
            tab,
            "Vault files use AES-EAX authentication and a password-derived key.",
        )

    def vault_encrypt(self):

        source = filedialog.askopenfilename(parent=self)

        if not source:
            return

        target = filedialog.asksaveasfilename(
            parent=self,
            defaultextension=".scvault",
            initialfile=os.path.basename(source) + ".scvault",
        )

        if not target:
            return

        password = simpledialog.askstring(
            "Vault password",
            "Choose a password for this vault file:",
            show="*",
            parent=self,
        )

        if not password:
            return

        try:
            encrypt_file(source, target, password)

            self.vault_status.configure(
                text=f"Encrypted successfully: {target}"
            )

        except Exception as exc:
            messagebox.showerror(
                "Vault encryption failed",
                str(exc),
                parent=self,
            )

    def vault_decrypt(self):

        source = filedialog.askopenfilename(
            parent=self,
            filetypes=[
                ("Secure vault", "*.scvault"),
                ("All files", "*.*"),
            ],
        )

        if not source:
            return

        target = filedialog.asksaveasfilename(
            parent=self,
            initialfile=os.path.basename(source).removesuffix(".scvault"),
        )

        if not target:
            return

        password = simpledialog.askstring(
            "Vault password",
            "Enter the vault password:",
            show="*",
            parent=self,
        )

        if not password:
            return

        try:
            decrypt_file(source, target, password)

            self.vault_status.configure(
                text=f"Decrypted successfully: {target}"
            )

        except Exception as exc:
            messagebox.showerror(
                "Vault decryption failed",
                str(exc),
                parent=self,
            )

    # ---------------------------------------------------------
    # COMMON ACTIONS
    # ---------------------------------------------------------

    def _copy(self, text):

        self.clipboard_clear()
        self.clipboard_append(text)

    def logout(self):

        self.controller.logout()
