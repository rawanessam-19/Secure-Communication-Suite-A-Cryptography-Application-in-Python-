"""Modern SecureChat workspace. Keeps the existing Phase 4 feature APIs."""
import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

import key_manager as km
from crypto.hashing import sha256_hex, sha256_file, verify_digest, verify_file_digest
from crypto.public_key import import_public
from file_vault import encrypt_file, decrypt_file, VaultError

BG = "#0b1220"
PANEL = "#111c2e"
CARD = "#17243a"
TEXT = "#e8eef8"
MUTED = "#9aabc2"
ACCENT = "#35c6b0"
DANGER = "#ff7777"


class MainWindow(ttk.Frame):
    def __init__(self, master, controller):
        super().__init__(master, style="App.TFrame", padding=24)
        self.controller = controller
        self.session = controller.require_session()
        self.client_dir = controller.auth_client.client_dir
        self.username = self.session.username
        self.pages = {}
        self.nav_buttons = {}
        self._build_shell()
        self._build_pages()
        self.show_page("Overview")

    def _build_shell(self):
        top = ttk.Frame(self, style="App.TFrame")
        top.pack(fill="x", pady=(0, 22))
        brand = ttk.Frame(top, style="App.TFrame")
        brand.pack(side="left")
        ttk.Label(brand, text="◈", style="BrandMark.TLabel").pack(side="left", padx=(0, 10))
        titlebox = ttk.Frame(brand, style="App.TFrame")
        titlebox.pack(side="left")
        ttk.Label(titlebox, text="SECURECHAT", style="Brand.TLabel").pack(anchor="w")
        ttk.Label(titlebox, text="PRIVATE COMMUNICATION WORKSPACE", style="Eyebrow.TLabel").pack(anchor="w")
        userbox = ttk.Frame(top, style="App.TFrame")
        userbox.pack(side="right")
        ttk.Label(userbox, text="●  SESSION ACTIVE", style="Online.TLabel").pack(anchor="e")
        ttk.Label(userbox, text=f"{self.username}", style="User.TLabel").pack(anchor="e", pady=(3, 0))

        body = ttk.Frame(self, style="App.TFrame")
        body.pack(fill="both", expand=True)
        self.sidebar = ttk.Frame(body, style="Sidebar.TFrame", padding=12)
        self.sidebar.configure(width=218)
        self.sidebar.pack_propagate(False)
        self.sidebar.pack(side="left", fill="y", padx=(0, 20))
        ttk.Label(self.sidebar, text="NAVIGATION", style="Eyebrow.TLabel").pack(anchor="w", padx=10, pady=(10, 14))
        self.main_area = ttk.Frame(body, style="App.TFrame")
        self.main_area.pack(side="left", fill="both", expand=True)
        self.page_host = ttk.Frame(self.main_area, style="App.TFrame")
        self.page_host.pack(fill="both", expand=True)
        footer = ttk.Frame(self, style="App.TFrame")
        footer.pack(fill="x", pady=(16, 0))
        ttk.Label(footer, text="SECURECHAT  /  AES  •  RSA  •  SHA-256", style="Footer.TLabel").pack(side="left")
        ttk.Button(footer, text="Log out", style="Danger.TButton", command=self.logout).pack(side="right")

    def _nav(self, label, icon):
        btn = ttk.Button(self.sidebar, text=f"{icon}   {label}", style="Nav.TButton",
                         command=lambda name=label: self.show_page(name))
        btn.pack(fill="x", pady=4)
        self.nav_buttons[label] = btn

    def _build_pages(self):
        for name, icon in [("Overview", "⌂"), ("Contacts", "♙"), ("Chat", "✉"),
                           ("Key Manager", "◇"), ("Integrity Checker", "✓"), ("File Vault", "▣")]:
            self._nav(name, icon)
        ttk.Separator(self.sidebar).pack(fill="x", pady=14)
        ttk.Label(self.sidebar, text="SECURITY STATUS", style="Eyebrow.TLabel").pack(anchor="w", padx=8, pady=(2, 8))
        ttk.Label(self.sidebar, text="●  Authenticated", style="Online.TLabel").pack(anchor="w", padx=8)
        ttk.Label(self.sidebar, text="Keys remain local\nuntil shared securely.", style="SidebarHint.TLabel").pack(anchor="w", padx=8, pady=(7, 0))

        self.pages["Overview"] = self._page_overview()
        self.pages["Contacts"] = self._page_contacts()
        self.pages["Chat"] = self._page_chat()
        self.pages["Key Manager"] = self._page_keys()
        self.pages["Integrity Checker"] = self._page_integrity()
        self.pages["File Vault"] = self._page_vault()

    def show_page(self, name):
        for child in self.page_host.winfo_children():
            child.pack_forget()
        self.pages[name].pack(fill="both", expand=True)
        for key, button in self.nav_buttons.items():
            button.configure(style="NavActive.TButton" if key == name else "Nav.TButton")
        if name == "Contacts": self.refresh_contacts()
        if name == "Key Manager": self.refresh_key_info()

    def _page(self, eyebrow, title, description):
        page = ttk.Frame(self.page_host, style="App.TFrame", padding=(2, 4, 2, 4))
        ttk.Label(page, text=eyebrow.upper(), style="Eyebrow.TLabel").pack(anchor="w")
        ttk.Label(page, text=title, style="PageTitle.TLabel").pack(anchor="w", pady=(4, 2))
        ttk.Label(page, text=description, style="Muted.TLabel", wraplength=820).pack(anchor="w", pady=(0, 20))
        return page

    def _card(self, parent, padding=16):
        card = ttk.Frame(parent, style="Card.TFrame", padding=padding)
        card.pack(fill="both", expand=True, pady=(0, 12))
        return card

    def _status(self, parent, text=""):
        label = ttk.Label(parent, text=text, style="Status.TLabel", wraplength=760)
        label.pack(anchor="w", fill="x", pady=(10, 0))
        return label

    def _page_overview(self):
        p = self._page("Your secure space", "Welcome back, " + self.username,
                       "A single place to manage trusted identities, cryptographic keys, file protection and integrity checks.")
        cards = ttk.Frame(p, style="App.TFrame"); cards.pack(fill="x", pady=(2, 12))
        for title, value, note in [("IDENTITY", "Protected", "RSA account identity"),
                                   ("MESSAGING", "In progress", "Network delivery integration"),
                                   ("FILE VAULT", "Available", "Authenticated file encryption")]:
            c = ttk.Frame(cards, style="Card.TFrame", padding=14); c.pack(side="left", fill="both", expand=True, padx=(0, 8))
            ttk.Label(c, text=title, style="Eyebrow.TLabel").pack(anchor="w")
            ttk.Label(c, text=value, style="Metric.TLabel").pack(anchor="w", pady=(7, 2))
            ttk.Label(c, text=note, style="Muted.TLabel").pack(anchor="w")
        c = self._card(p)
        ttk.Label(c, text="GET STARTED", style="Eyebrow.TLabel").pack(anchor="w")
        for text in ["1. Add a trusted contact using their exported RSA public key.",
                     "2. Compare fingerprints with that person through a trusted channel.",
                     "3. Use Integrity Checker and File Vault to test local security features.",
                     "4. Messaging delivery will be enabled when message routing is integrated."]:
            ttk.Label(c, text="•  " + text, style="Body.TLabel", wraplength=760).pack(anchor="w", pady=5)
        return p

    def _page_contacts(self):
        p = self._page("People you trust", "Trusted contacts", "Pin another user's RSA public key locally before attempting secure communication.")
        c = self._card(p)
        row = ttk.Frame(c, style="Card.TFrame"); row.pack(fill="x")
        ttk.Label(row, text="USERNAME", style="Eyebrow.TLabel").pack(anchor="w")
        self.contact_name = tk.StringVar()
        ttk.Entry(row, textvariable=self.contact_name, width=28).pack(side="left", pady=(6, 0), padx=(0, 8))
        ttk.Button(row, text="＋  Add public key", style="Accent.TButton", command=self.add_contact).pack(side="left", pady=(6, 0))
        ttk.Button(row, text="Remove selected", command=self.remove_contact).pack(side="left", padx=8, pady=(6, 0))
        ttk.Label(c, text="SAVED CONTACTS", style="Eyebrow.TLabel").pack(anchor="w", pady=(18, 7))
        listwrap = ttk.Frame(c, style="Card.TFrame"); listwrap.pack(fill="both", expand=True)
        self.contacts_list = tk.Listbox(listwrap, height=12, bg="#0c1728", fg=TEXT, selectbackground="#176d69",
                                        selectforeground="white", relief="flat", highlightthickness=1,
                                        highlightbackground="#2a3b54", font=("Segoe UI", 10), activestyle="none")
        self.contacts_list.pack(fill="both", expand=True)
        self.contacts_status = self._status(c)
        self.refresh_contacts()
        return p

    def refresh_contacts(self):
        if not hasattr(self, "contacts_list"): return
        self.contacts_list.delete(0, "end")
        try:
            contacts = km.list_contacts(self.username, self.client_dir)
            for name, record in sorted(contacts.items()):
                verified = "verified in person" if record.get("verified_in_person") else "fingerprint pinned"
                self.contacts_list.insert("end", f"  {name}   •   {record['fingerprint']}   •   {verified}")
            if not contacts: self.contacts_list.insert("end", "  No trusted contacts yet — add a public key above.")
        except Exception as exc: self.contacts_status.configure(text=f"Could not load contacts: {exc}")

    def add_contact(self):
        name = self.contact_name.get().strip()
        if not name:
            messagebox.showerror("Contact", "Enter a contact username.", parent=self); return
        pem = simpledialog.askstring("Public key", f"Paste {name}'s RSA public key (PEM):", parent=self)
        if not pem: return
        try:
            key = import_public(pem.encode("utf-8"))
            result = km.check_contact(self.username, name, key, self.client_dir)
            self.contacts_status.configure(text=f"{name}: {result['status']} — {result['fingerprint']}")
            self.contact_name.set(""); self.refresh_contacts()
        except Exception as exc: messagebox.showerror("Could not add contact", str(exc), parent=self)

    def remove_contact(self):
        selected = self.contacts_list.curselection()
        if not selected: return
        line = self.contacts_list.get(selected[0]).strip()
        name = line.split()[0] if line.startswith(tuple("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")) else ""
        if name and km.remove_contact(self.username, name, self.client_dir):
            self.refresh_contacts(); self.contacts_status.configure(text=f"{name} removed from trusted contacts.")

    def _page_chat(self):
        p = self._page("Private conversations", "Secure messaging", "Compose messages for trusted contacts. Message delivery is not yet connected to the relay service.")
        c = self._card(p)
        row = ttk.Frame(c, style="Card.TFrame"); row.pack(fill="x")
        ttk.Label(row, text="RECIPIENT USERNAME", style="Eyebrow.TLabel").pack(anchor="w")
        self.chat_recipient = tk.StringVar()
        ttk.Entry(row, textvariable=self.chat_recipient, width=30).pack(anchor="w", pady=(6, 12))
        self.chat_history = tk.Text(c, height=14, state="disabled", wrap="word", bg="#0c1728", fg=TEXT,
                                    insertbackground=TEXT, relief="flat", padx=12, pady=12,
                                    font=("Segoe UI", 10), highlightthickness=1, highlightbackground="#2a3b54")
        self.chat_history.pack(fill="both", expand=True, pady=(0, 12))
        compose = ttk.Frame(c, style="Card.TFrame"); compose.pack(fill="x")
        self.chat_message = tk.StringVar()
        entry = ttk.Entry(compose, textvariable=self.chat_message); entry.pack(side="left", fill="x", expand=True)
        ttk.Button(compose, text="Send message  ➤", style="Accent.TButton", command=self.send_chat_message).pack(side="left", padx=(8, 0))
        self.chat_status = self._status(c, "Messaging interface ready. Delivery awaits message_service.py and relay routing.")
        return p

    def send_chat_message(self):
        recipient, message = self.chat_recipient.get().strip(), self.chat_message.get()
        if not recipient or not message:
            self.chat_status.configure(text="Enter a recipient and a message."); return
        sender = getattr(self.controller, "send_message", None)
        if sender is None:
            self.chat_status.configure(text="Not sent: message service and relay routing are not available yet."); return
        try:
            sender(recipient, message)
            self.chat_history.configure(state="normal"); self.chat_history.insert("end", f"You: {message}\n")
            self.chat_history.configure(state="disabled"); self.chat_message.set("")
            self.chat_status.configure(text="Message submitted.")
        except Exception as exc: self.chat_status.configure(text=f"Message failed: {exc}")

    def _page_keys(self):
        p = self._page("Identity & encryption", "Key manager", "Your public-key fingerprint identifies your RSA identity. Conversation keys are temporary and remain in memory.")
        c = self._card(p)
        ttk.Label(c, text="YOUR PUBLIC-KEY FINGERPRINT", style="Eyebrow.TLabel").pack(anchor="w")
        self.fingerprint_var = tk.StringVar(value=self.session.fingerprint)
        ttk.Entry(c, textvariable=self.fingerprint_var, state="readonly").pack(fill="x", pady=(7, 8))
        ttk.Button(c, text="Copy fingerprint", style="Accent.TButton", command=lambda: self._copy(self.session.fingerprint)).pack(anchor="e")
        ttk.Separator(c).pack(fill="x", pady=16)
        ttk.Label(c, text="ACTIVE CONVERSATION KEYS", style="Eyebrow.TLabel").pack(anchor="w")
        ttk.Label(c, text="Keys are destroyed when you log out.", style="Muted.TLabel").pack(anchor="w", pady=(4, 8))
        self.key_info = tk.Text(c, height=10, state="disabled", bg="#0c1728", fg=TEXT, relief="flat", padx=10, pady=10,
                                font=("Consolas", 10), highlightthickness=1, highlightbackground="#2a3b54")
        self.key_info.pack(fill="both", expand=True)
        self.refresh_key_info()
        return p

    def refresh_key_info(self):
        if not hasattr(self, "key_info"): return
        self.key_info.configure(state="normal"); self.key_info.delete("1.0", "end")
        manager = self.controller.session_keys
        if manager is None or len(manager) == 0: self.key_info.insert("end", "No active conversation keys.\n")
        else:
            for partner in manager.partners():
                info = manager.get_key_info(partner)
                self.key_info.insert("end", f"{partner}: version {info['version']}, messages used {info['messages']}\n")
        self.key_info.configure(state="disabled")

    def _page_integrity(self):
        p = self._page("Verify data", "Integrity checker", "SHA-256 detects whether a message or file differs from the version whose digest you trust.")
        c = self._card(p)
        ttk.Label(c, text="MESSAGE CONTENT", style="Eyebrow.TLabel").pack(anchor="w")
        self.hash_text = tk.Text(c, height=7, wrap="word", bg="#0c1728", fg=TEXT, insertbackground=TEXT,
                                 relief="flat", padx=10, pady=10, font=("Segoe UI", 10),
                                 highlightthickness=1, highlightbackground="#2a3b54")
        self.hash_text.pack(fill="x", pady=(7, 12))
        actions = ttk.Frame(c, style="Card.TFrame"); actions.pack(fill="x")
        ttk.Button(actions, text="Hash message", style="Accent.TButton", command=self.hash_message).pack(side="left")
        ttk.Button(actions, text="Hash file", command=self.hash_file).pack(side="left", padx=7)
        ttk.Button(actions, text="Verify file", command=self.verify_file).pack(side="left")
        ttk.Label(c, text="EXPECTED SHA-256 DIGEST", style="Eyebrow.TLabel").pack(anchor="w", pady=(18, 6))
        self.expected_digest = tk.StringVar()
        ttk.Entry(c, textvariable=self.expected_digest).pack(fill="x")
        ttk.Button(c, text="Verify message", command=self.verify_message).pack(anchor="w", pady=(10, 0))
        self.integrity_status = self._status(c, "Ready. Hash your message or select a file to begin.")
        return p

    def hash_message(self):
        digest = sha256_hex(self.hash_text.get("1.0", "end-1c")); self.expected_digest.set(digest)
        self.integrity_status.configure(text=f"SHA-256 calculated: {digest}")

    def hash_file(self):
        path = filedialog.askopenfilename(parent=self)
        if path:
            digest = sha256_file(path); self.expected_digest.set(digest)
            self.integrity_status.configure(text=f"{os.path.basename(path)} SHA-256: {digest}")

    def verify_message(self):
        valid = verify_digest(self.hash_text.get("1.0", "end-1c"), self.expected_digest.get())
        self.integrity_status.configure(text="✓ Integrity verified — digest matches." if valid else "✕ Integrity check failed — digest does not match.")

    def verify_file(self):
        path = filedialog.askopenfilename(parent=self)
        if path:
            valid = verify_file_digest(path, self.expected_digest.get())
            self.integrity_status.configure(text=(f"✓ {os.path.basename(path)}: integrity verified." if valid else f"✕ {os.path.basename(path)}: integrity check failed."))

    def _page_vault(self):
        p = self._page("Protect local files", "Encrypted file vault", "Encrypt a file into an authenticated vault, then recover it later using the same password.")
        c = self._card(p)
        ttk.Label(c, text="FILE PROTECTION", style="Eyebrow.TLabel").pack(anchor="w")
        ttk.Label(c, text="Your original file is read and encrypted into a separate .scvault file. Keep the vault password safe — it cannot be recovered for you.",
                  style="Body.TLabel", wraplength=740).pack(anchor="w", pady=(8, 18))
        actions = ttk.Frame(c, style="Card.TFrame"); actions.pack(anchor="w")
        ttk.Button(actions, text="Encrypt a file", style="Accent.TButton", command=self.vault_encrypt).pack(side="left")
        ttk.Button(actions, text="Decrypt a vault file", command=self.vault_decrypt).pack(side="left", padx=8)
        self.vault_status = self._status(c, "AES-EAX authenticated encryption • Password-derived key")
        return p

    def vault_encrypt(self):
        source = filedialog.askopenfilename(parent=self)
        if not source: return
        target = filedialog.asksaveasfilename(parent=self, defaultextension=".scvault", initialfile=os.path.basename(source) + ".scvault")
        if not target: return
        password = simpledialog.askstring("Vault password", "Choose a password for this vault file:", show="•", parent=self)
        if not password: return
        try:
            encrypt_file(source, target, password); self.vault_status.configure(text=f"✓ Encrypted successfully: {target}")
        except Exception as exc: messagebox.showerror("Vault encryption failed", str(exc), parent=self)

    def vault_decrypt(self):
        source = filedialog.askopenfilename(parent=self, filetypes=[("Secure vault", "*.scvault"), ("All files", "*.*")])
        if not source: return
        target = filedialog.asksaveasfilename(parent=self, initialfile=os.path.basename(source).removesuffix(".scvault"))
        if not target: return
        password = simpledialog.askstring("Vault password", "Enter the vault password:", show="•", parent=self)
        if not password: return
        try:
            decrypt_file(source, target, password); self.vault_status.configure(text=f"✓ Decrypted successfully: {target}")
        except Exception as exc: messagebox.showerror("Vault decryption failed", str(exc), parent=self)

    def _copy(self, text):
        self.clipboard_clear(); self.clipboard_append(text)

    def logout(self):
        self.controller.logout()
