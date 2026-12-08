"""
main_window.py - Window shown after login (CSE461, Phase 4)

For now it shows the session (user and key fingerprint) and the Log out
button. The chat, key manager, tools and vault tabs from the SDD are added
in the next steps of Phase 4.
"""

import tkinter as tk
from tkinter import ttk

INFO_COLOR = "#555555"


class MainWindow(ttk.Frame):
    def __init__(self, master, controller):
        super().__init__(master, padding=24)
        self.controller = controller
        session = controller.require_session()

        ttk.Label(self, text="SecureChat", font=("Segoe UI", 18, "bold")) \
            .pack(anchor="w")
        ttk.Label(self, text=f"Logged in as {session.username}",
                  font=("Segoe UI", 11)).pack(anchor="w", pady=(4, 16))

        ttk.Label(self, text="Your key fingerprint (read it to your "
                             "contacts to verify your identity):",
                  foreground=INFO_COLOR).pack(anchor="w")
        # a read-only Entry so the fingerprint can be selected and copied.
        # Keep the StringVar on self: if it is garbage-collected, Tk empties
        # the Entry.
        self.fingerprint_var = tk.StringVar(value=session.fingerprint)
        self.fingerprint_entry = ttk.Entry(
            self, textvariable=self.fingerprint_var, state="readonly",
            width=82, font=("Consolas", 9))
        self.fingerprint_entry.pack(anchor="w", fill="x", pady=(2, 16))

        ttk.Label(self, text="Chat, key manager, tools and file vault are "
                             "added in the next steps of Phase 4.",
                  foreground=INFO_COLOR).pack(anchor="w")

        self.logout_button = ttk.Button(self, text="Log out",
                                        command=self.logout)
        self.logout_button.pack(anchor="e", pady=(20, 0))

    def logout(self):
        self.controller.logout()       # wipes keys; listeners switch windows
