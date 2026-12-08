"""
app.py - The client application window (CSE461, Phase 4)

Shows the login window; after a successful login shows the main window;
after logout or session expiry shows the login window again. Closing the
window logs out first, so session keys are wiped and the server ends the
session.

Logout notifications can come from any thread (later: the network receiver
when the server rejects a token), so they are passed through a queue and
handled on the Tkinter main thread.
"""

import queue
import tkinter as tk
from tkinter import ttk

from app.controller import REASON_EXPIRED
from gui.login_window import ERROR_COLOR, LoginWindow
from gui.main_window import MainWindow

POLL_MS = 200


class SecureChatApp:
    def __init__(self, root, controller):
        self.root = root
        self.controller = controller
        self.frame = None
        self._events = queue.Queue()

        root.title("SecureChat")
        root.minsize(460, 420)
        style = ttk.Style(root)
        if "vista" in style.theme_names():
            style.theme_use("vista")

        controller.add_logout_listener(self._events.put)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(POLL_MS, self._poll)
        self.show_login()

    def _switch(self, frame):
        if self.frame is not None:
            self.frame.destroy()
        self.frame = frame
        frame.pack(fill="both", expand=True)

    def show_login(self, message=None):
        self._switch(LoginWindow(self.root, self.controller, self.show_main))
        if message:
            self.frame.show(message, ERROR_COLOR)

    def show_main(self, _session=None):
        self._switch(MainWindow(self.root, self.controller))

    def _poll(self):
        try:
            while True:
                reason = self._events.get_nowait()
                if reason == REASON_EXPIRED:
                    self.show_login("Your session expired. Please log in "
                                    "again.")
                else:
                    self.show_login()
        except queue.Empty:
            pass
        try:
            self.root.after(POLL_MS, self._poll)
        except tk.TclError:
            pass                               # window closed: stop polling

    def close(self):
        self.controller.logout()
        self.root.destroy()


def enable_high_dpi():
    """Sharp text on scaled Windows displays (no effect elsewhere)."""
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def run(controller):
    enable_high_dpi()
    root = tk.Tk()
    SecureChatApp(root, controller)
    root.mainloop()
