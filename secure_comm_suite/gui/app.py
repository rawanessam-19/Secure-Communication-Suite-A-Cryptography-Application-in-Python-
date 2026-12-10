
"""SecureChat application shell."""

import queue
import tkinter as tk
from tkinter import ttk

from app.controller import REASON_EXPIRED
from gui.login_window import ERROR_COLOR, LoginWindow
from gui.main_window import MainWindow


POLL_MS = 200


def configure_application(root):
    root.title("SecureChat | Secure Communication Suite")
    root.geometry("1360x860")
    root.minsize(1120, 720)
    root.configure(bg="#F3F5F8")

    style = ttk.Style(root)

    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(
        "App.TFrame",
        background="#F3F5F8",
    )


class SecureChatApp:
    def __init__(self, root, controller):
        self.root = root
        self.controller = controller
        self.frame = None
        self._events = queue.Queue()
        self._closed = False

        configure_application(root)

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
        if self._closed:
            return

        self._switch(
            LoginWindow(
                self.root,
                self.controller,
                self.show_main,
            )
        )

        if message:
            self.frame.show(message, ERROR_COLOR)

    def show_main(self, _session=None):
        if self._closed:
            return

        self._switch(
            MainWindow(
                self.root,
                self.controller,
                on_logout=self.show_login,
            )
        )

    def _poll(self):
        if self._closed:
            return

        try:
            while True:
                reason = self._events.get_nowait()

                if reason == REASON_EXPIRED:
                    self.show_login(
                        "Your session expired. Please log in again."
                    )
                elif not isinstance(self.frame, LoginWindow):
                    self.show_login()

        except queue.Empty:
            pass

        if not self._closed:
            try:
                self.root.after(POLL_MS, self._poll)
            except tk.TclError:
                pass

    def close(self):
        if self._closed:
            return

        self._closed = True

        try:
            self.controller.logout()
        finally:
            try:
                self.controller.remove_logout_listener(
                    self._events.put
                )
            except Exception:
                pass

            try:
                self.root.destroy()
            except tk.TclError:
                pass


def enable_high_dpi():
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
