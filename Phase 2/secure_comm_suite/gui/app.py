"""SecureChat desktop shell with the Obsidian / Jade visual system."""
import queue
import tkinter as tk
from tkinter import ttk

from app.controller import REASON_EXPIRED
from gui.login_window import ERROR_COLOR, LoginWindow
from gui.main_window import MainWindow

POLL_MS = 200
BG = "#080F1C"
PANEL = "#101B2B"
CARD = "#142337"
CARD_ALT = "#192B40"
TEXT = "#EDF4FA"
MUTED = "#91A5BA"
ACCENT = "#42D6B5"
ACCENT_DARK = "#167C70"
BORDER = "#263B50"


def apply_theme(root):
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    root.configure(bg=BG)
    style.configure(".", font=("Segoe UI", 10), background=BG, foreground=TEXT)
    style.configure("App.TFrame", background=BG)
    style.configure("Sidebar.TFrame", background=PANEL, relief="flat")
    style.configure("Card.TFrame", background=CARD, relief="flat")
    style.configure("Hero.TFrame", background="#10263A", relief="flat")
    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("BrandMark.TLabel", background=BG, foreground=ACCENT, font=("Segoe UI Symbol", 30, "bold"))
    style.configure("Brand.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 18, "bold"))
    style.configure("Eyebrow.TLabel", background=BG, foreground=ACCENT, font=("Segoe UI", 8, "bold"))
    style.configure("PageTitle.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 25, "bold"))
    style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 10))
    style.configure("Body.TLabel", background=CARD, foreground=TEXT, font=("Segoe UI", 10))
    style.configure("Metric.TLabel", background=CARD, foreground=TEXT, font=("Segoe UI", 20, "bold"))
    style.configure("User.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 11, "bold"))
    style.configure("Online.TLabel", background=BG, foreground=ACCENT, font=("Segoe UI", 9, "bold"))
    style.configure("SidebarHint.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
    style.configure("Footer.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 8))
    style.configure("Status.TLabel", background=CARD, foreground=MUTED, font=("Segoe UI", 9))
    style.configure("HeroBrand.TLabel", background="#10263A", foreground=ACCENT, font=("Segoe UI", 12, "bold"))
    style.configure("HeroTitle.TLabel", background="#10263A", foreground="#F5FAFF", font=("Segoe UI", 29, "bold"))
    style.configure("HeroSub.TLabel", background="#10263A", foreground="#B6C8D9", font=("Segoe UI", 10))
    style.configure("HeroBadge.TLabel", background="#1A3A50", foreground="#B6F3E7", font=("Segoe UI", 8, "bold"), padding=(9, 7))
    style.configure("FieldLabel.TLabel", background=CARD, foreground="#D8E4EF", font=("Segoe UI", 9, "bold"))
    style.configure("TEntry", fieldbackground="#0B1727", foreground=TEXT, insertcolor=TEXT,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=(11, 10))
    style.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)], darkcolor=[("focus", ACCENT)])
    style.configure("TButton", background=CARD_ALT, foreground=TEXT, borderwidth=0,
                    padding=(13, 10), font=("Segoe UI", 9, "bold"), focuscolor=ACCENT)
    style.map("TButton", background=[("active", "#29445D"), ("disabled", "#1B2A3B")],
              foreground=[("disabled", "#708397")])
    style.configure("Accent.TButton", background=ACCENT_DARK, foreground="#FFFFFF", padding=(15, 11))
    style.map("Accent.TButton", background=[("active", "#20998A")])
    style.configure("Danger.TButton", background="#452B39", foreground="#FFDDE5", padding=(12, 9))
    style.map("Danger.TButton", background=[("active", "#633748")])
    style.configure("Nav.TButton", background=PANEL, foreground="#AFC0D1", anchor="w",
                    padding=(14, 12), font=("Segoe UI", 9))
    style.map("Nav.TButton", background=[("active", "#1B3045")], foreground=[("active", TEXT)])
    style.configure("NavActive.TButton", background="#174A49", foreground="#8AF0D9", anchor="w",
                    padding=(14, 12), font=("Segoe UI", 9, "bold"))
    style.configure("TNotebook", background=CARD, borderwidth=0, tabmargins=(0, 0, 0, 0))
    style.configure("Auth.TNotebook", background=CARD, borderwidth=0, tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", background="#1B2D42", foreground=MUTED,
                    padding=(16, 10), borderwidth=0, font=("Segoe UI", 9, "bold"))
    style.map("TNotebook.Tab", background=[("selected", ACCENT_DARK), ("active", "#29445D")],
              foreground=[("selected", "#FFFFFF")])
    style.configure("TSeparator", background=BORDER)


class SecureChatApp:
    def __init__(self, root, controller):
        self.root, self.controller = root, controller
        self.frame = None
        self._events = queue.Queue()
        root.title("SecureChat  |  Private Communication Workspace")
        root.geometry("1220x820")
        root.minsize(980, 700)
        apply_theme(root)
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
                    self.show_login("Your session expired. Please sign in again.")
                else:
                    self.show_login()
        except queue.Empty:
            pass
        try:
            self.root.after(POLL_MS, self._poll)
        except tk.TclError:
            pass

    def close(self):
        self.controller.logout()
        self.root.destroy()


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
