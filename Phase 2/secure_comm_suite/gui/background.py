"""Run slow work (PBKDF2, RSA key generation, network requests) off the
Tkinter main thread and deliver the result back on it (SDD Table 3: only
the GUI thread may touch widgets; it polls a queue with after())."""

import queue
import threading

POLL_MS = 100


class BackgroundRunner:
    def __init__(self, widget):
        self._widget = widget
        self._results = queue.Queue()
        self._polling = False

    def run(self, work, on_done):
        """Call work() in a thread, then on_done(result, error) on the main
        thread. error is the exception work() raised, or None."""
        def target():
            try:
                self._results.put((on_done, work(), None))
            except Exception as exc:          # delivered to the GUI
                self._results.put((on_done, None, exc))

        threading.Thread(target=target, daemon=True).start()
        if not self._polling:
            self._polling = True
            self._widget.after(POLL_MS, self._poll)

    def _poll(self):
        try:
            while True:
                on_done, result, error = self._results.get_nowait()
                on_done(result, error)
        except queue.Empty:
            pass
        try:
            self._widget.after(POLL_MS, self._poll)
        except Exception:                     # widget destroyed
            self._polling = False
