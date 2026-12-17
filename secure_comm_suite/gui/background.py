import queue
import threading

POLL_MS = 100


class BackgroundRunner:
    def __init__(self, widget):
        self._widget = widget
        self._results = queue.Queue()
        self._polling = False

    def run(self, work, on_done):
        def target():
            try:
                self._results.put((on_done, work(), None))
            except Exception as exc:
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
        except Exception:
            self._polling = False
