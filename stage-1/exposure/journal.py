"""The durable log: one JSON line per accepted request, synced before it is answered.

Writes from many requests are grouped: whichever request finds no sync running syncs for
everyone written so far, so a burst of 50 requests costs a few syncs, not 50.
"""
import os
import threading


class NullJournal:
    """A journal that keeps nothing: for tests and simulations."""

    @staticmethod
    def load() -> list:
        """No lines."""
        return []

    def replace(self, lines):
        """Nothing to rewrite."""

    def append(self, line: str) -> int:
        """Nothing is kept."""
        return 0

    @property
    def mark(self) -> int:
        """Everything is durable."""
        return 0

    def wait(self, seq: int):
        """Nothing to wait for."""


class Journal:
    """An append-only file of lines, with atomic whole-file replacement."""

    def __init__(self, path: str):
        self.path = path
        self._fd = None
        self._cv = threading.Condition()
        self._written = 0
        self._synced = 0
        self._syncing = False

    def load(self) -> list:
        """The complete lines on disk; a torn last line (never answered) is cut off."""
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        lines = []
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                data = handle.read()
            end = data.rfind(b"\n") + 1
            if end != len(data):
                with open(self.path, "r+b") as handle:
                    handle.truncate(end)
                    handle.flush()
                    os.fsync(handle.fileno())
            lines = [part.decode("utf-8") for part in data[:end].split(b"\n") if part]
        self._open()
        return lines

    def _open(self):
        if self._fd is not None:
            os.close(self._fd)
        self._fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        self._sync_directory()

    def _sync_directory(self):
        directory = os.open(os.path.dirname(self.path) or ".", os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def replace(self, lines):
        """Atomically make the file hold exactly `lines`."""
        with self._cv:
            while self._syncing:
                self._cv.wait()
            temporary = self.path + ".new"
            with open(temporary, "wb") as handle:
                for line in lines:
                    handle.write(line.encode("utf-8"))
                    handle.write(b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            self._open()
            self._synced = self._written

    def append(self, line: str) -> int:
        """Write a line (not yet durable); returns its sequence number for `wait`."""
        data = (line + "\n").encode("utf-8")
        while data:
            data = data[os.write(self._fd, data):]
        with self._cv:
            self._written += 1
            return self._written

    @property
    def mark(self) -> int:
        """The sequence number of the latest line written."""
        return self._written

    def wait(self, seq: int):
        """Return once line `seq` and everything before it is on disk."""
        if seq <= self._synced:
            return
        with self._cv:
            while self._synced < seq:
                if self._syncing:
                    self._cv.wait()
                    continue
                self._syncing = True
                target = self._written
                fd = self._fd
                self._cv.release()
                try:
                    os.fsync(fd)
                finally:
                    self._cv.acquire()
                    self._syncing = False
                self._synced = max(self._synced, target)
                self._cv.notify_all()
