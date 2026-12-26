"""A one-line progress bar, drawn only in a terminal."""

from __future__ import annotations

import sys
import time

WIDTH = 40


class ProgressBar:
    def __init__(self, total: int, stream=None) -> None:
        self.total = total
        self.done = 0
        self._stream = stream or sys.stderr
        self._enabled = self._stream.isatty()
        self._start = time.monotonic()
        self._drawn = 0.0

    def advance(self) -> None:
        self.done += 1
        if self._enabled and self.done % 256 == 0:
            now = time.monotonic()
            if now - self._drawn >= 0.05:
                self._drawn = now
                self._draw(min(self.done / self.total, 1.0) if self.total else 0.0)

    def finish(self) -> None:
        if self._enabled:
            self._draw(1.0)
            self._stream.write("\n")

    def _draw(self, fraction: float) -> None:
        bar = ("█" * int(fraction * WIDTH)).ljust(WIDTH, "·")
        seconds = time.monotonic() - self._start
        self._stream.write(f"\rReading |{bar}| {fraction:4.0%}  {self.done:,} records "
                           f"in {seconds:.1f}s")
        self._stream.flush()
