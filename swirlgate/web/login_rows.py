"""Which failed console sign-ins get an audit row of their own.

A wrong password costs its sender next to nothing, and every source has its own tries (app.py, FAIL_LIMIT), so many
sources together could fill the audit table and push out what else it holds. At most ROWS failures a minute are listed,
all sources together. The last FIRST_ONLY of them are kept for sources that have no row in this minute yet, so a few
that fail again and again leave room for one that fails once. What is not listed is counted into one row when the minute
is over. The journal's line for each failure (app.log_login) is not affected."""
from __future__ import annotations

import sys
import threading
import time
from collections.abc import Callable

WINDOW = 60                    # seconds from the first failure
ROWS = 60
FIRST_ONLY = 30
SOURCES = 4096                 # how many sources a minute remembers; past it their number is a lower bound
MORE = "login.fail.more"       # the action of the row that counts (swirlagent/signals.py reads its detail)


def more_detail(count: int, sources: int, at_least: bool) -> str:
    return (f"{count} more failed sign-ins from {'at least ' if at_least else ''}{sources} "
            f"source{'' if sources == 1 else 's'} in this minute were not listed")


class FailedSignins:
    """`write(detail)` stores the row that counts. It is called from a timer's thread as well: a flood that stops is
    counted without another sign-in."""

    def __init__(self, write: Callable[[str], None], clock: Callable[[], float] = time.monotonic,
                 timer: Callable = threading.Timer) -> None:
        self._write, self._clock, self._timer = write, clock, timer
        self._lock = threading.Lock()
        self._start: float | None = None
        self._listed: dict[str, int] = {}
        self._left: set[str] = set()
        self._count, self._capped = 0, False

    def listed(self, source: str) -> bool:
        """Does this failure of `source` (the unit the limit counts) get a row of its own?"""
        now = self._clock()
        with self._lock:
            done = self._end() if self._start is not None and now - self._start >= WINDOW else None
            if self._start is None:
                self._start = now
            rows = sum(self._listed.values())
            if rows < (ROWS if source not in self._listed else ROWS - FIRST_ONLY):
                self._listed[source] = self._listed.get(source, 0) + 1
                own = True
            else:
                own = False
                self._count += 1
                if self._count == 1:
                    t = self._timer(max(0.0, WINDOW - (now - self._start)), self.flush, (self._start,))
                    t.daemon = True
                    t.start()
                if source in self._left or len(self._left) < SOURCES:
                    self._left.add(source)
                else:
                    self._capped = True
        self._say(done)
        return own

    def flush(self, start: float | None = None) -> None:
        """Write the count of the running minute: the timer's call, for the minute that began at `start`, or the
        console's when it stops."""
        with self._lock:
            done = self._end() if start is None or start == self._start else None
        self._say(done)

    def _end(self) -> str | None:
        done = more_detail(self._count, len(self._left), self._capped) if self._count else None
        self._start, self._listed, self._left, self._count, self._capped = None, {}, set(), 0, False
        return done

    def _say(self, detail: str | None) -> None:
        if detail is None:
            return
        try:
            self._write(detail)
        except Exception as e:                 # noqa: BLE001 — a sign-in must not fail for it
            print(f"login rows: the count was not stored ({type(e).__name__}): {detail}", file=sys.stderr, flush=True)
