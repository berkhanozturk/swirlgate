"""The brain's long poll: "tell me when something changed, or after that many seconds" (the `wait` tool, mcp.py).

What changed is a number (swirlgate/alert_stamp.py), so a waiting call reads nothing but two small files and the brain's
own row, twice a second. Each call the console answers has a worker thread to itself, and a waiting one keeps its
thread. So there is one waiter at a time for a client (a second call ends the first), and every waiter ends when the
console begins to stop: swirlgate/web/serve.py calls `stop` before it waits for the open requests."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Hashable

SECONDS_MAX = 25                  # under the agent's 30 s for an answer, and under anybody's patience for a stop
LOOK_EVERY = 0.5

_lock = threading.Lock()
_waiting: dict[Hashable, threading.Event] = {}      # client -> what ends its wait
_stopping = False


def start() -> None:
    """The console starts: calls may wait."""
    global _stopping
    with _lock:
        _stopping = False


def stop() -> None:
    """The console begins to stop: every waiting call answers now, and no later one waits."""
    global _stopping
    with _lock:
        _stopping = True
        for end in _waiting.values():
            end.set()


def wait(client: Hashable, seconds: int, after: int, counter: Callable[[], int], online: Callable[[], bool],
         clock: Callable[[], float] = time.monotonic) -> dict:
    """{"changed", "counter"}: at once when the counter is another than `after`; else when it changes, or unchanged when
    the time is over, the client calls again, its brain is switched offline or the console stops."""
    deadline = clock() + seconds
    end = threading.Event()
    with _lock:
        before = _waiting.get(client)
        if before is not None:
            before.set()
        _waiting[client] = end
        if _stopping:
            end.set()
    try:
        while True:
            now = counter()
            if now != after and not end.is_set():
                return {"changed": True, "counter": now}
            left = deadline - clock()
            if left <= 0 or end.is_set() or not online():
                # The caller's own number: a change that this answer does not tell of is still news to its next call
                return {"changed": False, "counter": after}
            end.wait(min(LOOK_EVERY, left))
    finally:
        with _lock:
            if _waiting.get(client) is end:
                del _waiting[client]
