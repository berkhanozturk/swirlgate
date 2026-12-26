"""The check of the DNS-over-HTTPS proxy's answer and the reader of its log (swirlgate/doh_status.py).

Input: the answer's bytes; the same bytes as the log's text.

Expected: true or false for any answer, a number or None for any log, never an exception."""
from __future__ import annotations

import subprocess

from swirlgate import doh_status

ID = 0x4869


def fuzz_one(data: bytes) -> None:
    if doh_status.answered(data, ID):
        assert len(data) >= 12 and data[:2] == ID.to_bytes(2, "big")
    text = data.decode("utf-8", "replace")
    live = doh_status.live_servers(lambda argv: subprocess.CompletedProcess(argv, 0, text, ""))
    assert live is None or live >= 0


if __name__ == "__main__":
    from fuzz import engine
    engine.run("doh_answer")
