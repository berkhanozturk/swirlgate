"""The reader of the notes pppd's hooks leave (swirlgate/ppp_state.py). pppd parses what the far end of the line sends, so a
note is what whoever took it over writes.

Input: the note of one session.

Expected: at most two servers, each a plain address of another machine; every other line is ignored and nothing raises."""
from __future__ import annotations

import ipaddress
import tempfile
from pathlib import Path

from swirlgate import ppp_state

_dir = tempfile.TemporaryDirectory(prefix="swirlgate-fuzz-")
ROOT = Path(_dir.name)
NOTE = ROOT / ppp_state.DIR.relative_to("/") / "ppp-wan"
NOTE.parent.mkdir(parents=True)
(ROOT / ppp_state.OPTIONS.relative_to("/") / "pppoe.options").write_text("plugin pppoe.so\nifname ppp-wan\n")


def fuzz_one(data: bytes) -> None:
    NOTE.write_bytes(data)
    sessions, ignored = ppp_state.read(ROOT)
    if len(data) <= ppp_state.LIMIT:
        assert list(sessions) == ["ppp-wan"]
    for session in sessions.values():
        assert len(session.servers) <= ppp_state.MAX_SERVERS
        for server in session.servers:
            address = ipaddress.ip_address(server)
            assert str(address) == server and not address.is_loopback and not address.is_unspecified
    assert all(isinstance(line, str) for line in ignored)


if __name__ == "__main__":
    from fuzz import engine
    engine.run("pppoe_notes")
