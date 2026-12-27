"""Two stamps that say "something changed": what the brain's `wait` tool looks at (swirlgate/mcp.py).

The agent asks the console to tell it when it is worth looking, instead of waiting out its interval. The console cannot
read Suricata's log, so somebody else has to say that there is something in it. A stamp is a file that holds two numbers
and nothing else: a counter and the epoch second of its last change. No address, no rule, no text: it says that there is
something to read, and the reading stays with the tools that have limits.

There are two, because two users write them, and each lies in a directory only its writer can write:

  ALERTS     a Suricata alert of severity 1 named an inside address. Written by `watch` below, which runs as a user of
             its own (swirlgate-alert-stamp.service).
  SIGN_INS   the console wrote a failed or refused sign-in into its audit log. Written by the console.

  watch      `python3 -m swirlgate.alert_stamp watch`: looks every second at what Suricata appended to eve.json. It
             starts at the file's end: what is older is the ordinary round's to find.
  follow     root's half, and the only thing that starts or stops that unit: it runs exactly while the brain is online
             (the unit is enabled) and Suricata is on (the unit's condition is the file NETWORKS, which an apply writes
             only then). Asked after a switch of the brain (the root helper's verb `brain-alert-watch`) and by an apply
             that changed the file. Enabled, the unit starts at boot by itself.

eve.json holds what strangers send, so a line may be anything: one that cannot be used is stepped over."""
from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from swirlgate import addon_summary, fsio, safefs

UNIT = "swirlgate-alert-stamp.service"
ALERTS = Path("/run/swirlgate-alert-stamp/stamp")
SIGN_INS = Path("/run/swirlgate-console/sign-ins")
NETWORKS = Path("/run/swirlgate/alert-networks")      # the networks behind the firewall, one a line (modules/alert_stamp.py)
EVERY = 1.0                       # seconds between two looks, and so between two changes of the stamp
STAMP = re.compile(rb"(\d{1,15}) (\d{1,15})\n?")
# A cheap look at the bytes before a line is parsed. It only leaves lines out: the parsed record decides.
SEVERE = re.compile(rb'"severity"\s*:\s*1\b')

Run = Callable[[list[str]], subprocess.CompletedProcess]
_LOCK = threading.Lock()          # the console bumps from several threads


def read(path: Path) -> tuple[int, int]:
    """(counter, when it last changed); (0, 0) for a stamp that is not there or is not one."""
    try:
        with safefs.open_log(path) as f:
            m = STAMP.fullmatch(f.read(64))
    except OSError:
        return 0, 0
    return (int(m[1]), int(m[2])) if m else (0, 0)


def bump(path: Path, now: float | None = None) -> None:
    """One change more. OSError is the caller's."""
    with _LOCK:
        fsio.atomic_write(path, f"{read(path)[0] + 1} {int(time.time() if now is None else now)}\n")


def counter(root: Path = Path("/")) -> int:
    """One number for both stamps. Neither counter goes back while the box runs (their directories outlive their
    writers), so the sum changes exactly when one of them does."""
    return sum(read(root / p.relative_to("/"))[0] for p in (ALERTS, SIGN_INS))


def networks(path: Path) -> list:
    out = []
    for line in path.read_text().splitlines():
        try:
            out.append(ipaddress.ip_network(line.strip()))
        except ValueError:
            continue                              # the header
    return out


def severe(raw: bytes, inside: list) -> bool:
    """Is this line of eve.json an alert of severity 1 from or to an inside address?"""
    if b'"alert"' not in raw or not SEVERE.search(raw):
        return False
    ev = addon_summary.event(raw)
    alert = ev.get("alert") if ev is not None and ev.get("event_type") == "alert" else None
    if not isinstance(alert, dict) or type(alert.get("severity")) is not int or alert["severity"] != 1:
        return False
    for key in ("src_ip", "dest_ip"):
        text = addon_summary._addr(ev.get(key))
        if text is not None:
            ip = ipaddress.ip_address(text)
            if any(ip.version == n.version and ip in n for n in inside):
                return True
    return False


def end_of(path: Path) -> dict:
    """The cursor that skips what the log holds already; {} (from the top) for a log that is not there yet."""
    try:
        st = safefs.stat_log(path)
    except OSError:
        return {}
    return {"ino": st.st_ino, "off": st.st_size}


class Watch:
    def __init__(self, eve: Path, stamp: Path, inside: Iterable) -> None:
        self.eve, self.stamp, self.inside = eve, stamp, list(inside)
        self.cur = end_of(eve)
        self.owed = False                         # seen, but the stamp could not be written yet
        self._failed = False

    def look(self, now: float | None = None) -> bool:
        """One look; True when the stamp changed. However many alerts it found, that is one change."""
        lines, self.cur = addon_summary.read_appended(self.eve, self.cur)
        self.owed = self.owed or any(severe(raw, self.inside) for raw in lines)
        if not self.owed:
            return False
        try:
            bump(self.stamp, now)
        except OSError as e:
            if not self._failed:                  # tried again at every look, said once
                print(f"<3>the stamp could not be written: {e.strerror or e}", file=sys.stderr, flush=True)
            self._failed = True
            return False
        self.owed = self._failed = False
        return True


def online(root: Path = Path("/")) -> bool:
    """Is a brain paired and switched online? From the console's database, which its own user owns: opened read-only
    and never through a link. sqlite3.Error is the caller's."""
    from swirlgate import db
    path = root / str(db.state_dir()).lstrip("/") / "swirlgate.db"
    if not os.path.lexists(path):
        return False                              # no console yet, so no brain
    conn = safefs.sqlite_ro(path)
    try:
        row = conn.execute("SELECT online FROM brain WHERE id = 1").fetchone()
    finally:
        conn.close()
    return row is not None and bool(row[0])


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60)


def follow(run: Run = _system_run, root: Path = Path("/"), changed: bool = False) -> str | None:
    """Bring the unit to what the brain's switch and the running configuration say. `changed`: the networks it reads at
    its start are others now, so one that runs starts again. Returns what went wrong, or None.

    With Suricata off the start is skipped by the unit's condition, and systemd calls that a success; a restart then
    stops the one that runs."""
    try:
        cmds = ([["enable", UNIT], ["restart" if changed else "start", UNIT]] if online(root)
                else [["disable", "--now", UNIT]])
        for args in cmds:
            r = run(["systemctl", *args])
            if r.returncode != 0:
                return f"systemctl {' '.join(args)}: {' '.join((r.stderr or r.stdout or 'failed').split())[-200:]}"
    except (OSError, sqlite3.Error, subprocess.SubprocessError) as e:
        return f"{UNIT} was left as it is: {type(e).__name__}: {e}"
    return None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv in (["follow"], ["follow", "--changed"]):
        why = follow(changed=len(argv) == 2)
        if why:
            print(why, file=sys.stderr)
        return 1 if why else 0
    if argv != ["watch"]:
        print("usage: python3 -m swirlgate.alert_stamp watch | follow [--changed]", file=sys.stderr)
        return 2
    w = Watch(addon_summary.EVE, ALERTS, networks(NETWORKS))
    while True:
        w.look()
        time.sleep(EVERY)


if __name__ == "__main__":
    sys.exit(main())
