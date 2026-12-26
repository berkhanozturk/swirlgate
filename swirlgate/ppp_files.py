"""What an owner keeps in /etc/ppp and pppd cannot use, because it is not root (swirlgate-pppoe.service).

pppd and Debian's ip-up pass over a script they may not run, and options they may not read, and the session comes up all the
same. So nothing but a look at the modes says that a script of the owner's no longer runs. `swirlgate doctor` does that
(`ppp-hooks`), and the package's postinst once at the upgrade."""
from __future__ import annotations

import contextlib
import grp
import os
import pwd
import re
import stat
import sys
from collections.abc import Collection, Iterator
from pathlib import Path

from swirlgate import config
from swirlgate.ppp_state import USER

CONFIG = "etc/swirlgate/swirlgate.toml"
GROUP = "dip"                                       # the unit's SupplementaryGroups=
EVENTS = ("ip-pre-up", "ip-up", "ip-down", "ipv6-up", "ipv6-down")
OTHERS = ("net-init", "net-pre-up", "net-down")     # pppd's own names; Debian has none of them
RUN_PARTS_RE = re.compile(r"[A-Za-z0-9_-]+")        # the names run-parts(8) takes
READ, RUN = 4, 1


def links(root: Path) -> list[str]:
    """The ports the PPPoE sessions of the running configuration dial on; none without such a session."""
    try:
        cfg, _ = config.load(root / CONFIG)
    except (OSError, ValueError):
        return []
    return [n.link for n in cfg.networks if n.proto == "pppoe"]


def ids() -> tuple[int, set[int]] | None:
    """pppd's user and groups; None when there is no such user."""
    try:
        user = pwd.getpwnam(USER)
    except KeyError:
        return None
    groups = {user.pw_gid}
    with contextlib.suppress(KeyError):
        groups.add(grp.getgrnam(GROUP).gr_gid)
    return user.pw_uid, groups


def _allowed(path: Path, uid: int, gids: Collection[int], need: int) -> bool:
    st = path.stat()
    with contextlib.suppress(OSError):
        os.getxattr(path, "system.posix_acl_access")
        return True                                 # an access list says more than the mode: not judged
    shift = 6 if st.st_uid == uid else 3 if st.st_gid in gids else 0
    return st.st_mode >> shift & need == need


def _closed(root: Path, path: Path, uid: int, gids: Collection[int], need: int) -> Path | None:
    """What keeps pppd from `path`: the file itself, or a directory on the way to it or to where it links."""
    for p in dict.fromkeys((path, Path(os.path.realpath(path)))):
        for parent in reversed(p.parents):
            if parent.is_relative_to(root) and parent != root and not _allowed(parent, uid, gids, RUN):
                return parent
    return None if _allowed(path, uid, gids, need) else path


def _script(path: Path) -> int:
    """What it takes to run it: the interpreter of a script has to read it."""
    try:
        with path.open("rb") as f:
            return RUN if f.read(2) != b"#!" else RUN | READ
    except OSError:
        return RUN | READ


def _used(root: Path, ports: Collection[str]) -> Iterator[tuple[Path, int]]:
    ppp = root / "etc/ppp"
    for name in ("options", *(f"options.{p}" for p in ports)):
        yield ppp / name, READ
    for name in (*EVENTS, *OTHERS, *(f"{e}.local" for e in EVENTS)):
        yield ppp / name, 0
    for event in EVENTS:
        folder = ppp / f"{event}.d"
        yield folder, READ | RUN
        with contextlib.suppress(OSError):
            yield from ((folder / n, 0) for n in sorted(os.listdir(folder)) if RUN_PARTS_RE.fullmatch(n))


def passed_over(root: Path, uid: int, gids: Collection[int], ports: Collection[str]) -> list[str]:
    """The files and directories of /etc/ppp that a pppd of this user and these groups passes over."""
    out: dict[str, None] = {}
    for path, need in _used(root, ports):
        try:
            if need == 0:
                st = path.stat()
                if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
                    continue                        # no script, or one that is switched off for everybody
                need = _script(path)
            what = _closed(root, path, uid, gids, need)
        except OSError:                             # not there, or this process may not look
            continue
        if what is not None:
            out["/" + str(what.relative_to(root) if what.is_relative_to(root) else what).lstrip("/")] = None
    return list(out)


def main(root: Path = Path("/")) -> int:
    ports, who = links(root), ids()
    if ports and who and (names := passed_over(root, *who, ports)):
        print(f"swirlgate: pppd no longer runs as root, and its user {USER} may not run or read {', '.join(names)}: passed over "
              "from the next restart of the PPPoE session on; see: sudo swirlgate doctor", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
