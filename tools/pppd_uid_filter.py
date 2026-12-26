"""Write the seccomp filter pppd is started with (packaging/systemd/swirlgate-pppoe.service): a file for setpriv(1).

pppd refuses to run unless geteuid() says 0, takes options such as `plugin` only when getuid() does, and sets its uid to 0
before each hook. All it needs of root is CAP_NET_ADMIN and CAP_NET_RAW, which its unit gives to an ordinary user. So
the two calls that ask return 0, and the two that set return 0, "done", when they are asked for uid 0 or for no change,
which is all pppd ever asks for. Every other call goes to the kernel, a change to any other uid included: a hook that wants to
give its rights up before it runs something must hear that it could not. This is no protection and takes none away: files,
sockets and capabilities are judged by the kernel, by the uid the process has.

systemd cannot do it: its SystemCallFilter= takes a number to return only in a list of forbidden calls, and the unit has
a list of allowed ones.

A process of another architecture is let through unchanged; pppd then says that it must be root."""
from __future__ import annotations

import struct
import sys

LOAD, IF_EQUAL, RETURN = 0x20, 0x15, 0x06            # BPF_LD|BPF_W|BPF_ABS, BPF_JMP|BPF_JEQ|BPF_K, BPF_RET|BPF_K
NUMBER, ARCH = 0, 4                                  # offsets in struct seccomp_data
ARGS = (16, 24, 32)                                  # the low halves of the first three arguments (little endian): a uid has 32 bits
ALLOW, RETURN_ZERO = 0x7FFF0000, 0x00050000          # SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO with errno 0
SAME = 0xFFFFFFFF                                    # -1, "leave this one"
# AUDIT_ARCH_* -> getuid, geteuid, setuid, setresuid (glibc's seteuid)
CALLS = {0xC000003E: (102, 107, 105, 117),           # x86_64
         0xC00000B7: (174, 175, 146, 147)}           # aarch64


def program() -> list[tuple[int, int, int, int]]:
    """Classic BPF: (code, jump if true, jump if false, value). The jumps are written as names of places, None for the next
    instruction, and counted out at the end."""
    code: list[tuple[int, object, object, int]] = []
    places: dict[object, int] = {}

    def at(place: object) -> None:
        places[place] = len(code)

    code.append((LOAD, None, None, ARCH))
    for arch, (getuid, geteuid, setuid, setresuid) in CALLS.items():
        code.append((IF_EQUAL, None, (arch, "end"), arch))
        code.append((LOAD, None, None, NUMBER))
        code.append((IF_EQUAL, (arch, "zero"), None, getuid))
        code.append((IF_EQUAL, (arch, "zero"), None, geteuid))
        code.append((IF_EQUAL, (arch, "setuid"), None, setuid))
        code.append((IF_EQUAL, (arch, "setresuid"), (arch, "allow"), setresuid))
        at((arch, "setuid"))
        code.append((LOAD, None, None, ARGS[0]))
        code.append((IF_EQUAL, (arch, "zero"), (arch, "allow"), 0))
        at((arch, "setresuid"))
        for n, arg in enumerate(ARGS):
            code.append((LOAD, None, None, arg))
            code.append((IF_EQUAL, (arch, n), None, 0))
            code.append((IF_EQUAL, None, (arch, "allow"), SAME))
            at((arch, n))
        at((arch, "zero"))
        code.append((RETURN, None, None, RETURN_ZERO))
        at((arch, "allow"))
        code.append((RETURN, None, None, ALLOW))
        at((arch, "end"))
    code.append((RETURN, None, None, ALLOW))
    return [(op, *(0 if to is None else places[to] - i - 1 for to in (yes, no)), value)
            for i, (op, yes, no, value) in enumerate(code)]


def binary() -> bytes:
    return b"".join(struct.pack("=HBBI", *i) for i in program())


def main() -> int:
    sys.stdout.buffer.write(binary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
