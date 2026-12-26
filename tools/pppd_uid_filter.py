"""Write the seccomp filter pppd is started with (packaging/systemd/swirlgate-pppoe.service): a file for setpriv(1).

pppd refuses to run unless geteuid() says 0, takes options such as `plugin` only when getuid() does, and sets its uid to 0
before each hook. All it needs of root is CAP_NET_ADMIN and CAP_NET_RAW, which its unit gives to an ordinary user. So
these four system calls do not reach the kernel: they return 0, which is "root" from the two that ask and "done" from the
two that set. Every other call goes through. This is no protection and takes none away: files, sockets and capabilities
are judged by the kernel, by the uid the process has.

systemd cannot do it: its SystemCallFilter= takes a number to return only in a list of forbidden calls, and the unit has
a list of allowed ones.

A classic BPF program: (code, jump if true, jump if false, value), the jumps counted from the next instruction. A process of
another architecture is let through unchanged; pppd then says that it must be root."""
from __future__ import annotations

import struct
import sys

LOAD, IF_EQUAL, RETURN = 0x20, 0x15, 0x06            # BPF_LD|BPF_W|BPF_ABS, BPF_JMP|BPF_JEQ|BPF_K, BPF_RET|BPF_K
NUMBER, ARCH = 0, 4                                  # offsets in struct seccomp_data
ALLOW, RETURN_ZERO = 0x7FFF0000, 0x00050000          # SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO with errno 0
# AUDIT_ARCH_* -> getuid, geteuid, setuid, setresuid (glibc's seteuid)
CALLS = {0xC000003E: (102, 107, 105, 117),           # x86_64
         0xC00000B7: (174, 175, 146, 147)}           # aarch64


def program() -> list[tuple[int, int, int, int]]:
    out = [(LOAD, 0, 0, ARCH)]
    for arch, calls in CALLS.items():
        n = len(calls)
        out.append((IF_EQUAL, 0, n + 3, arch))
        out.append((LOAD, 0, 0, NUMBER))
        out += [(IF_EQUAL, n - i, 0, call) for i, call in enumerate(calls)]
        out += [(RETURN, 0, 0, ALLOW), (RETURN, 0, 0, RETURN_ZERO)]
    return [*out, (RETURN, 0, 0, ALLOW)]


def main() -> int:
    sys.stdout.buffer.write(b"".join(struct.pack("=HBBI", *i) for i in program()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
