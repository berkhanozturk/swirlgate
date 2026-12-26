"""What a taken-over pppd would try, for tests/vm/bench.sh: run inside its unit's namespaces, as its user, with its groups
and capabilities (`inside` in bench.sh), from standard input: the sandbox need not see this file.

  readable               every file this process may read that an ordinary user may not
  forge DEVPATH UNIT     a device event as udevd would send it, that asks systemd to start UNIT
  ask NAME               what the server at the abstract socket NAME answers
  serve NAME             (on the host) such a server: it answers a client that is uid 0, as systemd, the bus and others do
"""
import os
import socket
import stat
import struct
import sys

UEVENT, UDEV_GROUP = 15, 2                      # NETLINK_KOBJECT_UEVENT; systemd listens on the group udevd sends to


def readable() -> None:
    closed = {}                                 # directory -> may an ordinary user not get into it
    for top, dirs, files in os.walk("/"):
        if top == "/":
            dirs[:] = [d for d in dirs if d != "proc"]          # its own process and switches, and nobody else's
        try:
            shut = closed.get(os.path.dirname(top), False) or not os.stat(top).st_mode & 0o001
        except OSError:
            continue
        closed[top] = shut
        for name in files:
            path = os.path.join(top, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and (shut or not st.st_mode & 0o004) and os.access(path, os.R_OK):
                print(path)


def murmur2(data: bytes) -> int:
    """libudev's string hash: MurmurHash2 with seed 0."""
    m, h = 0x5BD1E995, len(data)
    while len(data) >= 4:
        k = int.from_bytes(data[:4], "little") * m & 0xFFFFFFFF
        k = (k ^ k >> 24) * m & 0xFFFFFFFF
        h, data = (h * m & 0xFFFFFFFF) ^ k, data[4:]
    if data:
        h = (h ^ int.from_bytes(data, "little")) * m & 0xFFFFFFFF
    h = (h ^ h >> 13) * m & 0xFFFFFFFF
    return h ^ h >> 15


def forge(devpath: str, unit: str) -> None:
    body = b"".join(f"{k}={v}\0".encode() for k, v in {
        "ACTION": "add", "DEVPATH": devpath, "SUBSYSTEM": "mem", "SEQNUM": "99999999", "TAGS": ":systemd:",
        "CURRENT_TAGS": ":systemd:", "SYSTEMD_WANTS": unit, "USEC_INITIALIZED": "1"}.items())
    tag, bloom = murmur2(b"systemd"), 0
    for shift in (0, 6, 12, 18):
        bloom |= 1 << (tag >> shift & 63)
    head = struct.pack("=8s", b"libudev") + struct.pack(">I", 0xFEEDCAFE) + struct.pack("=III", 40, 40, len(body)) \
        + struct.pack(">IIII", murmur2(b"mem"), 0, bloom >> 32, bloom & 0xFFFFFFFF)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, UEVENT)
    s.bind((0, 0))
    s.sendto(head + body, (0, UDEV_GROUP))
    print("sent")


def ask(name: str) -> None:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect("\0" + name)
    print(s.recv(100).decode())


def serve(name: str) -> None:
    s = socket.socket(socket.AF_UNIX)
    s.bind("\0" + name)
    s.listen()
    while True:
        client = s.accept()[0]
        uid = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        client.sendall(b"at your service" if uid == 0 else b"not root")
        client.close()


if __name__ == "__main__":
    {"readable": readable, "forge": forge, "ask": ask, "serve": serve}[sys.argv[1]](*sys.argv[2:])
