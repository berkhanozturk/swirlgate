"""The readers of dnsmasq's lease file, with the host names the DHCP clients chose (swirlgate/status.py, leases.py, canary.py,
metrics_snapshot.py).

Input: the lease file.

Expected: a line that is no lease is skipped, whatever its bytes; nothing raises. A name that goes into a message is one
short printable line. Dropping the leases of a removed network changes no other byte of the file."""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from swirlgate import canary, config, leases, metrics_snapshot, status

_dir = tempfile.TemporaryDirectory(prefix="swirlgate-fuzz-")
ROOT = Path(_dir.name)
FILE = ROOT / status.LEASE_FILE
FILE.parent.mkdir(parents=True)
CONFIG = config.Config(networks=[config.Network(name="lan", ports=["nic1"], zone="lan", address="192.0.2.1/24")])
POOL = {"network": "lan", "subnet": "192.0.2.0/24", "start": 100, "size": 100}
NOW = 1_700_000_000.0


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(argv, 3 if "is-active" in argv else 0, "", "")


def fuzz_one(data: bytes) -> None:
    FILE.write_bytes(data)
    for lease in status.leases(ROOT, CONFIG):
        name = canary.device_name(CONFIG, ROOT, lease.ip, lease.mac)
        assert name is None or (name.isprintable() and 0 < len(name) <= 40)
    metrics_snapshot.dhcp(ROOT, [POOL], NOW)
    dropped, failed = leases.prune(CONFIG, ROOT, _run)
    assert not failed
    "\n".join(dropped).encode()                 # they are printed
    if not dropped:
        assert FILE.read_bytes() == data
    assert leases.prune(CONFIG, ROOT, _run) == ([], [])


if __name__ == "__main__":
    from fuzz import engine
    engine.run("dhcp_leases")
