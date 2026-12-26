"""What an owner keeps in /etc/ppp for root alone: pppd, which is not root, passes over it, and the box says so."""
import os
from pathlib import Path

import pytest

from swirlgate import doctor, ppp_files
from tests.test_doctor import put

PPPD = (64123, {64123, 64124})          # nobody on the machine the tests run on: the files' "others"
CONFIG = """[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"

[[network]]
name = "wan"
ports = ["lan1"]
zone = "wan"
proto = "pppoe"
username = "user"

[[zone]]
name = "wan"
"""


@pytest.fixture
def root(tmp_path):
    """/etc/ppp as Debian's package and swirlgate's leave it."""
    put(tmp_path, ppp_files.CONFIG, CONFIG)
    ppp = tmp_path / "etc/ppp"
    for name in (*ppp_files.EVENTS, "ip-up.d/swirlgate-uplink-dns", "ip-up.d/chrony", "ip-up.d/0000usepeerdns.swirlgate.disabled"):
        put(tmp_path, f"etc/ppp/{name}", "#!/bin/sh\n")
        (ppp / name).chmod(0o755)
    for event in ppp_files.EVENTS:
        (ppp / f"{event}.d").mkdir(exist_ok=True)
        (ppp / f"{event}.d").chmod(0o755)
    put(tmp_path, "etc/ppp/options", "lock\n")
    for name, mode in (("options", 0o644), (".", 0o755), ("..", 0o755)):
        (ppp / name).chmod(mode)
    for name in ("chap-secrets", "pap-secrets"):        # pppd as a client that is given its password reads neither
        put(tmp_path, f"etc/ppp/{name}", "x")
        (ppp / name).chmod(0o600)
    (ppp / "peers").mkdir(mode=0o700)
    return tmp_path


def script(root: Path, name: str, mode: int, text: str = "#!/bin/sh\n") -> None:
    put(root, f"etc/ppp/{name}", text)
    (root / "etc/ppp" / name).chmod(mode)


def test_the_packages_own_files_are_no_finding(root):
    assert ppp_files.passed_over(root, *PPPD, ["lan1"]) == []
    assert doctor.check_ppp_hooks(root, PPPD).level == "ok"


@pytest.mark.parametrize("name", ["ip-up.d/mine", "ip-down.d/mine", "ip-pre-up.d/mine", "ipv6-up.d/mine", "ipv6-down.d/mine",
                                  "ip-up.local", "ip-down.local", "ipv6-up.local", "ip-up", "net-pre-up"])
@pytest.mark.parametrize("mode", [0o700, 0o750, 0o711], ids=oct)
def test_a_script_pppds_user_may_not_run_is_named(root, name, mode):
    script(root, name, mode)
    c = doctor.check_ppp_hooks(root, PPPD)
    assert c.level == "warn" and c.detail.endswith(f": /etc/ppp/{name}") and c.key == f"ppp-hooks:/etc/ppp/{name}"


def test_what_is_switched_off_or_fine_as_it_is_is_no_finding(root):
    script(root, "ip-up.d/off", 0o600)                  # for nobody to run
    script(root, "ip-up.d/mine.bak", 0o700)             # a name run-parts does not take
    script(root, "ip-up.d/program", 0o711, "\x7fELF")   # no interpreter has to read it
    script(root, "ip-up.d/ours", 0o750)
    gid = (root / "etc/ppp/ip-up.d/ours").stat().st_gid
    assert ppp_files.passed_over(root, 64123, {gid}, ["lan1"]) == []


@pytest.mark.parametrize("name", ["options", "options.lan1"])
def test_options_pppds_user_may_not_read_are_named(root, name):
    script(root, name, 0o600, "mtu 1400\n")
    assert ppp_files.passed_over(root, *PPPD, ["lan1"]) == [f"/etc/ppp/{name}"]
    if name != "options":
        assert ppp_files.passed_over(root, *PPPD, ["lan2"]) == []         # another port's: no session reads it


def test_a_closed_directory_is_named_once_and_so_is_one_on_the_way_to_a_links_target(root):
    folder = root / "etc/ppp/ip-up.d"
    folder.chmod(0o750)
    assert ppp_files.passed_over(root, *PPPD, ["lan1"]) == ["/etc/ppp/ip-up.d"]
    folder.chmod(0o755)
    put(root, "opt/mine/hook", "#!/bin/sh\n")
    (root / "opt/mine/hook").chmod(0o755)
    (root / "opt").chmod(0o755)
    (root / "opt/mine").chmod(0o700)
    (folder / "mine").symlink_to(root / "opt/mine/hook")
    assert ppp_files.passed_over(root, *PPPD, ["lan1"]) == ["/opt/mine"]


def test_only_a_box_with_a_pppoe_uplink_is_looked_at(root, capsys, monkeypatch):
    script(root, "ip-up.d/mine", 0o700)
    monkeypatch.setattr(ppp_files, "ids", lambda: PPPD)
    assert ppp_files.main(root) == 0
    said = capsys.readouterr().err.splitlines()
    assert len(said) == 1 and "/etc/ppp/ip-up.d/mine" in said[0]
    (root / ppp_files.CONFIG).unlink()
    assert ppp_files.main(root) == 0 and capsys.readouterr().err == ""
    assert doctor.check_ppp_hooks(root, PPPD).level == "skip"


def test_an_upgrade_says_it_once():
    postinst = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    assert postinst.count("-m swirlgate.ppp_files || true") == 1
    assert os.path.exists(ppp_files.__file__)
