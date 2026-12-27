"""The units that read what the network sends stay sandboxed, and doctor notices one that is not."""
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

from swirlgate import doctor, ppp_state

SYSTEMD = Path(__file__).resolve().parent.parent / "packaging/systemd"
_spec = importlib.util.spec_from_file_location("pppd_uid_filter", SYSTEMD.parent.parent / "tools/pppd_uid_filter.py")
pppd_uid_filter = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pppd_uid_filter)

PPPD = {"CAP_NET_ADMIN", "CAP_NET_RAW"}
DNSMASQ = {"CAP_NET_BIND_SERVICE", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SETUID", "CAP_SETGID"}
def _pinned() -> dict[str, dict[str, str]]:
    pppd = {
        "ReadWritePaths": "/proc/sys/net", "ReadOnlyPaths": "/proc/sys",
        "TemporaryFileSystem": "/run:mode=1777,size=1M,nr_inodes=256,nodev,nosuid,noexec /var/log:ro,mode=0755 /root:ro,mode=0755",
        "BindPaths": "/run/swirlgate/uplink-dns -/var/log/ppp-ipupdown.log", "AmbientCapabilities": "CAP_NET_ADMIN CAP_NET_RAW",
        "BindReadOnlyPaths": "-/run/swirlgate/pppoe.options /run/systemd/journal/dev-log /dev /sys "
                             "-%d/pppoe.secret:/etc/swirlgate/pppoe.secret", "PrivatePIDs": "yes",
        "InaccessiblePaths": "-/etc/ppp/peers -/etc/chatscripts",
        "RestrictAddressFamilies": "AF_PPPOX AF_PACKET AF_NETLINK AF_INET AF_INET6 AF_UNIX",
        "SystemCallFilter": "@system-service", "DevicePolicy": "strict",
        "DeviceAllow": "/dev/ppp rw /dev/null rw /dev/zero rw /dev/full rw /dev/random r /dev/urandom r",
    }
    template = pppd | {"BindReadOnlyPaths": "-/run/swirlgate/pppoe-%i.options /run/systemd/journal/dev-log /dev /sys "
                                            "-%d/pppoe.secret:/etc/swirlgate/pppoe-%i.secret"}
    dnsmasq = {"RestrictAddressFamilies": "AF_INET AF_INET6 AF_NETLINK AF_UNIX AF_PACKET",
               "SystemCallFilter": "@system-service", "PrivateDevices": "yes"}
    closed = "-/run/systemd/private -/run/dbus/system_bus_socket"
    plain = {"RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX AF_NETLINK", "SystemCallFilter": "@system-service",
             "PrivateDevices": "yes", "InaccessiblePaths": closed, "ReadOnlyPaths": "-/var/log/journal"}
    nut = {"SystemCallFilter": "@system-service|~@privileged @resources", "AmbientCapabilities": ""}
    exporter = {"RestrictAddressFamilies": "AF_INET", "SystemCallFilter": "@system-service|~@privileged @resources",
                "PrivateDevices": "yes", "DynamicUser": "yes", "InaccessiblePaths": "-/var/lib/swirlgate -/etc/swirlgate",
                "TemporaryFileSystem": "/run/swirlgate:ro", "BindReadOnlyPaths": "/run/swirlgate/metrics"}
    return {
        "swirlgate-pppoe.service": pppd, "swirlgate-pppoe@*.service": template,
        "swirlgate-dnsmasq.service": dnsmasq | {"ReadWritePaths": "/var/lib/swirlgate /run/swirlgate"},
        "swirlgate-dnsmasq-policy@*.service": dnsmasq | {"ReadWritePaths": "/var/lib/swirlgate"},
        "swirlgate-netflow.service": {
            "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET", "SystemCallFilter": "@system-service",
            "PrivateDevices": "yes", "DynamicUser": "yes", "AmbientCapabilities": "CAP_NET_RAW",
            "RuntimeDirectory": "swirlgate-netflow"},
        "swirlgate-mdns.service": {"RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX AF_NETLINK",
                                   "SystemCallFilter": "@system-service chroot", "PrivateDevices": "yes",
                                   "RuntimeDirectory": "avahi-daemon"},
        "crowdsec.service": plain | {"ReadWritePaths": "/var/lib/crowdsec /etc/crowdsec /var/log"},
        "crowdsec-firewall-bouncer.service": plain | {"ReadWritePaths": "/var/log"},
        "swirlgate-suricata.service": {
            "ReadWritePaths": "/var/log/suricata", "InaccessiblePaths": "-/var/lib/suricata/update",
            "RestrictAddressFamilies": "AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6", "PrivateDevices": "yes",
            "SystemCallFilter": "@system-service|~@privileged @resources",
            "AmbientCapabilities": "CAP_NET_ADMIN CAP_NET_RAW", "RuntimeDirectory": "suricata"},
        "swirlgate-node-exporter.service": exporter,
        "swirlgate-metrics.service": exporter | {"RuntimeDirectory": "swirlgate-metrics-exporter"},
        "swirlgate-zeek.service": {
            "ReadWritePaths": "/opt/zeek/spool /opt/zeek/logs", "PrivateDevices": "yes",
            "RestrictAddressFamilies": "AF_PACKET AF_INET AF_INET6 AF_UNIX AF_NETLINK",
            "SystemCallFilter": "@system-service|~@privileged", "AmbientCapabilities": "CAP_NET_RAW"},
        "swirlgate-ups-driver.service": nut | {
            "DevicePolicy": "closed", "DeviceAllow": "char-usb_device rw", "RestrictAddressFamilies": "AF_UNIX AF_NETLINK",
            "RuntimeDirectory": "nut"},
        "swirlgate-upsd.service": nut | {
            "PrivateDevices": "yes", "RestrictAddressFamilies": "AF_UNIX AF_INET", "RuntimeDirectory": "nut swirlgate-upsd"},
        "swirlgate-upsmon.service": nut | {
            "PrivateDevices": "yes", "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            "RuntimeDirectory": "nut swirlgate-upsmon swirlgate-ups swirlgate-ups-events"},
        "swirlgate-unbound.service": {
            "InaccessiblePaths": closed, "BindReadOnlyPaths": "/run/swirlgate/unbound:/etc/unbound",
            "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX AF_NETLINK", "PrivateDevices": "yes",
            "SystemCallFilter": "@system-service|~@privileged @resources", "AmbientCapabilities": ""},
        # what notices a severe alert for the brain: no address family at all, one directory to write
        "swirlgate-alert-stamp.service": {
            "TemporaryFileSystem": "/run:ro", "BindPaths": "/run/swirlgate-alert-stamp",
            "BindReadOnlyPaths": "/run/swirlgate/alert-networks", "RuntimeDirectory": "swirlgate-alert-stamp",
            "InaccessiblePaths": "-/etc/swirlgate -/var/lib/swirlgate -/var/lib/swirlagent -/var/lib/suricata",
            "RestrictAddressFamilies": "none", "PrivateDevices": "yes",
            "SystemCallFilter": "@system-service|~@privileged @resources", "AmbientCapabilities": ""},
        # the brain's agent: of /run and /var it has the console's socket for it, systemd's notify socket and its state
        "swirlagent.service": {
            "TemporaryFileSystem": "/run:ro /var:ro /tmp:ro /dev/shm:ro",
            "BindReadOnlyPaths": "/run/swirlgate-console /run/systemd/notify", "BindPaths": "/var/lib/swirlagent",
            "InaccessiblePaths": "-/etc/swirlgate -/etc/crowdsec -/etc/suricata -/etc/nut -/etc/wireguard -/etc/ppp "
                                 "-/etc/openvpn -/etc/swanctl -/etc/ipsec.d -/etc/ssh -/etc/sudoers.d -/etc/systemd/network "
                                 "-/etc/chrony -/opt -/boot -/srv -/mnt -/media -/sys /proc",      # /proc/<pid>/net: the box's own tables
            "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX", "PrivateDevices": "yes",
            "SystemCallFilter": "@system-service|~@privileged @resources", "AmbientCapabilities": ""},
    }


PINNED = _pinned()
UNITS = [   # the file, the doctor table's name for it, the bounding set it declares
    ("swirlgate-pppoe.service", "swirlgate-pppoe.service", PPPD),
    ("swirlgate-pppoe@.service", "swirlgate-pppoe@*.service", PPPD),
    ("swirlgate-dnsmasq.service", "swirlgate-dnsmasq.service", DNSMASQ),
    ("swirlgate-dnsmasq-policy@.service", "swirlgate-dnsmasq-policy@*.service", DNSMASQ),
    ("swirlgate-netflow.service", "swirlgate-netflow.service", {"CAP_NET_RAW"}),
    ("swirlgate-mdns.service", "swirlgate-mdns.service", {"CAP_CHOWN", "CAP_SETGID", "CAP_SETUID", "CAP_SYS_CHROOT"}),
    ("crowdsec.service.d/50-swirlgate.conf", "crowdsec.service", {"CAP_DAC_READ_SEARCH"}),
    ("crowdsec-firewall-bouncer.service.d/50-swirlgate.conf", "crowdsec-firewall-bouncer.service", {"CAP_NET_ADMIN"}),
    ("swirlgate-suricata.service", "swirlgate-suricata.service", {"CAP_NET_ADMIN", "CAP_NET_RAW"}),
    ("swirlgate-zeek.service", "swirlgate-zeek.service", {"CAP_NET_RAW"}),
    ("swirlgate-ups-driver.service", "swirlgate-ups-driver.service", set()),
    ("swirlgate-upsd.service", "swirlgate-upsd.service", set()),
    ("swirlgate-upsmon.service", "swirlgate-upsmon.service", set()),
    ("swirlgate-unbound.service", "swirlgate-unbound.service", set()),
    ("swirlgate-node-exporter.service", "swirlgate-node-exporter.service", set()),
    ("swirlgate-metrics.service", "swirlgate-metrics.service", set()),
    ("swirlgate-alert-stamp.service", "swirlgate-alert-stamp.service", set()),
    ("../agent/swirlagent.service", "swirlagent.service", set()),       # in the agent's own package
]
JOBS = [    # the same for the short jobs, which doctor reads from systemd
    ("swirlgate-logtrim.service", "swirlgate-logtrim.service", {"CAP_DAC_OVERRIDE", "CAP_SYS_PTRACE"}),
    ("swirlgate-addon-summary.service", "swirlgate-addon-summary.service", {"CAP_DAC_READ_SEARCH", "CAP_CHOWN"}),
    ("swirlgate-priv-ro@.service", "swirlgate-priv-ro@doctor.service",
     {"CAP_DAC_READ_SEARCH", "CAP_NET_ADMIN", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SETUID", "CAP_SETGID",
      "CAP_SETPCAP", "CAP_KILL"}),
    ("swirlgate-suricata-update.service", "swirlgate-suricata-update.service", set()),
    ("swirlgate-backup.service", "swirlgate-backup.service", {"CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_CHOWN"}),
    ("swirlgate-ups-event.service", "swirlgate-ups-event.service", set()),
    ("swirlgate-ups-shutdown.service", "swirlgate-ups-shutdown.service", {"CAP_DAC_OVERRIDE", "CAP_SYS_BOOT"}),
    ("swirlgate-metrics-snapshot.service", "swirlgate-metrics-snapshot.service", set()),
]
TABLE = doctor.SANDBOXED_UNITS | doctor.SANDBOXED_JOBS


def settings(path: Path, key: str) -> list[str]:
    """The values of `key` under [Service]; the same key anywhere else would do nothing."""
    found, section = [], None
    for line in path.read_text().splitlines():
        if line.startswith("["):
            section = line
        elif line.startswith(key + "="):
            assert section == "[Service]", f"{path.name}: {key} is under {section}"
            found.append(line.split("=", 1)[1].strip())
    return found


def words(path: Path, key: str) -> set[str]:
    return {w for value in settings(path, key) for w in value.split()}


@pytest.mark.parametrize("file,unit,caps", UNITS + JOBS, ids=[u[1] for u in UNITS + JOBS])
def test_the_unit_keeps_its_sandbox(file, unit, caps):
    path = SYSTEMD / file
    declared: set[str] = set()
    for value in settings(path, "CapabilityBoundingSet"):       # an empty assignment resets the list
        assert not value.startswith("~")
        declared = declared | set(value.split()) if value else set()
    assert settings(path, "CapabilityBoundingSet") and declared == caps
    assert settings(path, "NoNewPrivileges") == ["yes"]
    assert settings(path, "ProtectSystem") == ["strict"]
    names = [c.removeprefix("CAP_").lower() for c in caps]
    assert TABLE[unit][1] == sum(1 << doctor.CAP_NAMES.index(n) for n in names)


@pytest.mark.parametrize("file,unit,caps", UNITS, ids=[u[1] for u in UNITS])
def test_the_unit_keeps_its_paths_and_filters(file, unit, caps):
    path, want = SYSTEMD / file, PINNED[unit]
    for key in ("ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "RestrictAddressFamilies", "BindPaths",
                "BindReadOnlyPaths", "TemporaryFileSystem", "DeviceAllow"):
        assert words(path, key) == set(want.get(key, "").split()), key
    for key in ("SystemCallFilter", "DevicePolicy", "PrivateDevices", "DynamicUser", "AmbientCapabilities", "PrivatePIDs",
                "RuntimeDirectory"):
        assert settings(path, key) == (want[key].split("|") if key in want else []), key       # "|": one line each


@pytest.mark.parametrize("name", ["swirlgate-pppoe.service", "swirlgate-pppoe@.service"])
def test_pppd_is_asked_to_end_and_waited_for(name):
    assert settings(SYSTEMD / name, "ExecStop") == ["+/usr/lib/swirlgate/pppd-stop"]
    script = SYSTEMD.parent / "lib/pppd-stop"
    assert script.stat().st_mode & 0o111
    assert "packaging/lib/pppd-stop" in (SYSTEMD.parent / "build-deb.sh").read_text()
    subprocess.run(["sh", "-n", str(script)], check=True)


@pytest.mark.parametrize("name", ["swirlgate-pppoe.service", "swirlgate-pppoe@.service"])
def test_pppd_runs_nothing_outside_its_sandbox_and_writes_no_file_of_servers(name):
    path = SYSTEMD / name
    assert [k for k in ("ExecStartPre", "ExecStartPost", "ExecStopPost", "StateDirectory") if settings(path, k)] == []
    (start,) = settings(path, "ExecStart")
    assert start.split()[:7] == ["/usr/bin/setpriv", "--seccomp-filter", "/usr/lib/swirlgate/pppd-uid.bpf",
                                 "/usr/sbin/pppd", "nodetach", "nolog", "noresolvconf"]


@pytest.mark.parametrize("name,secret", [("swirlgate-pppoe.service", "pppoe"), ("swirlgate-pppoe@.service", "pppoe-%i")])
def test_pppd_is_a_user_of_its_own_and_is_handed_its_password(name, secret):
    path = SYSTEMD / name
    assert settings(path, "User") == settings(path, "Group") == [ppp_state.USER]
    assert settings(path, "SupplementaryGroups") == ["dip"]             # who may run Debian's pppd
    assert settings(path, "LoadCredential") == [f"pppoe.secret:/etc/swirlgate/{secret}.secret"]
    unit = path.read_text().split("[Service]")[0]
    for key in ("After", "Wants"):
        assert "swirlgate-pppd-prepare.service" in re.search(rf"^{key}=(.*)$", unit, re.M)[1].split()


def test_what_pppds_user_finds_open_to_it():
    """The notes' directory stays root's: a session an older version started is uid 0 without the right to write in a
    directory of anybody else. systemd would give one of RuntimeDirectory= to the unit's user."""
    packaging = SYSTEMD.parent
    lines = [ln.split() for ln in (packaging / "tmpfiles/swirlgate-pppd.conf").read_text().splitlines() if not ln.startswith("#")]
    assert ["d", str(ppp_state.DIR), "0775", "root", ppp_state.USER, "-"] in lines
    assert ["z", "/dev/ppp", "0660", "root", ppp_state.USER, "-"] in lines
    rule = (packaging / "udev/60-swirlgate-ppp.rules").read_text()      # and when the module is loaded by the first dial
    assert f'GROUP="{ppp_state.USER}", MODE="0660", OPTIONS+="static_node=ppp"' in rule
    assert not [f.name for f in SYSTEMD.glob("*") if f.is_file() and "swirlgate/uplink-dns" in words(f, "RuntimeDirectory")]
    build, postinst = (packaging / "build-deb.sh").read_text(), (packaging / "debian/postinst").read_text()
    for shipped in ("packaging/tmpfiles/swirlgate-pppd.conf", "packaging/udev/60-swirlgate-ppp.rules", "packaging/sysusers/swirlgate-ppp.conf",
                    "tools/pppd_uid_filter.py"):
        assert shipped in build
    made = postinst.index(f"systemd-sysusers {ppp_state.USER}.conf")
    assert made < postinst.index("udevadm control --reload") < postinst.index("systemctl restart swirlgate-uplink-dns.path")


def test_pppds_user_has_one_definition_and_is_made_again_before_a_session_that_has_none():
    """An upgrade cut off between unpack and configure leaves the new unit and no user."""
    packaging = SYSTEMD.parent
    (line,) = [ln for ln in (packaging / "sysusers/swirlgate-ppp.conf").read_text().splitlines() if not ln.startswith("#")]
    assert line == f'u {ppp_state.USER} - "swirlgate PPPoE" /nonexistent /usr/sbin/nologin'
    postinst = (packaging / "debian/postinst").read_text().replace("\\\n", " ")
    assert not [ln for ln in postinst.splitlines() if "adduser" in ln.split("#")[0] and ppp_state.USER in ln]
    prepare = SYSTEMD / "swirlgate-pppd-prepare.service"
    assert settings(prepare, "ExecStart") == ["-/usr/bin/systemd-sysusers /usr/lib/sysusers.d/swirlgate-ppp.conf",
                                              "/usr/bin/systemd-tmpfiles --create /usr/lib/tmpfiles.d/swirlgate-pppd.conf"]
    assert "/etc" in words(prepare, "ReadWritePaths")                  # systemd-sysusers writes there


def _answer(arch, number, *args):
    """What the filter says to one call: the program run as the kernel would."""
    f, at, held = pppd_uid_filter, 0, 0
    data = {f.NUMBER: number, f.ARCH: arch} | dict(zip(f.ARGS, (*args, 0, 0, 0)))
    while True:
        code, yes, no, value = f.program()[at]
        at += 1
        if code == f.LOAD:
            held = data[value]
        elif code == f.IF_EQUAL:
            at += yes if held == value else no
        else:
            return value


@pytest.mark.parametrize("arch,getuid,geteuid,setuid,setresuid", [(0xC000003E, 102, 107, 105, 117), (0xC00000B7, 174, 175, 146, 147)],
                         ids=["x86_64", "aarch64"])
def test_the_filter_answers_the_calls_about_the_uid_and_lets_every_other_through(arch, getuid, geteuid, setuid, setresuid):
    zero, allow, same = 0x00050000, 0x7FFF0000, 0xFFFFFFFF
    assert {n for n in range(600) if _answer(arch, n) == zero} == {getuid, geteuid, setuid, setresuid}
    assert {_answer(arch, n) for n in range(600)} == {zero, allow}
    assert {_answer(0x40000003, n) for n in range(600)} == {allow}              # another architecture
    assert _answer(arch, setuid, 65534) == _answer(arch, setuid, same) == allow
    for uids in ((0, 0, 0), (same, 0, same), (same, same, same)):
        assert _answer(arch, setresuid, *uids) == zero
    for uids in ((65534, 65534, 65534), (same, 65534, same), (0, 0, 65534), (65534, 0, 0)):
        assert _answer(arch, setresuid, *uids) == allow


UNDER_THE_FILTER = """
import ctypes, os, sys
if os.getuid() == 0:                        # a build as root: what is asked below must not be allowed to it
    os.setgroups([]); os.setresgid(65534, 65534, 65534); os.setresuid(65534, 65534, 65534)
code = sys.stdin.buffer.read()
class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("code", ctypes.c_char_p)]
libc = ctypes.CDLL(None, use_errno=True)
zero = ctypes.c_ulong(0)
assert libc.prctl(38, ctypes.c_ulong(1), zero, zero, zero) == 0                                         # PR_SET_NO_NEW_PRIVS
assert libc.prctl(22, ctypes.c_ulong(2), ctypes.byref(Program(len(code) // 8, code)), zero, zero) == 0    # PR_SET_SECCOMP
def says(call, *args):
    try:
        call(*args)
    except PermissionError:
        return "refused"
    return "done"
real = [line.split()[1] != "0" for line in open("/proc/self/status") if line.startswith("Uid:")]
print(os.getuid(), os.geteuid(), says(os.setuid, 0), says(os.seteuid, 0), says(os.setresuid, 0, 0, 0),
      says(os.setuid, 65533), says(os.seteuid, 65533), says(os.setresuid, 65533, 65533, 65533), real)
"""


def test_a_process_under_the_filter_is_told_it_is_root_and_is_refused_any_other_uid():
    """In the kernel of the machine this runs on, so a wrong number for its architecture shows."""
    r = subprocess.run([sys.executable, "-c", UNDER_THE_FILTER], input=pppd_uid_filter.binary(), capture_output=True, timeout=30)
    assert r.stdout.decode().split("\n")[0] == "0 0 done done done refused refused refused [True]", r.stderr.decode()


@pytest.mark.parametrize("file,unit,caps", UNITS + JOBS, ids=[u[1] for u in UNITS + JOBS])
def test_the_table_says_root_only_where_the_unit_stays_root(file, unit, caps):
    """"may be root" goes with a unit that keeps uid 0. dnsmasq and avahi start as root and drop it themselves, the
    exporter is given a user; the vendor's CrowdSec units, which the drop-ins extend, set no user."""
    path = SYSTEMD / file
    drops_itself = unit.startswith(("swirlgate-dnsmasq", "swirlgate-mdns"))
    given_a_user = bool(settings(path, "User")) or settings(path, "DynamicUser") == ["yes"]
    assert TABLE[unit][0] == (not given_a_user and not drops_itself)


def _directories_of_others() -> dict[str, str]:
    """Directories somebody else than root owns or may write in: path -> whose."""
    out = {}
    for path in SYSTEMD.rglob("*"):
        if path.is_file() and (set(settings(path, "User")) - {"root", "0"} or settings(path, "DynamicUser") == ["yes"]):
            for key, base in (("RuntimeDirectory", "/run"), ("StateDirectory", "/var/lib")):
                out |= {f"{base}/{d}": path.name for d in words(path, key)}
    postinst = (SYSTEMD.parent / "debian/postinst").read_text().replace("\\\n", " ")
    for line in re.findall(r"^\s*install -d (-m .*)$", postinst, re.M):
        mode, rest = re.fullmatch(r"-m (\d+) (.*)", line).groups()
        if int(mode, 8) & 0o022 or ("-o " in rest and "-o root" not in rest):
            out |= {d: "postinst" for d in rest.split() if d.startswith("/")}
    return out


def test_no_unit_has_a_directory_of_its_own_inside_one_that_another_user_writes_in():
    """systemd sets the directories of RuntimeDirectory= and its like up as root, outside the unit's sandbox, and follows a
    link in the place of one: a user who can put a link there is given what it points to."""
    others, nested = _directories_of_others(), set()
    assert "/run/swirlgate-ups" in others and "/var/lib/swirlgate/console" in others
    for path in sorted(p for p in SYSTEMD.rglob("*") if p.is_file()):
        for key, base in (("RuntimeDirectory", "/run"), ("StateDirectory", "/var/lib"), ("CacheDirectory", "/var/cache"),
                          ("LogsDirectory", "/var/log"), ("ConfigurationDirectory", "/etc")):
            for name in words(path, key):
                parents = {f"{base}/{d}" for d in Path(name).parents if d != Path(".")}
                nested |= {name} if parents else set()
                assert not parents & set(others), f"{path.name}: {key}={name}"
    assert nested == {"swirlgate/multiwan", "swirlgate/backup"}       # below directories of root's


def test_the_table_has_no_unit_this_file_does_not_check():
    assert set(doctor.SANDBOXED_UNITS) == {u[1] for u in UNITS}
    assert set(doctor.SANDBOXED_JOBS) == {u[1] for u in JOBS}


def test_a_unit_without_a_main_process_is_read_as_a_whole():
    """systemd knows no main process of a unit that forks a cluster, and a check of the main process would pass it
    unread for ever."""
    for file, unit, _ in UNITS:
        assert (settings(SYSTEMD / file, "Type") == ["forking"]) == (unit in doctor.EVERY_PROCESS), unit


def cluster(tmp_path, *processes):
    """Zeek running as (uid, bounding set) processes, the first in the unit's own group and the rest below it."""
    group = tmp_path / "sys/fs/cgroup/system.slice/swirlgate-zeek.service"
    (group / "sub").mkdir(parents=True)
    (group / "cgroup.procs").write_text("100\n")
    (group / "sub/cgroup.procs").write_text("".join(f"{100 + i}\n" for i in range(1, len(processes))))
    for i, (uid, caps) in enumerate(processes):
        status = tmp_path / f"proc/{100 + i}/status"
        status.parent.mkdir(parents=True)
        status.write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nCapBnd:\t{caps:016x}\nNoNewPrivs:\t1\nSeccomp:\t2\n")

    def run(argv):
        out = "0\n"
        if argv[-1] == "swirlgate-zeek.service" and "ControlGroup" in argv:
            out = "/system.slice/swirlgate-zeek.service\n"
        return subprocess.CompletedProcess(argv, 0, "" if argv[1] == "list-units" else out, "")
    return doctor.check_sandbox(tmp_path, run, lambda _: None)


def test_every_process_of_a_cluster_is_read(tmp_path):
    c = cluster(tmp_path, (990, 0x2000), (990, 0x2000), (0, 0x2000), (0, 0x2000))
    assert c.level == "warn" and c.detail == "swirlgate-zeek.service runs as root"      # said once


def test_a_narrow_cluster_is_one_service(tmp_path):
    c = cluster(tmp_path, (990, 0x2000), (990, 0x2000))
    assert c.level == "ok" and c.detail.startswith("1 running service(s)")


def jobs(tmp_path, **override):
    """systemd's answer for every job, as shipped but for `override` on the log trim (caps, nnp) or the updater (user)."""
    def run(argv):
        unit = argv[-1]
        row = next((u for u in JOBS if u[1] == unit), None)
        if argv[1] != "show" or row is None:
            return subprocess.CompletedProcess(argv, 0, "" if argv[1] == "list-units" else "0\n", "")
        trim, update = unit == "swirlgate-logtrim.service", unit == "swirlgate-suricata-update.service"
        caps = override.get("caps") if trim and "caps" in override else " ".join(sorted(row[2])).lower()
        nnp = override.get("nnp", "yes") if trim else "yes"
        shipped = (settings(SYSTEMD / row[0], "User") or [""])[0]
        user = override.get("user", shipped) if update else shipped
        state = override.get("state", "loaded")
        fence = "".join(f"{k}={' '.join(settings(SYSTEMD / row[0], k))}\n" for k in ("InaccessiblePaths", "PrivatePIDs"))
        if unit == "swirlgate-ups-event.service":
            fence = override.get("fence", fence)
        return subprocess.CompletedProcess(
            argv, 0, f"User={user}\nCapabilityBoundingSet={caps}\nNoNewPrivileges={nnp}\nLoadState={state}\n{fence}", "")
    return doctor.check_sandbox(tmp_path, run, lambda _: None)


def test_a_job_that_is_not_running_is_read_from_systemd(tmp_path):
    c = jobs(tmp_path)
    assert c.level == "ok" and f"{len(JOBS)} background job(s)" in c.detail


@pytest.mark.parametrize("override, said", [
    ({"caps": "cap_dac_override cap_sys_ptrace cap_sys_admin"}, "swirlgate-logtrim.service may use more capabilities"),
    ({"nnp": "no"}, "swirlgate-logtrim.service may gain privileges"),
    ({"user": ""}, "swirlgate-suricata-update.service runs as root"),
    ({"user": "root"}, "swirlgate-suricata-update.service runs as root"),
    ({"fence": "InaccessiblePaths=\nPrivatePIDs=yes\n"}, "swirlgate-ups-event.service can reach the root helper"),
    ({"fence": "InaccessiblePaths=-/run/swirlgate-priv.sock\nPrivatePIDs=yes\n"}, "can reach the root helper"),
    ({"fence": "InaccessiblePaths=-/run/swirlgate-priv.sock -/run/swirlgate-priv-ro.sock\nPrivatePIDs=no\n"},
     "can reach the root helper"),
])
def test_a_job_a_drop_in_widened_is_named(tmp_path, override, said):
    c = jobs(tmp_path, **override)
    assert c.level == "warn" and said in c.detail


def test_a_masked_or_unknown_job_is_no_finding(tmp_path):
    assert jobs(tmp_path, state="masked", caps="cap_sys_admin").level == "skip"


def box(tmp_path, bounding=0x34c0, no_new=1, uid=999, pid="42", seccomp=2, pause=lambda _: None):
    status = tmp_path / "proc/42/status"
    status.parent.mkdir(parents=True)
    status.write_text(f"Name:\tdnsmasq\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nCapBnd:\t{bounding:016x}\nNoNewPrivs:\t{no_new}\nSeccomp:\t{seccomp}\n")

    def run(argv):
        out = pid if argv[:2] == ["systemctl", "show"] and argv[-1] == "swirlgate-dnsmasq.service" else "0"
        return subprocess.CompletedProcess(argv, 0, "" if argv[1] == "list-units" else out + "\n", "")
    return doctor.check_sandbox(tmp_path, run, pause)


def test_a_narrow_process_is_fine(tmp_path):
    assert box(tmp_path).level == "ok"


def test_a_wider_bounding_set_is_named(tmp_path):
    c = box(tmp_path, bounding=0x34c0 | 1 << 21)
    assert c.level == "warn" and "swirlgate-dnsmasq.service" in c.detail and "sys_admin" in c.detail
    assert "/etc/systemd/system/<unit>.d/" in c.fix


def test_a_process_that_may_gain_privileges_is_named(tmp_path):
    c = box(tmp_path, no_new=0)
    assert c.level == "warn" and "swirlgate-dnsmasq.service may gain privileges" in c.detail


def test_root_where_it_should_not_be_is_named(tmp_path):
    c = box(tmp_path, uid=0)
    assert c.level == "warn" and "swirlgate-dnsmasq.service runs as root" in c.detail


def test_a_unit_that_is_not_running_is_no_finding(tmp_path):
    assert box(tmp_path, bounding=2 ** 41 - 1, pid="0").level == "skip"


def test_every_running_instance_of_a_template_is_read(tmp_path):
    status = tmp_path / "proc/7/status"
    status.parent.mkdir(parents=True)
    status.write_text("Uid:\t0\t0\t0\t0\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t0\nSeccomp:\t0\n")

    def run(argv):
        if argv[1] == "list-units":
            lines = "swirlgate-pppoe@wan2.service loaded active running x\n" if argv[-1] == "swirlgate-pppoe@*.service" else ""
            return subprocess.CompletedProcess(argv, 0, lines, "")
        return subprocess.CompletedProcess(argv, 0, "7\n" if argv[-1] == "swirlgate-pppoe@wan2.service" else "0\n", "")
    c = doctor.check_sandbox(tmp_path, run)
    assert c.level == "warn" and "swirlgate-pppoe@wan2.service" in c.detail


def test_a_process_without_a_system_call_filter_is_named(tmp_path):
    c = box(tmp_path, seccomp=0)
    assert c.level == "warn" and "swirlgate-dnsmasq.service has no system call filter" in c.detail


def test_root_is_read_again_before_it_is_said(tmp_path):
    """A daemon that drops root itself is root for a moment after its start."""
    status = tmp_path / "proc/42/status"

    def drop(_seconds):
        status.write_text(status.read_text().replace("Uid:\t0\t0\t0\t0", "Uid:\t999\t999\t999\t999"))
    assert box(tmp_path, uid=0, pause=drop).level == "ok"


def test_a_pppoe_session_left_from_before_an_upgrade_has_its_own_advice(tmp_path):
    status = tmp_path / "proc/7/status"
    status.parent.mkdir(parents=True)
    status.write_text("Uid:\t0\t0\t0\t0\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t0\nSeccomp:\t0\n")

    def run(argv):
        out = "7\n" if argv[-1] == "swirlgate-pppoe.service" else "0\n"
        return subprocess.CompletedProcess(argv, 0, "" if argv[1] == "list-units" else out, "")
    c = doctor.check_sandbox(tmp_path, run)
    assert c.level == "warn" and c.fix.startswith("a PPPoE session started before an upgrade")
    assert "reboot" in c.fix


def test_the_agent_starts_without_a_model_key():
    """The key's file is missing while the model has no key. The stand-in must hold something: systemd ignores a
    `SetCredential=` with an empty value in a unit file, and the unit then fails for the missing file. What it holds
    must be what the agent reads as no key."""
    unit = (Path(__file__).resolve().parents[1] / "packaging/agent/swirlagent.service").read_text()
    stand_in = [ln.split("=", 1)[1] for ln in unit.splitlines() if ln.startswith("SetCredential=model.key:")]
    assert len(stand_in) == 1
    value = stand_in[0].split(":", 1)[1]
    assert value, "an empty value is ignored by systemd"
    assert value.encode().decode("unicode_escape").strip() == ""
    assert "LoadCredential=model.key:/etc/swirlgate/brain-model.secret" in unit
