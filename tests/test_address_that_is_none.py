"""A setting that takes a host name or an address: `192.0.2.010` has the shape of a host name, and the resolver reads it
as 192.0.2.8. A new config is refused; one that is in effect keeps booting."""
import pytest

from swirlgate import apply, config
from swirlgate.addons import ai
from swirlgate.apply import ApplyError, Paths
from tests.conftest import EXAMPLE
from tests.test_apply import FakeModule, Runner

ZERO_LED = "a part has a leading zero, and the resolver reads that part as octal"
NOT_FOUR = "an address is four numbers from 0 to 255"
KEY = "A" * 42 + "A="
BASE = """
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[network]]
name = "lab"
ports = ["lan1"]
address = "198.51.100.1/24"
zone = "lab"
[[zone]]
name = "lab"
"""
# every setting that takes either, with the path its error is on
PLACES = {
    "ntp.servers[1]": '[ntp]\nservers = ["ntp1.example.org", "{}"]\n',
    "wireguard_peer[0].endpoint": '[[wireguard]]\nname = "wg0"\naddress = "203.0.113.1/24"\nzone = "lab"\n'
                                  f'[[wireguard_peer]]\ninterface = "wg0"\nname = "p"\npublic_key = "{KEY}"\n'
                                  'allowed_ips = ["203.0.113.2/32"]\nendpoint = "{}:51820"\n',
    "backup.nfs_server": '[backup]\ntarget = "nfs"\nnfs_server = "{}"\nnfs_export = "/export/backup"\n',
    "ups.server": '[ups]\nenabled = true\nserver = "{}"\nuser = "box"\n',
    "openvpn.host": '[openvpn]\nzone = "lab"\nnetwork = "203.0.113.0/24"\nhost = "{}"\n',
}


def load(place, value):
    cfg, errors = config.loads(BASE + PLACES[place].replace("{}", value))
    assert errors == [] and [e for m in apply.all_modules() for e in m.validate(cfg)] == []      # what a boot asks
    return cfg


def refused(cfg, place, running=None):
    return [str(e) for e in ai.config_errors(cfg, running=running) if e.path == place]


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("value, why", [("192.0.2.010", ZERO_LED), ("192.0.2.300", NOT_FOUR), ("192.0.2", NOT_FOUR)])
def test_a_new_config_is_refused_and_a_running_one_is_let_through(place, value, why):
    cfg = load(place, value)
    assert refused(cfg, place) == [f"{place}: '{value}' looks like an IPv4 address but is not one: {why}"]
    assert refused(cfg, place, running=load(place, "192.0.2.10")) != []
    assert refused(cfg, place, running=cfg) == []


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("value", ["192.0.2.10", "192.0.2.0", "ntp2.example.org", "10-0-0-1.example.org",
                                   "010.example.org", "192.0.2.010.example.org"])
def test_an_address_and_a_name_with_digits_pass(place, value):
    assert refused(load(place, value), place) == []


def test_a_section_of_the_wrong_type_is_left_to_its_own_module():
    cfg, _ = config.loads(BASE + "[ups]\nserver = 5\n[openvpn]\nhost = [1]\n")
    assert config.host_errors(cfg) == []
    assert config.host_errors(config.loads(BASE + "ups = 1\n")[0]) == []


def test_the_box_boots_and_takes_an_unrelated_change_and_apply_refuses_a_new_one(tmp_path):
    good = EXAMPLE.read_text()
    old = good + '\n[backup]\ntarget = "nfs"\nnfs_server = "192.0.2.010"\nnfs_export = "/export/backup"\n'
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    (tmp_path / "usr/sbin").mkdir(parents=True)
    (tmp_path / "usr/sbin/mount.nfs").touch()
    paths.running.write_text(good)
    apply.record_confirmed(paths, good)
    with pytest.raises(ApplyError, match="backup.nfs_server: '192.0.2.010' looks like an IPv4 address"):
        apply.apply(old, paths, Runner(), modules=[FakeModule()])
    paths.running.write_text(old)
    apply.record_confirmed(paths, old)
    assert apply.boot(paths, [FakeModule()]) == []
    changed = old.replace('hostname = "gw-test"', 'hostname = "gw-two"')
    assert changed != old and apply.apply(changed, paths, Runner(), modules=[FakeModule()])["state"] == "pending"
