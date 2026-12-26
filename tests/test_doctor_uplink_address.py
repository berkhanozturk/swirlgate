"""doctor's uplink-address check: a DHCP uplink plugged into the box's own LAN, or behind a network of the same range."""
import subprocess

import pytest

from swirlgate import doctor

CONFIG = """
[[port]]
name = "up0"
mac = "02:00:5e:00:53:01"
[[port]]
name = "in0"
mac = "02:00:5e:00:53:02"
[[zone]]
name = "wan"
masquerade = true
[[zone]]
name = "lan"
input = "accept"
[[network]]
name = "wan"
ports = ["up0"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "home"
ports = ["in0"]
address = "192.0.2.1/24"
zone = "lan"
"""


def look(tmp_path, address, leases="", text=CONFIG, mac="02:00:5e:00:53:01"):
    for path, content in ((doctor.CONFIG_FILE, text), ("var/lib/swirlgate/dnsmasq.leases", leases),
                          ("sys/class/net/up0/address", mac + "\n")):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(content)

    def run(argv):
        assert argv == ["ip", "-4", "-o", "addr", "show", "dev", "up0"]
        text = f"4: up0    inet {address}/24 metric 1024 scope global dynamic up0\n" if address else ""
        return subprocess.CompletedProcess(argv, 0, text, "")
    return doctor.check_uplink_address(tmp_path, run)


def test_a_lease_from_the_boxs_own_server_is_a_failure_that_names_the_cable(tmp_path):
    c = look(tmp_path, "192.0.2.163", "4000000000 02:00:5e:00:53:01 192.0.2.163 gw *\n")
    assert c.level == "fail"
    assert "uplink wan got its address 192.0.2.163 from this box's own DHCP server" in c.detail
    assert "up0 is plugged into the box's own network home" in c.detail and "modem" in c.fix


@pytest.mark.parametrize("leases", ["", "4000000000 02:00:5e:00:53:09 192.0.2.163 phone *\n",
                                    "4000000000 02:00:5e:00:53:01 192.0.2.99 gw *\n"],
                         ids=["none", "another_device", "an_earlier_lease"])
def test_the_same_range_in_front_of_the_box_is_a_warning(tmp_path, leases):
    c = look(tmp_path, "192.0.2.163", leases)
    assert c.level == "warn" and "lies in the box's own network home (192.0.2.0/24)" in c.detail
    assert "give the inside network another one" in c.fix


def test_a_providers_address_is_fine_also_with_an_old_lease_of_ours_in_the_file(tmp_path):
    c = look(tmp_path, "198.51.100.7", "4000000000 02:00:5e:00:53:01 192.0.2.163 gw *\n")
    assert c.level == "ok" and "wan 198.51.100.7" in c.detail


def test_an_uplink_with_no_address_is_not_this_checks_finding(tmp_path):
    assert look(tmp_path, None).level == "ok"


def test_nothing_to_look_at_without_a_dhcp_uplink_or_a_config(tmp_path):
    static = CONFIG.replace('proto = "dhcp"', 'address = "198.51.100.7/24"\ngateway = "198.51.100.1"')
    assert look(tmp_path, None, text=static).level == "skip"
    assert look(tmp_path, None, text="not [valid").level == "skip"
