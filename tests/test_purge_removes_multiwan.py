"""`apt purge swirlgate` leaves nothing of [multiwan]: its policy rules, the uplinks' tables, the main table's routes of
its protocol, the loopback copies of the PPPoE addresses, and an /etc/resolv.conf that names the resolver the purge stopped.
The package's Python is gone by then, so postrm does it with `ip`; the values are compared with the service's own.
`remove` touches none of it (the service runs on). The real postrm, stubbed as in test_purge_removes_bridges."""
import json

import pytest

from swirlgate import multiwan
from tests.test_purge_removes_bridges import BridgedBox, index
from tests.test_purge_stops_forwarding import purge
from tests.test_remove_keeps_network_up import stub

RULES = """0:\tfrom all lookup local
50:\tfrom 192.0.2.9 lookup 50
100:\tfrom all lookup main suppress_prefixlength 0
160:\tfrom all oif wan1 lookup 101
399:\tfrom all fwmark 0x20000/0xff0000 unreachable
400:\tfrom 192.0.2.10 lookup 51
1000:\tfrom 192.0.2.11 lookup 52
32766:\tfrom all lookup main
"""


class MultiwanBox(BridgedBox):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.settings = self.root / "run/swirlgate/multiwan-settings.json"
        self.settings.write_text(json.dumps({"uplinks": [{"name": "wan1", "table": 101, "weight": 1},
                                                         {"name": "wan2", "priority": 1, "table": 102}]},
                                            indent=2, sort_keys=True) + "\n")
        stub(self.bin, "ip", f"""echo "ip $*" >> {self.log}
[ "$*" != "-4 rule show" ] || cat <<'X'
{RULES}X
""")
        self.resolv = self.root / "etc/resolv.conf"
        self.kept = self.root / "var/lib/swirlgate/multiwan/resolv.conf.orig"
        self.kept.parent.mkdir(parents=True)
        self.kept.write_text("nameserver 192.0.2.53\n")
        self.resolv.write_text(multiwan.own_resolv("nameserver 192.0.2.53\n"))


@pytest.fixture
def box(tmp_path):
    b = MultiwanBox(tmp_path)
    b.record_units()
    return b


def policy(calls):
    return [c for c in calls if c.startswith("ip -4 ") and c != "ip -4 rule show"]


def test_purge_removes_the_rules_the_tables_the_routes_and_the_loopback_copies(box):
    calls = purge(box)
    assert policy(calls) == [
        *[f"ip -4 rule del priority {p}" for p in (100, 160, 399)],         # the band and nothing beside it
        "ip -4 route flush table 101", "ip -4 route flush table 102",
        f"ip -4 route flush table main proto {multiwan.PROTO}",
        f"ip -4 addr flush dev lo label {multiwan.LOOPBACK_LABEL}"]
    assert multiwan.RULE_BAND == (100, 399)
    where = index(calls, "ip -4 rule del")
    # after the service stopped (it would write them again) and while the ruleset is still loaded
    assert max(index(calls, "systemctl stop")) < min(where) and max(where) < min(index(calls, "nft"))


def test_the_rendered_settings_are_in_the_shape_the_purge_reads(box):
    from pathlib import Path

    from tests.test_multiwan_config import TWO
    from tests.test_multiwan_render import cfg_of
    from swirlgate.modules import multiwan as module
    cfg = cfg_of(TWO)
    box.settings.write_text(module.MODULE.render(cfg)[Path("/run/swirlgate/multiwan-settings.json")])
    tables = [u["table"] for u in module.settings(cfg)["uplinks"]]
    assert len(tables) == 2
    assert [c for c in policy(purge(box)) if "table 1" in c] == [f"ip -4 route flush table {t}" for t in tables]


def test_a_box_without_multiwan_keeps_every_rule(box):
    box.settings.unlink()
    assert not policy(purge(box))


def test_remove_touches_nothing_and_a_purge_after_it_cleans_up(box):
    before = box.resolv.read_text()
    assert not policy(box.run("prerm", "remove") + box.run("postrm", "remove"))
    assert box.resolv.read_text() == before and box.kept.exists()
    assert len(policy(box.run("postrm", "purge"))) == 7
    assert box.resolv.read_text() == "nameserver 192.0.2.53\n"


def test_a_resolver_file_somebody_wrote_since_stays(box):
    box.resolv.write_text("nameserver 198.51.100.53\n")
    purge(box)
    assert box.resolv.read_text() == "nameserver 198.51.100.53\n"


def test_a_session_file_kept_from_before_multiwan_gives_way_to_the_one_before_the_session(box):
    box.kept.write_text("# PPP: ppp-wan1\nnameserver 198.51.100.1\n")
    aside = box.resolv.with_name("resolv.conf.pppd-backup.ppp-wan1")
    aside.write_text("nameserver 192.0.2.53\n")
    purge(box)
    assert box.resolv.read_text() == "nameserver 192.0.2.53\n" and not aside.exists()
