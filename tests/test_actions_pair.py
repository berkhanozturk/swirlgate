"""A timed action on one path, `block_pair` (swirlgate/actions.py): its written form, which ends are refused, what a
running action covers already, its sets through start, lengthening, reload and release, and the ledger's table."""
import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from swirlgate import actions, config, db, priv
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE
from tests.test_actions import NOW, uptime

IN, OUT = "192.168.40.77", "203.0.113.7"
PAIR = f"{IN},{OUT}"
MAC = "02:00:00:aa:bb:cc"
WITH_SETS = "table inet swirlgate {\n\tset act_isolate {\n\t}\n\n\tset act_pair_v4 {\n\t}\n\n\tset act_pair_v6 {\n\t}\n}\n"


class Nft:
    """nft and ip: records the scripts, answers the address and the neighbour table, lists the sets of `sets`
    (set -> [(value as `nft -j` prints it, seconds left)]); a set it does not have is an error, as nft's is."""
    def __init__(self, links=(), neigh=(), sets=None):
        self.links, self.neigh, self.sets, self.scripts = list(links), list(neigh), sets or {}, []

    def __call__(self, argv, input=None):
        if argv[:3] == ["ip", "-j", "addr"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.links), "")
        if argv[:3] == ["ip", "-j", "neigh"]:
            rows = [{"dst": a, "dev": "br-iot", "lladdr": m, "state": ["REACHABLE"]} for a, m in self.neigh]
            return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")
        if argv[:4] == ["nft", "-j", "list", "set"]:
            if argv[-1] not in self.sets:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            elem = [{"elem": {"val": v, "timeout": 1800, "expires": left}} for v, left in self.sets[argv[-1]]]
            return subprocess.CompletedProcess(argv, 0, json.dumps({"nftables": [{"set": {"name": argv[-1], "elem": elem}}]}), "")
        if argv[0] == "nft":
            self.scripts.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


def make_cfg(extra=""):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    assert errors == [], errors
    return cfg


@pytest.fixture
def cfg():
    return make_cfg()


def start(conn, cfg, target=PAIR, minutes=30, kind="block_pair", run=None, **kw):
    kw.setdefault("pairs", True)
    return actions.add(conn, cfg, kind, target, minutes, actor="root", reason="test", run=run or Nft(), now=NOW, **kw)


def refused(conn, cfg, target, match, run=None, **kw):
    run = run or Nft()
    with pytest.raises(actions.ActionError, match=match) as e:
        start(conn, cfg, target, run=run, **kw)
    assert run.scripts == []
    return str(e.value)


def test_a_pair_is_one_row_and_one_element_with_its_timeout(conn, cfg):
    run = Nft()
    a = start(conn, cfg, f" {IN} , 203.0.113.200/24 ", run=run)
    assert (a.kind, a.target, a.minutes) == ("block_pair", f"{IN},203.0.113.0/24", 30)
    assert run.scripts == [f"add element inet swirlgate act_pair_v4 {{ {IN} . 203.0.113.0/24 timeout 1800s }}\n"]
    row = a.as_dict(NOW)
    assert (row["inside"], row["outside"]) == (IN, "203.0.113.0/24")


def test_the_v6_ends_go_to_the_v6_set_and_a_delegated_prefix_is_inside(conn, cfg):
    device = next(n.device for n in cfg.networks if n.interface and n.interface.ip.compressed == "192.168.40.1")
    run = Nft(links=[{"ifname": device, "addr_info": [{"local": "2001:db8:40::1", "prefixlen": 64},
                                                      {"local": "fe80::1", "prefixlen": 64}]}])
    start(conn, cfg, "2001:DB8:40::77,2001:db8:ffff::/48", run=run)
    assert run.scripts == ["add element inet swirlgate act_pair_v6 { 2001:db8:40::77 . 2001:db8:ffff::/48 timeout 1800s }\n"]
    refused(conn, cfg, "2001:db8:40::77,2001:db8:ffff::9", "in none of the networks behind this box")


@pytest.mark.parametrize("target, match", [
    (IN, "not a pair"), (f"{PAIR},198.51.100.1", "not a pair"), (f"{IN},", "not an IP address"),
    (f"{IN},x }}; flush ruleset", "not an IP address"), (f"{IN},2001:db8::1%x", "not an IP address"),
    (f"192.168.40.0/24,{OUT}", "the inside end of a pair is one address"), (f"{IN},2001:db8::1", "not of one family"),
    (f"{IN},203.0.0.0/15", "wider than /16"), (f"{IN},127.0.0.1", "loopback"), (f"{IN},224.0.0.1", "multicast"),
    (f"192.168.40.1,{OUT}", "address of this box"), (f"{IN},192.168.40.1", "address of this box"),
    (f"198.51.100.1,{OUT}", "in none of the networks behind this box"),
    (f"{IN},192.168.50.20", "given as the outside address, is, or contains, a part of a network behind"),
])
def test_what_is_no_pair_of_an_inside_and_an_outside_address_is_refused(conn, cfg, target, match):
    refused(conn, cfg, target, match)


def test_ends_the_wrong_way_round_are_both_named(conn, cfg):
    text = refused(conn, cfg, f"{OUT},{IN}", "wrong way round")
    assert IN in text and OUT in text


@pytest.mark.parametrize("entry", [IN, "192.168.40.0/26", "192.168.40.64/26", OUT, "203.0.113.0/24", MAC])
def test_a_protected_host_as_either_end_is_refused_by_address_prefix_and_mac(conn, entry):
    cfg = make_cfg(f'\n[actions]\nprotected = ["{entry}"]\n')
    run = Nft(neigh=[(IN, MAC)])
    if entry == "192.168.40.0/26":                      # .77 is not in it
        start(conn, cfg, run=run)
        return
    refused(conn, cfg, PAIR, r"\[actions\] protected", run=run)
    start(conn, cfg, run=run, force=True)


def test_an_end_that_gets_protected_while_the_pair_runs_releases_it(conn, cfg):
    start(conn, cfg)
    assert actions.release_protected(conn, cfg, Nft(), NOW) == []
    now_protected = make_cfg(f'\n[actions]\nprotected = ["{OUT}"]\n')
    run = Nft()
    assert [a.target for a in actions.release_protected(conn, now_protected, run, NOW)] == [PAIR]
    assert run.scripts == [f"delete element inet swirlgate act_pair_v4 {{ {IN} . {OUT} }}\n"]


@pytest.mark.parametrize("running, covered", [
    (PAIR, True), (f"{IN},203.0.113.0/24", True), (f"{IN},203.0.113.8", False), (f"192.168.40.78,{OUT}", False)])
def test_a_running_pair_covers_what_lies_in_it_and_nothing_else(conn, cfg, running, covered):
    start(conn, cfg, running)
    if covered:
        refused(conn, cfg, PAIR, r"^action 1 already covers ")
    else:
        assert start(conn, cfg).id == 2


def test_a_wider_pair_over_a_running_one_is_refused_as_overlapping(conn, cfg):
    start(conn, cfg)
    refused(conn, cfg, f"{IN},203.0.113.0/24", "overlaps .*, which action 1 already covers")


@pytest.mark.parametrize("block, covered", [(OUT, True), ("203.0.113.0/24", True), (IN, True), ("203.0.113.8", False)])
def test_a_running_block_of_an_end_covers_the_pair(conn, cfg, block, covered):
    start(conn, cfg, block, kind="block_ip")
    if covered:
        refused(conn, cfg, PAIR, rf"^action 1 already covers {PAIR}: it blocks {block}$")
    else:
        assert start(conn, cfg).id == 2


def test_a_running_block_of_a_part_of_the_outside_prefix_does_not_cover_the_pair(conn, cfg):
    start(conn, cfg, OUT, kind="block_ip")
    assert start(conn, cfg, f"{IN},203.0.113.0/24").id == 2


def test_a_running_isolation_of_the_device_covers_the_pair_and_its_mac_is_not_named(conn, cfg):
    start(conn, cfg, MAC, kind="isolate_device")
    text = refused(conn, cfg, PAIR, r"^action 1 already covers .*: it isolates the device that has 192\.168\.40\.77$",
                   run=Nft(neigh=[(IN, MAC)]))
    assert MAC not in text
    assert start(conn, cfg, run=Nft(neigh=[(IN, "02:00:00:aa:bb:dd")])).id == 2       # another device has the address


def test_an_isolation_that_flushed_the_address_covers_the_pair(conn, cfg):
    start(conn, cfg, MAC, kind="isolate_device", run=Nft(neigh=[(IN, MAC)]))
    refused(conn, cfg, PAIR, "^action 1 already covers ")                              # no table ties the address now


def test_a_heavier_action_starts_over_a_running_pair(conn, cfg):
    start(conn, cfg)
    assert start(conn, cfg, OUT, kind="block_ip").id == 2
    assert start(conn, cfg, MAC, kind="isolate_device", run=Nft(neigh=[(IN, MAC)])).id == 3


def test_a_ruleset_without_the_sets_starts_no_pair_and_gets_no_line_about_them(conn, cfg, capsys):
    refused(conn, cfg, PAIR, "apply the configuration once", pairs=False)
    start(conn, cfg)
    start(conn, cfg, "198.51.100.9", kind="block_ip")
    run = Nft()
    assert actions.load(conn, run, NOW, bridged=False, netdev=False, mono=uptime(conn, 0), pairs=False) == 1
    assert "act_pair" not in run.scripts[0] and "198.51.100.9" in run.scripts[0]
    assert "action 1 is not put back" in capsys.readouterr().err


def test_a_reload_puts_the_pair_back_with_the_time_it_has_left(conn, cfg):
    start(conn, cfg)
    run = Nft()
    assert actions.load(conn, run, NOW + 57, bridged=False, netdev=False, mono=uptime(conn, 57), pairs=True) == 1
    lines = run.scripts[0].splitlines()
    assert "flush set inet swirlgate act_pair_v4" in lines and "flush set inet swirlgate act_pair_v6" in lines
    assert lines[-1] == f"add element inet swirlgate act_pair_v4 {{ {IN} . {OUT} timeout 1743s }}"


def test_whether_the_ruleset_has_the_sets_is_read_from_the_rendered_file(tmp_path):
    f = tmp_path / "nftables.nft"
    assert not actions.pair_sets(f)
    f.write_text(WITH_SETS)
    assert actions.pair_sets(f)
    f.write_text((Path(__file__).parent / "golden/home/run/swirlgate/nftables.nft").read_text())
    assert actions.pair_sets(f)
    f.write_text("table inet swirlgate {\n\tset act_isolate {\n\t}\n}\n")
    assert not actions.pair_sets(f)


def test_lengthen_and_release(conn, cfg):
    start(conn, cfg, minutes=5)
    run = Nft()
    a = actions.extend(conn, 1, 30, actor="root", reason="", run=run, now=NOW)
    assert a.left == 1800 and run.scripts == [
        f"delete element inet swirlgate act_pair_v4 {{ {IN} . {OUT} }}\n"
        f"add element inet swirlgate act_pair_v4 {{ {IN} . {OUT} timeout 1800s }}\n"]
    assert actions.release(conn, 1, actor="root", run=run, now=NOW).released_by == "root"
    assert run.scripts[-1] == f"delete element inet swirlgate act_pair_v4 {{ {IN} . {OUT} }}\n"


SETS = {"act_block_v4": [], "act_block_v6": [], "act_isolate": [], "act_pair_v4": [], "act_pair_v6": []}


def test_the_kernels_pairs_are_read_and_compared_with_the_ledger(conn, cfg):
    start(conn, cfg, f"{IN},203.0.113.0/24")
    conn.execute("UPDATE actions SET created_at = created_at - 60, expires_at = expires_at - 60")
    held = {"concat": [IN, {"prefix": {"addr": "203.0.113.0", "len": 24}}]}
    run = Nft(sets=SETS | {"act_pair_v4": [(held, 1700)], "act_pair_v6": [({"concat": ["2001:db8::1", "2001:db8:1::9"]}, 60)]})
    found = actions.kernel_elements(run)
    assert found["act_pair_v4"] == {f"{IN} . 203.0.113.0/24": 1700}
    assert actions.drift(conn, run, NOW) == ["2001:db8::1 . 2001:db8:1::9 in act_pair_v6 has no running action in the ledger"]
    assert actions.drift(conn, Nft(sets=SETS), NOW) == [
        f"{IN},203.0.113.0/24 (action 1) is not in act_pair_v4: it is not blocked"]


def test_a_ruleset_without_the_sets_is_still_compared_and_another_error_is_not_taken_for_that(conn):
    old = {s: [] for s in ("act_block_v4", "act_block_v6", "act_isolate")}
    assert actions.kernel_elements(Nft(sets=old)) == {s: {} for s in actions.SETS}

    def busy(argv, input=None):
        if argv[-1] == "act_pair_v4":
            return subprocess.CompletedProcess(argv, 1, "", "Error: Device or resource busy")
        return Nft(sets=old)(argv, input)
    assert actions.kernel_elements(busy) is None


def test_a_reload_without_the_ledger_carries_the_pairs_over(conn):
    run = Nft(sets=SETS | {"act_pair_v4": [({"concat": [IN, OUT]}, 900)]})
    script, _ = actions.carry_over(RuntimeError("locked"), run, False, False, True)
    assert f"add element inet swirlgate act_pair_v4 {{ {IN} . {OUT} timeout 900s }}" in script
    assert "act_pair" not in actions.carry_over(RuntimeError("locked"), run, False, False, False)[0]


def test_a_ledger_row_that_is_no_pair_never_reaches_nft(conn, capsys):
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('block_pair', ?, ?, ?, 'x')",
                 (f"{IN},{OUT} }}; flush ruleset; {{", NOW, NOW + 600))
    script, n = actions.load_script(conn, NOW, pairs=True)
    assert n == 0 and "add element" not in script and "flush ruleset" not in script


def test_the_messages_name_both_ends_and_the_device(conn, cfg):
    a = start(conn, cfg)
    peer = f"MAC {MAC}"
    title, text = actions.announcement("action.add", a, peer)
    assert title == f"Blocked traffic between {IN} (MAC {MAC}) and {OUT} for 30 min"
    a.actor = a.extended_by = "brain:b"
    title, text = actions.announcement("action.add", a, peer)
    assert title.endswith("for 30 min (the brain)") and f"blocked traffic between {IN} (MAC {MAC}) and {OUT} for 30 min" in text
    a.left = 600
    assert f"traffic between {IN} and {OUT} stays blocked for 10 min from now" in actions.announcement("action.extend", a)[1]
    a.released_by = "admin"
    assert actions.announcement("action.release", a)[0] == f"Released traffic between {IN} and {OUT}"


def test_the_inside_end_names_the_device(tmp_path, cfg):
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text(f"1795090000 {MAC} {IN} laptop *\n")
    assert actions.peer_of("block_pair", PAIR, cfg, tmp_path) == f"MAC {MAC}"


def test_the_root_helper_starts_audits_and_releases_a_pair(tmp_path, monkeypatch, capsys):
    import io
    import sys
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    paths = Paths(tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text())
    rendered = paths.real(actions.RENDERED)
    rendered.parent.mkdir(parents=True)
    run = Nft()

    def ask(*argv, stdin):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        return priv.main(list(argv), paths, run), json.loads(capsys.readouterr().out)
    req = json.dumps({"kind": "block_pair", "target": PAIR, "minutes": 15, "reason": "upload", "actor": "alice"})
    rendered.write_text("table inet swirlgate {\n}\n")
    code, out = ask("action-add", stdin=req)
    assert code == 2 and "apply the configuration once" in out["error"]
    rendered.write_text("\n" + WITH_SETS)
    code, out = ask("action-add", stdin=req)
    assert code == 0 and out["action"]["outside"] == OUT
    assert ask("action-release", "1", stdin="alice\n")[0] == 0
    c = db.connect()
    assert [r["detail"] for r in c.execute("SELECT detail FROM audit ORDER BY id")] == [f"block_pair {PAIR} 15 — upload"] * 2
    c.close()


def test_the_ledger_of_an_older_version_keeps_its_rows_and_takes_a_pair(tmp_path, monkeypatch):
    wide = next(i for i, m in enumerate(db.MIGRATIONS) if "block_pair" in m)
    with monkeypatch.context() as m:
        m.setattr(db, "MIGRATIONS", db.MIGRATIONS[:wide])
        c = db.connect(tmp_path)
        c.execute("INSERT INTO actions (id, kind, target, created_at, expires_at, actor, reason, released_at, released_by) "
                  "VALUES (7, 'block_ip', '203.0.113.9', 1, 2, 'root', 'why', 3, 'admin')")
        columns = [r["name"] for r in c.execute("PRAGMA table_info(actions)")]
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('block_pair', 'x', 1, 2, 'r')")
        c.close()
    c = db.connect(tmp_path)
    assert tuple(c.execute("SELECT * FROM actions").fetchone()) == (7, "block_ip", "203.0.113.9", 1, 2, "root", "why", 3, "admin")
    assert [r["name"] for r in c.execute("PRAGMA table_info(actions)")] == columns     # an older version reads them all
    c.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('block_pair', 'x', 1, 2, 'r')")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('other', 'x', 1, 2, 'r')")
    assert c.execute("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'actions_expires'").fetchone()
    c.close()
