"""`[actions] protected` spares a device by its address and by its MAC, whichever way an isolation or a block
names it: the firewall resolves the other half of the identity from its own tables (DHCP leases, `[[host]]`,
the neighbour table) in the gate every caller passes through."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import actions, apply, db, status
from tests.test_actions import NOW, Nft, cfg_with
from tests.test_apply import GOOD, FakeModule

PROTECTED_IP, PROTECTED_MAC = "192.0.2.10", "02:00:00:00:00:01"
OTHER_MAC = "02:00:00:00:00:77"
pytestmark = pytest.mark.real_device_lookup
LIST = f'\n[actions]\nprotected = ["{PROTECTED_IP}", "198.51.100.0/28"]\n'


class Neigh(Nft):
    """The Nft fake that also answers `ip -j neigh show` with the given (address, mac) rows."""
    def __init__(self, rows=(), broken=False):
        super().__init__()
        self.rows, self.broken = list(rows), broken

    def __call__(self, argv, input=None):
        if argv[:4] == ["ip", "-j", "neigh", "show"]:
            if self.broken:
                return subprocess.CompletedProcess(argv, 1, "", "")
            out = json.dumps([{"dst": a, "dev": "lan1", "lladdr": m, "state": ["REACHABLE"]} for a, m in self.rows])
            return subprocess.CompletedProcess(argv, 0, out, "")
        return super().__call__(argv, input)


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


def leases(root, *pairs):
    f = root / status.LEASE_FILE
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("".join(f"{NOW + 3600} {mac} {ip} host{i} *\n" for i, (ip, mac) in enumerate(pairs)))


def attempt(conn, cfg, kind, target, run, root, **kw):
    return actions.add(conn, cfg, kind, target, 30, actor="brain:x", reason="t", run=run, now=NOW, root=root,
                       bridged=False, netdev=False, **kw)


def test_isolating_the_mac_that_holds_a_protected_address_through_a_lease_is_refused(conn, tmp_path):
    leases(tmp_path, (PROTECTED_IP, OTHER_MAC))
    run = Neigh()
    with pytest.raises(actions.ActionError, match="protected"):
        attempt(conn, cfg_with(LIST), "isolate_device", OTHER_MAC, run, tmp_path)
    assert run.scripts == [] and conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


def test_isolating_the_mac_of_a_static_host_entry_in_a_protected_prefix_is_refused(conn, tmp_path):
    cfg = cfg_with('\n[actions]\nprotected = ["192.168.40.16/28"]\n'
                   f'\n[[host]]\nname = "nas"\nmac = "{OTHER_MAC}"\nip = "192.168.40.77"\n'
                   '\n[[host]]\nname = "cam"\nmac = "02:00:00:00:00:78"\nip = "192.168.40.20"\n')
    with pytest.raises(actions.ActionError, match="192.168.40.20"):
        attempt(conn, cfg, "isolate_device", "02:00:00:00:00:78", Neigh(), tmp_path)


def test_isolating_a_mac_the_neighbour_table_ties_to_a_protected_address_is_refused(conn, tmp_path):
    run = Neigh([(PROTECTED_IP, OTHER_MAC)])
    with pytest.raises(actions.ActionError, match=PROTECTED_IP):
        attempt(conn, cfg_with(LIST), "isolate_device", OTHER_MAC, run, tmp_path)


def test_a_mac_that_resolves_only_to_unprotected_addresses_is_isolated(conn, tmp_path):
    leases(tmp_path, ("203.0.113.9", OTHER_MAC))
    run = Neigh([("203.0.113.10", OTHER_MAC)])
    a = attempt(conn, cfg_with(LIST), "isolate_device", OTHER_MAC, run, tmp_path)
    assert a.target == OTHER_MAC


def test_a_mac_with_one_protected_address_among_several_is_refused(conn, tmp_path):
    leases(tmp_path, ("203.0.113.9", OTHER_MAC))
    with pytest.raises(actions.ActionError, match=PROTECTED_IP):
        attempt(conn, cfg_with(LIST), "isolate_device", OTHER_MAC, Neigh([(PROTECTED_IP, OTHER_MAC)]), tmp_path)


def test_a_mac_no_table_knows_is_refused_while_the_list_holds_an_address(conn, tmp_path):
    run = Neigh()
    with pytest.raises(actions.ActionError, match="cannot be checked"):
        attempt(conn, cfg_with(LIST), "isolate_device", OTHER_MAC, run, tmp_path)
    assert run.scripts == []


def test_an_unreadable_neighbour_table_with_no_other_knowledge_is_refused_too(conn, tmp_path):
    with pytest.raises(actions.ActionError, match="cannot be checked"):
        attempt(conn, cfg_with(LIST), "isolate_device", OTHER_MAC, Neigh(broken=True), tmp_path)


def test_an_unknown_mac_is_isolated_when_the_list_holds_only_macs(conn, tmp_path):
    cfg = cfg_with(f'\n[actions]\nprotected = ["{PROTECTED_MAC}"]\n')
    assert attempt(conn, cfg, "isolate_device", OTHER_MAC, Neigh(), tmp_path).target == OTHER_MAC


def test_force_lifts_the_address_tie_and_the_unknown_mac_refusal(conn, tmp_path):
    cfg = cfg_with(LIST)
    assert attempt(conn, cfg, "isolate_device", OTHER_MAC, Neigh(), tmp_path, force=True).target == OTHER_MAC
    leases(tmp_path, (PROTECTED_IP, "02:00:00:00:00:78"))
    assert attempt(conn, cfg, "isolate_device", "02:00:00:00:00:78", Neigh(), tmp_path, force=True).id == 2


def test_blocking_the_address_of_a_protected_mac_is_refused_through_every_table(conn, tmp_path):
    cfg = cfg_with(f'\n[actions]\nprotected = ["{PROTECTED_MAC}"]\n'
                   f'\n[[host]]\nname = "nas"\nmac = "{PROTECTED_MAC}"\nip = "192.168.40.20"\n')
    leases(tmp_path, ("192.168.40.21", PROTECTED_MAC))
    run = Neigh([("192.168.40.22", PROTECTED_MAC)])
    for addr in ("192.168.40.20", "192.168.40.21", "192.168.40.22"):
        with pytest.raises(actions.ActionError, match="protected"):
            attempt(conn, cfg, "block_ip", addr, run, tmp_path)
    assert attempt(conn, cfg, "block_ip", "192.168.40.23", run, tmp_path).target == "192.168.40.23"


def test_blocking_a_prefix_that_covers_the_address_of_a_protected_mac_is_refused(conn, tmp_path):
    cfg = cfg_with(f'\n[actions]\nprotected = ["{PROTECTED_MAC}"]\n')
    with pytest.raises(actions.ActionError, match="protected"):
        attempt(conn, cfg, "block_ip", "192.168.40.16/28", Neigh([("192.168.40.22", PROTECTED_MAC)]), tmp_path)


def test_force_on_a_block_is_the_only_way_past_a_protected_address(conn, tmp_path):
    cfg = cfg_with(LIST)
    with pytest.raises(actions.ActionError, match="protected"):
        attempt(conn, cfg, "block_ip", PROTECTED_IP, Neigh(), tmp_path)
    assert attempt(conn, cfg, "block_ip", PROTECTED_IP, Neigh(), tmp_path, force=True).target == PROTECTED_IP


def test_the_gate_is_in_add_so_the_helper_request_of_a_brain_meets_it_without_force(conn, tmp_path):
    """The brain's request to the root helper carries no `force`, so what add refuses it never gets."""
    import inspect

    from swirlgate import brain_act
    assert '"force"' not in inspect.getsource(brain_act.start).split("req = {")[1].split("}")[0]


# --- an action already running when its target becomes protected -------------------------------

ROOT = Path("/nonexistent-root")


def start(conn, kind, target):
    return actions.add(conn, cfg_with(), kind, target, 30, actor="brain:x", reason="t", run=Neigh(), now=NOW,
                       root=ROOT, bridged=False, netdev=False)


def test_an_action_reloaded_for_a_target_protected_since_is_released_with_a_note(conn, tmp_path):
    ip = start(conn, "block_ip", "198.51.100.77")
    mac = start(conn, "isolate_device", "02:00:00:00:00:99")
    other = start(conn, "block_ip", "203.0.113.70")
    cfg = cfg_with('\n[actions]\nprotected = ["198.51.100.0/24", "02:00:00:00:00:99"]\n')
    run = Neigh()
    gone = actions.release_protected(conn, cfg, run, now=NOW + 60, root=tmp_path)
    assert sorted(a.id for a in gone) == sorted([ip.id, mac.id])
    rows = {r["id"]: r for r in conn.execute("SELECT * FROM actions")}
    assert rows[ip.id]["released_by"] == "[actions] protected" and rows[other.id]["released_at"] is None
    script, n = actions.load_script(conn, NOW + 60)
    assert n == 1 and "203.0.113.70" in script and "198.51.100.77" not in script


def test_a_device_whose_address_is_not_known_stays_isolated_on_reload(conn, tmp_path):
    a = start(conn, "isolate_device", "02:00:00:00:00:98")
    cfg = cfg_with(LIST)                                     # address entries, and no table knows this MAC's address
    assert actions.release_protected(conn, cfg, Neigh(), now=NOW + 60, root=tmp_path) == []
    assert conn.execute("SELECT released_at FROM actions WHERE id = ?", (a.id,)).fetchone()[0] is None


# --- the list grows by an apply: released at the confirm ---------------------------------------

DEVICE = "02:00:00:00:00:99"


def listing(*items):
    return GOOD + f"\n[actions]\nprotected = {json.dumps(list(items))}\n"


class Box(Neigh):
    """The commands of a whole apply, with an nft that can refuse the scripts that take an element out."""
    def __init__(self, rows=()):
        super().__init__(rows)
        self.refuse = False

    def __call__(self, argv, input=None):
        if self.refuse and argv[0] == "nft" and "delete element" in (input or ""):
            return subprocess.CompletedProcess(argv, 1, "", "Error: Could not process rule: Device or resource busy")
        return super().__call__(argv, input)

    def let_out(self):
        return [s for s in self.scripts if s and "delete element" in s]


@pytest.fixture
def paths(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))         # the ledger `conn` has open
    p = apply.Paths(tmp_path / "root")
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.record_confirmed(p, GOOD)
    apply.boot(p, [FakeModule()])
    return p


def running_action(conn, kind="isolate_device", target=DEVICE, **kw):
    """One that started now by the real clock, which is the one a confirm goes by."""
    return actions.add(conn, cfg_with(), kind, target, 30, actor="brain:x", reason="t", run=Neigh(), root=ROOT,
                       bridged=False, netdev=False, **kw)


def released_by(conn, a):
    return conn.execute("SELECT released_by FROM actions WHERE id = ?", (a.id,)).fetchone()[0]


def put(paths, run, text):
    apply.apply(text, paths, run, modules=[FakeModule()])


def test_a_device_the_change_protects_is_let_out_at_the_confirm_and_not_before(conn, paths):
    a, other = running_action(conn), running_action(conn, target="02:00:00:00:00:98")
    run = Box()
    put(paths, run, listing(DEVICE))
    assert released_by(conn, a) is None and run.let_out() == []          # on trial: a release could not be taken back
    apply.confirm(paths, run)
    assert released_by(conn, a) == actions.PROTECTED_NOTE and released_by(conn, other) is None
    assert run.let_out() == [f"delete element inet swirlgate act_isolate {{ {DEVICE} }}\n"]


def test_an_address_entry_lets_out_the_device_a_lease_ties_to_it(conn, paths):
    a = running_action(conn)
    leases(paths.root, (PROTECTED_IP, DEVICE))
    run = Box()
    put(paths, run, listing(PROTECTED_IP))
    apply.confirm(paths, run)
    assert released_by(conn, a) == actions.PROTECTED_NOTE


def test_a_change_that_is_rolled_back_lets_nobody_out(conn, paths):
    a, run = running_action(conn), Box()
    put(paths, run, listing(DEVICE))
    apply.rollback(paths, run, modules=[FakeModule()])
    assert released_by(conn, a) is None and run.let_out() == []


def test_a_confirm_leaves_a_target_that_is_not_shown_to_be_protected(conn, paths):
    a, run = running_action(conn), Box()                    # an address entry, and no table knows the device's address
    put(paths, run, listing(PROTECTED_IP))
    apply.confirm(paths, run)
    assert released_by(conn, a) is None and run.let_out() == []


def test_an_nft_refusal_leaves_the_row_for_the_next_look_and_the_confirm_stands(conn, paths):
    a, run = running_action(conn), Box()
    run.refuse = True
    put(paths, run, listing(DEVICE))
    out = apply.confirm(paths, run)
    assert out["state"] == "idle" and out["failures"] == [] and paths.running.read_text() == listing(DEVICE)
    assert released_by(conn, a) is None
    run.refuse = False
    actions.release_protected(conn, apply._running_config(paths), run, root=paths.root)
    assert released_by(conn, a) == actions.PROTECTED_NOTE


def test_a_ledger_that_cannot_be_read_does_not_fail_the_confirm(conn, paths, monkeypatch):
    a, run = running_action(conn), Box()
    put(paths, run, listing(DEVICE))
    conn.execute("BEGIN IMMEDIATE")                         # another process holds the write lock and keeps it
    monkeypatch.setattr(actions, "LEDGER_WAIT_S", 0)
    out = apply.confirm(paths, run)
    conn.execute("ROLLBACK")
    assert out["state"] == "idle" and out["failures"] == [] and released_by(conn, a) is None


def test_a_confirm_that_adds_nothing_to_the_list_leaves_an_action_forced_past_it(conn, paths):
    run = Box()
    put(paths, run, listing(DEVICE))
    apply.confirm(paths, run)
    a = running_action(conn, force=True)
    put(paths, run, listing(DEVICE.upper(), "203.0.113.9"))         # the same entry in other letters, and a new one
    apply.confirm(paths, run)
    assert released_by(conn, a) is None and run.let_out() == []


def test_a_file_edited_in_place_and_then_applied_counts_as_a_change(conn, paths):
    a, run = running_action(conn), Box()
    paths.running.write_text(listing(DEVICE))
    put(paths, run, listing(DEVICE))
    apply.confirm(paths, run)
    assert released_by(conn, a) == actions.PROTECTED_NOTE


def test_a_confirm_on_a_box_with_no_ledger_makes_none(paths, tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "none"))
    run = Box()
    put(paths, run, listing(DEVICE))
    apply.confirm(paths, run)
    assert not (tmp_path / "none").exists()
