"""A running timed action lengthened (swirlgate/actions.py `extend`): which action, the figures from the ledger's own
count, the nft script, what a failure leaves, and the time it has after a step of the clock, a reload and a reboot."""
import copy
import json
import re
import sqlite3
import subprocess

import pytest

from swirlgate import actions, db
from tests.test_actions_clock_step import MAC, YEAR
from tests.test_actions_downtime import Clocked

INET, BRIDGE, NETDEV = "inet swirlgate", "bridge swirlgate", "netdev swirlgate"
LINE = re.compile(r"(add|delete) element (\w+ swirlgate) (\S+) \{ (\S+)(?: timeout (\d+)s)? \}")


class Kernel(Clocked):
    """The fake firewall, whose nft works as the real one does: a script is one transaction, and taking out an
    element that is not there fails all of it. `other` holds the isolations of the bridge and netdev tables;
    `refuse` fails a script by its text, `dead` answers none."""

    def __init__(self, conn, monkeypatch):
        super().__init__(conn, monkeypatch)
        self.other = {BRIDGE: {}, NETDEV: {}}
        self.scripts: list[str] = []
        self.refuse = lambda script: False
        self.dead = False

    def __call__(self, argv, input=None):
        if argv[:3] != ["nft", "-f", "-"]:
            return super().__call__(argv, input)
        if self.dead:
            raise subprocess.TimeoutExpired(argv, 30)
        self.scripts.append(input)
        if self.refuse(input):
            return subprocess.CompletedProcess(argv, 1, "", "Error: Could not process rule: Device or resource busy")
        sets, other = copy.deepcopy(self.sets), copy.deepcopy(self.other)
        for line in input.splitlines():
            m = LINE.fullmatch(line)
            if m:
                into = sets[m[3]] if m[2] == INET else other[m[2]]
                if m[1] == "add":
                    into[m[4]] = int(m[5])
                elif into.pop(m[4], None) is None:
                    return subprocess.CompletedProcess(argv, 1, "", "Error: Could not process rule: No such file or directory")
            else:
                table, name = re.fullmatch(r"flush set (\w+ swirlgate) (\S+)", line).groups()
                (sets[name] if table == INET else other[table]).clear()
        self.sets, self.other = sets, other
        return subprocess.CompletedProcess(argv, 0, "", "")

    def extend(self, action, minutes, tables=False, **kw):
        kw = {"actor": "root", "reason": "still scanning"} | kw
        return actions.extend(self.conn, action.id, minutes, run=self, now=self.wall, bridged=tables, netdev=tables, **kw)

    def row(self, action):
        return dict(self.conn.execute("SELECT * FROM actions WHERE id = ?", (action.id,)).fetchone())

    def state(self):
        """Everything a refused lengthening must leave as it was."""
        return ([tuple(r) for table in ("actions", "actions_extended") for r in self.conn.execute(f"SELECT * FROM {table}")],
                db.get_setting(self.conn, actions.CLOCK_KEY), copy.deepcopy(self.sets), copy.deepcopy(self.other))


@pytest.fixture
def box(tmp_path, monkeypatch):
    c = db.connect(tmp_path / "state")
    yield Kernel(c, monkeypatch)
    c.close()


def the_sets_and_the_ledger_agree(box, action, left, n=1):
    assert box.left()[action.id] == left == box.kernel(n)
    assert box.odd() == []


# --- the figures ------------------------------------------------------------------------------------------------

def test_a_lengthened_action_runs_from_now_and_its_dates_span_its_whole_length(box):
    a = box.isolate(1, 5)
    box.advance(120)
    out = box.extend(a, 30)
    assert (out.expires_at, out.end_before) == (a.created_at + 120 + 1800, a.expires_at)
    assert (out.created_at, out.minutes, out.reason, out.actor) == (a.created_at, 32, "t", "root")
    assert (out.extended_at, out.extended_by) == (int(box.wall), "root")
    assert out.as_dict(box.wall)["seconds_left"] == 1800 and out.as_dict(box.wall)["extended_by"] == "root"
    the_sets_and_the_ledger_agree(box, a, 1800)
    box.advance(1799)
    assert box.left() == {a.id: 1}
    box.advance(2)
    assert box.left() == {} and box.sets["act_isolate"] == {} and box.odd() == []
    assert box.conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 1


@pytest.mark.parametrize("step", [-YEAR, -3600, 3600, YEAR])
def test_a_step_of_the_wall_clock_before_the_lengthening_changes_none_of_its_figures(box, step):
    a = box.isolate(1, 5)
    box.advance(60)
    box.step(step)
    box.advance(60)
    out = box.extend(a, 30)
    assert out.expires_at == a.created_at + 120 + 1800         # both dates by the clock that wrote the first
    the_sets_and_the_ledger_agree(box, a, 1800)
    box.step(-step)
    box.advance(600)
    the_sets_and_the_ledger_agree(box, a, 1200)


def test_an_action_lengthened_twice_counts_its_whole_length(box):
    a = box.isolate(1, 5)
    box.advance(60)
    box.extend(a, 10)
    box.advance(60)
    out = box.extend(a, 20)
    assert out.expires_at - out.created_at == 120 + 1200
    the_sets_and_the_ledger_agree(box, a, 1200)


def test_nothing_differs_right_after_a_lengthening_nor_when_the_first_end_passes(box):
    a = box.isolate(1, 5)
    box.advance(299 - actions.MIN_LEFT)
    box.extend(a, 30)
    assert box.odd() == []
    box.advance(60)                                            # past the end it had first
    assert box.odd() == [] and box.left() == {a.id: 1740}


# --- a reload and a reboot --------------------------------------------------------------------------------------

def test_a_reload_puts_it_back_with_the_time_the_lengthening_gave_it(box):
    a = box.isolate(1, 5)
    box.advance(100)
    box.extend(a, 30)
    box.advance(200)
    box.sets["act_isolate"].clear()
    actions.load(box.conn, box, now=box.wall, bridged=False, netdev=False)
    the_sets_and_the_ledger_agree(box, a, 1600)


def test_a_reboot_puts_it_back_with_the_time_it_had_left_and_its_downtime_is_taken_off(box):
    box.synced = True
    a = box.isolate(1, 5)
    box.advance(60)
    box.extend(a, 30)
    box.advance(60)
    box.stop()
    end = box.end_wall()
    box.restart(off=90)
    the_sets_and_the_ledger_agree(box, a, 1740)
    box.synced = True
    box.look()
    assert box.end_wall() == pytest.approx(end, abs=1)
    the_sets_and_the_ledger_agree(box, a, box.kernel())


@pytest.mark.parametrize("looked", [True, False], ids=["the_boots_first_look_was_made", "it_is_the_boots_first_look"])
def test_a_downtime_not_settled_yet_is_not_taken_off_an_action_lengthened_since(box, looked):
    box.synced = True
    a, other = box.isolate(1, 30), box.isolate(2, 30)
    box.advance(60)
    box.stop()
    box.restart(off=120, loaded_look=looked)
    box.extend(a, 60)
    carried = actions._tick(box.conn)["carry"]
    assert carried["keys"] == [f"{other.id}:{other.created_at}"]
    box.advance(30)
    box.synced = True
    box.look()
    assert box.left()[a.id] == box.kernel(1) == 3570           # only what passed since the lengthening
    assert box.left()[other.id] == box.kernel(2) == pytest.approx(1800 - 60 - 120 - 3 - 30, abs=1)
    assert box.odd() == []


def test_the_next_reboot_settles_a_lengthened_action_like_any_other(box):
    box.synced = True
    a = box.isolate(1, 30)
    box.advance(60)
    box.stop()
    box.restart(off=120)
    box.extend(a, 60)
    box.synced = True
    box.advance(30)
    box.look()
    box.advance(30)
    box.stop()
    end = box.end_wall()
    box.restart(off=300)
    box.synced = True
    box.look()
    assert box.end_wall() == pytest.approx(end, abs=1)


# --- which action, and what is refused -------------------------------------------------------------------------

def refused(box, action, minutes, match, **kw):
    before, scripts = box.state(), len(box.scripts)
    with pytest.raises(actions.ActionError, match=match):
        box.extend(action, minutes, **kw)
    assert box.state() == before and len(box.scripts) == scripts


def test_only_whoever_started_it_lengthens_it(box):
    mine, brains = box.isolate(1, 5), box.isolate(2, 5, actor="brain:b")
    refused(box, mine, 30, "was not started by brain:b: only its own", actor="brain:b")
    refused(box, brains, 30, "was not started by root", actor="root")
    assert box.extend(brains, 30, actor="brain:b").extended_by == "brain:b"


def test_an_ended_a_released_and_an_unknown_action_are_refused(box):
    a, b = box.isolate(1, 1), box.isolate(2, 5)
    box.release(b.id)
    refused(box, b, 30, "already released")
    box.advance(61)
    refused(box, a, 30, "already ended by itself")
    a.id = 99
    refused(box, a, 30, "there is no action 99")


def test_an_action_about_to_end_is_refused(box):
    a = box.isolate(1, 5)
    box.advance(296)
    refused(box, a, 30, "about to end by itself")


def test_it_is_never_shortened(box):
    a = box.isolate(1, 30)
    for minutes in (30, 10):
        refused(box, a, minutes, "is not longer")
    box.advance(1)
    assert box.extend(a, 30).left == 1800


@pytest.mark.parametrize("minutes", [0, 1441, True, "30", 5.0, None])
def test_the_minutes_are_checked(box, minutes):
    refused(box, box.isolate(1, 5), minutes, "minutes: 1 to 1440")


def test_the_reason_and_the_actor_are_checked(box):
    a = box.isolate(1, 5)
    refused(box, a, 30, "the reason", reason="two\nlines")
    refused(box, a, 30, "the reason", reason="x" * 201)
    refused(box, a, 30, "the actor", actor="")


def test_the_whole_length_stays_within_the_ceiling(box):
    a = box.isolate(1, 5)
    box.advance(120)
    refused(box, a, 29, "above the ceiling of 30 min", max_total_minutes=30)
    out = box.extend(a, 28, max_total_minutes=30)
    assert out.minutes == 30
    box.advance(60)
    refused(box, a, 28, "above the ceiling of 30 min", max_total_minutes=30)


def forget(box):
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps({"boot": box.boot, "mono": box.mono, "left": {}, "ended": []}))


def test_an_action_no_look_names_takes_the_kernels_time_first(box):
    a = box.isolate(1, 30)
    box.advance(600)
    forget(box)
    out = box.extend(a, 40)
    assert out.expires_at == a.created_at + 600 + 2400
    the_sets_and_the_ledger_agree(box, a, 2400)


def test_an_action_whose_time_nobody_can_tell_is_refused(box, monkeypatch):
    a = box.isolate(1, 30)
    box.advance(600)
    forget(box)
    monkeypatch.setattr(actions, "kernel_elements", lambda run: None)
    refused(box, a, 40, "its time is not known yet; try again in a moment")


# --- the sets --------------------------------------------------------------------------------------------------

def both(mac, seconds, *tables):
    return "".join(f"delete element {t} act_isolate {{ {mac} }}\nadd element {t} act_isolate {{ {mac} timeout {seconds}s }}\n"
                   for t in tables)


def isolate_everywhere(box, minutes=5):
    return actions.add(box.conn, box.cfg, "isolate_device", MAC % 1, minutes, actor="root", reason="t", run=box,
                       now=box.wall, bridged=True, netdev=True)


def test_one_script_replaces_the_timeout_in_every_table(box):
    a = isolate_everywhere(box)
    box.scripts.clear()
    box.extend(a, 30, tables=True)
    assert box.scripts == [both(MAC % 1, 1800, INET, BRIDGE, NETDEV)]
    assert box.kernel() == box.other[BRIDGE][MAC % 1] == box.other[NETDEV][MAC % 1] == 1800


def test_a_block_is_lengthened_in_its_own_set(box):
    a = box.add("block_ip", "2001:db8:1::/48", 5)
    box.scripts.clear()
    box.extend(a, 30)
    assert box.scripts == ["delete element inet swirlgate act_block_v6 { 2001:db8:1::/48 }\n"
                           "add element inet swirlgate act_block_v6 { 2001:db8:1::/48 timeout 1800s }\n"]


def test_an_element_gone_from_one_table_is_put_into_it(box):
    a = isolate_everywhere(box)
    box.other[BRIDGE].clear()
    box.scripts.clear()
    box.extend(a, 30, tables=True)
    assert box.scripts == [both(MAC % 1, 1800, INET, BRIDGE, NETDEV), both(MAC % 1, 1800, INET), both(MAC % 1, 1800, BRIDGE),
                           f"add element {BRIDGE} act_isolate {{ {MAC % 1} timeout 1800s }}\n", both(MAC % 1, 1800, NETDEV)]
    assert box.kernel() == box.other[BRIDGE][MAC % 1] == box.other[NETDEV][MAC % 1] == 1800


# --- what a failure leaves -------------------------------------------------------------------------------------

def test_when_nft_refuses_the_row_the_record_and_the_sets_are_as_they_were(box):
    a = box.isolate(1, 5)
    box.advance(60)
    before, box.refuse = box.state(), lambda script: True
    with pytest.raises(actions.ActionError, match="nft refused it.*busy$"):
        box.extend(a, 30)
    assert box.state() == before
    box.refuse = lambda script: False
    the_sets_and_the_ledger_agree(box, a, 240)


def test_when_nft_refuses_half_way_the_tables_already_done_get_the_old_time_back(box):
    a = isolate_everywhere(box)
    box.other[BRIDGE].clear()
    before = box.state()
    box.refuse = lambda script: script.count("\n") == 2 and NETDEV in script      # the last table's own script
    with pytest.raises(actions.ActionError, match="nft refused it"):
        box.extend(a, 30, tables=True)
    assert box.kernel() == box.other[NETDEV][MAC % 1] == box.other[BRIDGE][MAC % 1] == 300
    assert box.state()[:2] == before[:2]


class Failing:
    """The ledger's connection, one of whose statements fails."""

    def __init__(self, conn, what):
        self._conn, self._what = conn, what

    def execute(self, sql, *args):
        if sql.startswith(self._what):
            raise sqlite3.OperationalError("disk I/O error")
        return self._conn.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._conn, name)


@pytest.mark.parametrize("what", ["UPDATE actions", "INSERT OR REPLACE INTO actions_extended", "INSERT INTO settings", "COMMIT"],
                         ids=["the_row", "who_lengthened_it", "the_record", "the_commit"])
def test_when_the_ledger_cannot_be_written_the_sets_get_the_old_time_back(box, what):
    a = box.isolate(1, 5)
    box.advance(60)
    before, box.scripts[:] = box.state(), []
    real, box.conn = box.conn, Failing(box.conn, what)
    with pytest.raises(actions.ActionError, match="was not lengthened") as e:
        box.extend(a, 30)
    box.conn = real
    assert "could not be put back" not in str(e.value)
    assert box.scripts == [both(MAC % 1, 1800, INET), both(MAC % 1, 240, INET)]
    assert box.state() == before and not real.in_transaction
    the_sets_and_the_ledger_agree(box, a, 240)


def test_when_the_old_time_cannot_be_put_back_either_the_error_says_so(box):
    a = box.isolate(1, 5)
    box.advance(60)
    before = box.state()
    box.refuse = lambda script: "timeout 240s" in script
    real, box.conn = box.conn, Failing(box.conn, "UPDATE actions")
    with pytest.raises(actions.ActionError, match="old time could not be put back into the nft sets .*may hold it longer"):
        box.extend(a, 30)
    box.conn = real
    assert box.state()[:2] == before[:2]
    box.advance(300)                                           # the ledger's end has passed, the kernel's has not
    assert box.odd() == [f"{MAC % 1} in act_isolate has no running action in the ledger"]


def test_an_element_released_meanwhile_does_not_come_back_with_the_old_time(box):
    """Between a failed commit and the old time another process may release the action: the element stays out."""
    a = box.isolate(1, 5)
    real = box.conn

    class Released(Failing):
        def execute(self, sql, *args):
            if sql == "COMMIT":
                box.sets["act_isolate"].clear()
            return super().execute(sql, *args)
    box.conn = Released(real, "COMMIT")
    with pytest.raises(actions.ActionError):
        box.extend(a, 30)
    box.conn = real
    assert box.sets["act_isolate"] == {}


def test_an_nft_that_does_not_answer_is_a_refusal(box):
    a = box.isolate(1, 5)
    before, box.dead = box.state()[:2], True
    with pytest.raises(actions.ActionError, match="was not lengthened .*timed out.*could not be put back"):
        box.extend(a, 30)
    assert box.state()[:2] == before


# --- the messages and the schema -------------------------------------------------------------------------------

def test_the_messages_say_how_long_it_runs_from_now_and_who_lengthened_it(box):
    a, b = box.isolate(1, 5, actor="brain:b"), box.isolate(2, 5, actor="alice")
    box.advance(60)
    a, b = box.extend(a, 30, actor="brain:b"), box.extend(b, 60, actor="alice", reason="")
    assert (actions.severity("action.extend", a), actions.severity("action.extend", b)) == ("warn", "info")
    assert actions.announcement("action.extend", a, "address 192.0.2.7", "the model's verdict") == (
        "Isolated 02:00:00:aa:bb:01 (address 192.0.2.7) for 30 min from now (the brain)",
        "The brain (brain:b) lengthened action 1: 02:00:00:aa:bb:01 (address 192.0.2.7) stays isolated for 30 min from now; "
        "it ends by itself after that. Its reason: the model's verdict. Release it on the Actions page.")
    assert actions.announcement("action.extend", b, None, "") == (
        "Isolated 02:00:00:aa:bb:02 for 1 h from now",
        "Action 2 was lengthened by alice: it runs for 1 h from now. Reason: no reason given.")


def ledger_columns(conn):
    return [r["name"] for r in conn.execute("PRAGMA table_info(actions)")]


def test_a_ledger_of_the_version_before_is_read_with_nothing_lengthened(tmp_path):
    raw = sqlite3.connect(tmp_path / "swirlgate.db")
    n = next(i for i, m in enumerate(db.MIGRATIONS) if "extended_at" in m)
    for script in db.MIGRATIONS[:n]:
        raw.executescript(script)
    raw.execute(f"PRAGMA user_version = {n}")
    raw.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('block_ip', '203.0.113.7', 0, 60, 'root')")
    raw.commit()
    raw.close()
    conn = db.connect(tmp_path)
    assert [(x.extended_at, x.extended_by) for x in actions.recent(conn) + actions.live(conn, 30)] == [(None, None)]
    conn.close()


def test_a_lengthening_adds_nothing_to_the_table_an_older_version_reads_whole(box):
    """Versions up to 0.0.66 make their record of a row from every column of `actions`; one they do not know would stop
    them after a downgrade. What they read of a lengthened action is its new end."""
    a = box.isolate(1, 5)
    before = box.row(a)
    box.extend(a, 30)
    assert box.row(a) == {**before, "expires_at": a.created_at + 1800}
    assert ledger_columns(box.conn) == ["id", "kind", "target", "created_at", "expires_at", "actor", "reason",
                                        "released_at", "released_by"]


def test_a_lengthening_is_not_read_as_another_actions_that_got_its_id(box):
    a = box.isolate(1, 5)
    box.extend(a, 30)
    box.conn.execute("DELETE FROM actions")                    # a ledger made again starts its ids from 1
    box.advance(10)
    b = box.isolate(2, 5)
    assert b.id == a.id and b.extended_by is None and actions.live(box.conn, box.wall)[0].extended_by is None
