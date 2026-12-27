"""`[brain] incident_reads`: while the firewall's own data shows an inside address as triggered, the brain's `host_view`
of it holds every section, in any mode (swirlgate/mcp.py)."""
import json
import time
from pathlib import Path

import pytest

from swirlagent import signals
from swirlgate import config, db, mcp
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE
from tests.test_mcp_host_view import HOST, NOW, ON, SECTIONS, alerts, fresh_minute, helper, view  # noqa: F401 — a fixture
from tests.test_mcp_tools import Priv
from tests.test_web_brain import audit_rows, brain_env, call, paired_token, sent, tool_names  # noqa: F401
from tests.web_util import env  # noqa: F401

OTHER = "192.168.40.99"
BOX = "192.168.40.1"
WORDS = json.loads((Path(__file__).parent / "fixtures/refusal_wording.json").read_text())["not_triggered"]
NOTHING = frozenset({"brain", "health"})              # a mode that grants no section
QUIET = (0, alerts(count=2, severity={"high": 0, "medium": 1, "low": 1}, sids=1, by_sid=[], rows=[]))


@pytest.fixture(autouse=True)
def no_read_before():
    mcp._INCIDENT_READS.clear()


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "console")
    yield c
    c.close()


def severe(at=NOW - 50, **over):
    """The helper's answer about a host with one alert of severity 1; it filters by the window itself."""
    if at < NOW - 900:
        return QUIET
    row = {"at": at, "sid": 2005, "severity": 1, "direction": "to", "peer": "198.51.100.7", "peer_port": 443, "proto": "TCP"}
    return 0, alerts(rows=[row], **over)


def scan(origin=HOST, responders=30, ports=1, conns=31, failed=29, last=NOW - 20, updated=NOW - 10):
    return 0, {"available": True, "updated": updated, "window_s": 600, "truncated": False, "origins": [
        {"origin": origin, "responders": responders, "ports": ports, "max_responder_ports": ports, "conns": conns,
         "failed": failed, "last_at": last, "top_responders": []}]}


def quiet(**over):
    """A helper whose data triggers nothing, but for what the test sets."""
    return helper(**({"suricata_host": QUIET, "zeek_scans": scan(responders=1, conns=5, failed=0)} | over))


def fail(conn, at, detail=HOST, actor="(not signed in)", action="login.fail", times=1):
    for _ in range(times):
        conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)", (at, actor, action, detail))


def ask(tmp_path, conn, priv, groups=NOTHING, on=True, mode="management", **kw):
    client = Client(1, "b", "brain", kind="brain", groups=frozenset(groups), mode=mode, incident_reads=on)
    extra = kw.pop("extra", "")
    return view(tmp_path, client=client, priv=priv, conn=conn, extra=ON + "\n[brain]\nincident_reads = true\n" + extra, **kw)


def refused(answer):
    return answer == WORDS["message"]


def test_the_setting_is_off_by_default_and_takes_only_true_or_false():
    def load(line):
        cfg, errors = config.loads(EXAMPLE.read_text() + "\n[brain]\n" + line)
        return cfg, [f"{e.path}: {e.message}" for e in [*errors, *config.validate(cfg)]]
    cfg, errors = load("")
    assert cfg.brain.incident_reads is False and errors == []
    # off is the default and stays out of the written file: a version that does not know the key refuses a file with it
    assert "incident_reads" not in config.dumps(cfg)
    cfg, errors = load("incident_reads = true\n")
    assert cfg.brain.incident_reads is True and errors == []
    assert "incident_reads = true" in config.dumps(cfg) and config.loads(config.dumps(cfg))[0].brain.incident_reads is True
    for bad in ('"yes"', '["health"]'):
        assert load(f"incident_reads = {bad}\n")[1] == ["brain.incident_reads: true or false"]


def test_the_suricata_bar():
    assert mcp.INCIDENT_ALERTS == {"severity": 1, "alerts": 1} and mcp.INCIDENT_MINUTES == 15


def test_a_severe_alert_opens_every_section(tmp_path, conn):
    out = ask(tmp_path, conn, quiet(suricata_host=severe()))
    assert SECTIONS <= set(out) and out["not_granted"] == [] and out["address"] == HOST


def test_the_time_and_the_count_of_a_severe_alert_past_the_newest_rows_are_not_lost(tmp_path, conn):
    newer = [{"at": NOW - i, "sid": 2003, "severity": 3, "direction": "from", "peer": "198.51.100.7"} for i in range(50)]
    assert SECTIONS <= set(ask(tmp_path, conn, quiet(suricata_host=(0, alerts(rows=newer)))))


@pytest.mark.parametrize("at, opened", [(NOW - 60, True), (NOW - 14 * 60, True), (NOW - 16 * 60, False)])
def test_an_alert_counts_for_fifteen_minutes(tmp_path, conn, at, opened):
    priv = quiet(suricata_host=severe(at))
    out = ask(tmp_path, conn, priv)
    assert refused(out) is not opened
    assert ("suricata-host", "15", HOST) in priv.calls


def test_the_window_that_is_asked_for_does_not_widen_the_trigger(tmp_path, conn):
    """An hour of alerts may be asked for; what triggers is the last fifteen minutes."""
    class ByWindow(Priv):
        def __call__(self, verb, *args, input=None):
            if verb == "suricata-host":
                self.calls.append((verb, *args))
                return severe(NOW - 40 * 60 if args[0] == "15" else NOW - 60)
            return super().__call__(verb, *args, input=input)
    priv = ByWindow()
    priv.answers = quiet().answers
    assert refused(ask(tmp_path, conn, priv, minutes=60)) and ("suricata-host", "60", HOST) not in priv.calls


@pytest.mark.parametrize("over, opened", [
    ({}, True), ({"responders": 10, "conns": 10, "failed": 7}, True), ({"responders": 9, "conns": 10, "failed": 9}, False),
    ({"responders": 1, "ports": 50, "conns": 50, "failed": 50}, True), ({"responders": 1, "ports": 49}, False),
    ({"responders": 40, "conns": 40, "failed": 27}, False), ({"origin": OTHER}, False),
    ({"last": NOW - 16 * 60}, False), ({"updated": NOW - 16 * 60}, False)])
def test_a_scan_at_the_brains_numbers_opens_it(tmp_path, conn, over, opened):
    assert refused(ask(tmp_path, conn, quiet(zeek_scans=scan(**over)))) is not opened


def test_the_scan_numbers_are_the_owners(tmp_path, conn):
    priv = quiet(zeek_scans=scan(responders=6, conns=10, failed=10))
    assert refused(ask(tmp_path, conn, priv))
    assert SECTIONS <= set(ask(tmp_path, conn, priv, extra="\n[brain.thresholds]\nscan_hosts = 6\n"))


def test_a_scan_is_what_the_agent_takes_for_one():
    ours, agents = config.BrainThresholds(), signals.Thresholds()
    for responders in (0, 9, 10, 11):
        for ports in (0, 49, 50):
            for failed in (0, 69, 70, 100):
                row = {"responders": responders, "max_responder_ports": ports, "conns": 100, "failed": failed}
                assert mcp.scan_over(row, ours) == signals.scan_over(responders, ports, 100, failed, agents)


def test_failed_sign_ins_open_it(tmp_path, conn):
    fail(conn, NOW - 100, HOST + " name: root", times=9)
    assert refused(ask(tmp_path, conn, quiet()))
    fail(conn, NOW - 90, HOST + " name: admin")                       # the tenth
    assert SECTIONS <= set(ask(tmp_path, conn, quiet()))


@pytest.mark.parametrize("ago, opened", [(0, True), (14, True), (16, False)])
def test_a_run_of_failed_sign_ins_counts_for_fifteen_minutes(tmp_path, conn, ago, opened):
    fail(conn, NOW - ago * 60 - 200, times=5)
    fail(conn, NOW - ago * 60, times=5)
    assert refused(ask(tmp_path, conn, quiet())) is not opened


def test_what_is_no_run_of_failed_sign_ins(tmp_path, conn):
    fail(conn, NOW - 700, times=5)
    fail(conn, NOW - 100, times=5)                                    # ten, but not within five minutes
    fail(conn, NOW - 100, OTHER, times=20)                            # another address
    fail(conn, NOW - 100, action="login.limited", times=20)           # tries the console refused to look at
    fail(conn, NOW - 100, HOST + " name: x \u00d750")                 # a typed name is no count
    fail(conn, NOW + 4000, times=20)                                  # of a clock that was ahead
    assert refused(ask(tmp_path, conn, quiet()))


def test_sshds_failures_count_as_many_as_they_were(tmp_path, conn):
    fail(conn, NOW - 100, HOST + " \u00d79", actor="sshd")
    assert refused(ask(tmp_path, conn, quiet()))
    fail(conn, NOW - 90, HOST, actor="sshd")
    assert SECTIONS <= set(ask(tmp_path, conn, quiet()))


def test_the_grant_is_for_the_triggered_address_only(tmp_path, conn):
    """Everything the data holds is about HOST; no other address is opened by it."""
    class OnlyHost(Priv):
        def __call__(self, verb, *args, input=None):
            self.calls.append((verb, *args))
            if verb == "suricata-host" and args[1] != HOST:
                return QUIET
            return self.answers.get(verb, (2, {}))
    priv = OnlyHost()
    priv.answers = helper(zeek_scans=scan()).answers
    fail(conn, NOW - 60, times=20)
    assert SECTIONS <= set(ask(tmp_path, conn, priv))
    assert refused(ask(tmp_path, conn, priv, address=OTHER))
    assert ask(tmp_path, conn, priv, address="198.51.100.7") == "address: not on a network behind this firewall"


def test_an_address_that_is_not_triggered_answers_as_the_mode_says(tmp_path, conn):
    out = ask(tmp_path, conn, quiet(), groups={"alerts"})
    assert SECTIONS & set(out) == {"alerts", "actions"} and out["not_granted"] == ["device", "connections", "dns"]


def test_the_boxs_own_address_is_never_triggered(tmp_path, conn):
    fail(conn, NOW - 60, BOX, times=20)
    priv = helper(suricata_host=severe(), zeek_scans=scan(origin=BOX))
    assert refused(ask(tmp_path, conn, priv, address=BOX))
    out = ask(tmp_path, conn, priv, address=BOX, groups={"alerts"})
    assert SECTIONS & set(out) == {"alerts", "actions"}


def test_a_protected_host_and_a_tester_are_read_like_any(tmp_path, conn):
    out = ask(tmp_path, conn, quiet(suricata_host=severe()),
              extra=f'\n[actions]\nprotected = ["{HOST}"]\ntesters = ["{HOST}"]\n')
    assert SECTIONS <= set(out) and out["device"]["protected"] is True and out["device"]["tester"] is True


def test_a_source_that_does_not_answer_shows_nothing_and_hides_no_other(tmp_path, conn):
    assert refused(ask(tmp_path, conn, quiet(suricata_host=(2, {}), zeek_scans=(2, {}))))
    out = ask(tmp_path, conn, quiet(suricata_host=(2, {}), zeek_scans=scan()))
    assert "connections" in out and set(out["unavailable"]) == {"alerts"}


def test_with_the_setting_off_the_mode_decides_and_nothing_else(tmp_path, conn):
    fail(conn, NOW - 60, times=20)
    loud = helper(zeek_scans=scan())
    assert "which the management mode does not grant" in ask(tmp_path, conn, loud, on=False) and loud.calls == []
    out = ask(tmp_path, conn, loud, on=False, groups={"alerts"})
    assert SECTIONS & set(out) == {"alerts", "actions"} and "zeek-scans" not in {verb for verb, *_ in loud.calls}


def test_what_a_call_asks_of_the_helper(tmp_path, conn):
    """What decides the trigger is not read a second time for the sections."""
    priv = quiet(suricata_host=severe())
    ask(tmp_path, conn, priv)
    verbs = [verb for verb, *_ in priv.calls]
    assert sorted(verbs) == ["actions-status", "dns-queries", "neighbours", "suricata-host", "zeek-conns", "zeek-scans"]
    priv = quiet()
    ask(tmp_path, conn, priv)
    assert [verb for verb, *_ in priv.calls] == ["suricata-host", "zeek-scans"]
    priv = quiet(suricata_host=severe())
    ask(tmp_path, conn, priv, groups={"alerts", "devices", "dns", "traffic"})     # nothing to open: no question asked
    assert sorted(verb for verb, *_ in priv.calls) == sorted(verbs)


# The owner's record


def shared(conn):
    return audit_rows(conn, "brain.incident_read")


def test_the_first_read_is_recorded_with_the_sections_and_the_reasons(tmp_path, conn):
    fail(conn, NOW - 60, times=20)
    ask(tmp_path, conn, helper(suricata_host=severe(), zeek_scans=scan()), groups={"alerts"})
    assert shared(conn) == [("brain:b", f"{HOST}: device, connections, dns \u2014 Suricata alert of severity 1; "
                                        "scan of inside hosts; failed sign-ins to this box")]


def test_a_read_that_shared_nothing_more_is_not_recorded(tmp_path, conn):
    loud = quiet(suricata_host=severe())
    ask(tmp_path, conn, loud, on=False, groups={"alerts"})
    ask(tmp_path, conn, loud, groups={"alerts", "devices", "dns", "traffic"})
    ask(tmp_path, conn, quiet(), groups={"alerts"})
    ask(tmp_path, conn, quiet())
    off = (0, {"available": False})
    ask(tmp_path, conn, quiet(suricata_host=severe(), zeek_conns=off, dns_queries=(2, {})), groups={"alerts", "devices"})
    assert shared(conn) == []


def test_without_an_audit_trail_nothing_is_opened(tmp_path):
    assert refused(ask(tmp_path, None, quiet(suricata_host=severe())))


def test_one_row_for_as_long_as_the_address_stays_triggered(tmp_path, conn, monkeypatch):
    from tests import test_mcp_host_view

    def read(minute, alert, address=HOST):
        """A read at `minute`, the newest severe alert being of minute `alert`."""
        at = NOW + minute * 60
        monkeypatch.setattr(test_mcp_host_view, "NOW", at)            # the clock of `view`
        row = {"at": NOW + alert * 60, "sid": 2005, "severity": 1, "direction": "from", "peer": "198.51.100.7"}
        priv = quiet(suricata_host=(0, alerts(rows=[row])), zeek_scans=(2, {}))
        out = ask(tmp_path, conn, priv, address=address)
        return isinstance(out, dict), len(shared(conn))
    assert read(1, 0) == (True, 1)
    assert read(5, 0) == (True, 1) and read(14, 13) == (True, 1)
    assert read(27, 13) == (True, 1)                                  # still the period the alert of minute 13 prolonged
    assert read(41, 27) == (True, 1)                                  # an alert at 27, seen late, came before the end at 28
    assert read(60, 50) == (True, 2)                                  # it had ended at 42
    assert read(61, 50, OTHER) == (True, 3)                           # each address for itself
    assert read(-300, -301) == (True, 4)                              # the clock was set back: not hidden by an end ahead


# Over the console's endpoint, with the setting in the running configuration


def running(admin, on=True, grants='["health"]'):
    stage = admin.app.state.staging
    stage.running.write_text(EXAMPLE.read_text() + ON + f"\n[brain]\nincident_reads = {str(on).lower()}\n"
                             f"\n[brain.grants]\nmanagement = {grants}\n")


def test_the_tool_is_listed_with_the_setting_and_nothing_else_is(brain_env):  # noqa: F811
    admin, bc, conn, _ = brain_env
    token = paired_token(brain_env)
    running(admin, on=False)
    without = tool_names(bc, token)
    assert "host_view" not in without
    err = call(bc, token, "host_view", {"address": HOST})["error"]
    assert err["data"] == {"reason": "not_granted", "mode": "management"}
    running(admin)
    assert tool_names(bc, token) == without | {"host_view"}
    for name in ("alerts", "leases", "dns_queries", "counters", "isolate_device"):
        assert call(bc, token, name)["error"]["data"]["reason"] == "not_granted"


def test_brain_config_tells_the_agent(brain_env):  # noqa: F811
    admin, bc, conn, _ = brain_env
    token = paired_token(brain_env)
    for on in (True, False):
        running(admin, on)
        assert call(bc, token, "brain_config")["result"]["structuredContent"]["incident_reads"] is on


def test_offline_the_setting_gives_nothing(brain_env):  # noqa: F811
    from swirlgate import brain
    admin, bc, conn, sent_ = brain_env
    token = paired_token(brain_env)
    running(admin)
    brain.set_online(conn, None, False, actor="admin", emit=sent_)
    assert tool_names(bc, token) == {"heartbeat"}


def test_not_triggered_is_an_answer_the_agent_does_not_count_as_steering(brain_env):  # noqa: F811
    admin, bc, conn, _ = brain_env
    token = paired_token(brain_env)
    running(admin)
    admin.app.state.staging.priv.answers = {}
    for _ in range(5):
        res = call(bc, token, "host_view", {"address": HOST})["result"]
        assert res["isError"] is True and res["structuredContent"] == {"reason": "not_triggered"}
        assert res["content"][0]["text"] == WORDS["message"] == mcp.NOT_TRIGGERED.format(mode=WORDS["mode"])
    admin.app.state.mcp_flush()
    rows = [(r["action"], r["detail"]) for r in conn.execute("SELECT action, detail FROM audit WHERE actor LIKE 'brain%'")]
    assert ("mcp.call.host_view", "\u00d75") in rows
    assert not [a for a, _ in rows if a == "brain.refused" or a.startswith("mcp.refused.")]


def test_the_cap_on_the_reads_a_minute_writes_no_refusal_either(brain_env, monkeypatch):  # noqa: F811
    """What the agent reads back from `events` after a refusal of each kind makes no `brain.refused` signal: there is no
    row for its rule to leave out."""
    admin, bc, conn, _ = brain_env
    token = paired_token(brain_env)
    running(admin, grants='["health", "alerts"]')
    admin.app.state.staging.priv.answers = {}
    monkeypatch.setattr(mcp, "HOST_CALLS", 2)
    answers = [call(bc, token, "host_view", {"address": HOST})["result"] for _ in range(8)]
    refused_ = [r for r in answers if r["isError"]]
    assert len(refused_) == 6 and all("host_view: at most 2 calls" in r["content"][0]["text"] for r in refused_)
    running(admin)                                                          # no section granted: not triggered
    mcp._HOST_CALLS.clear()
    for _ in range(2):
        assert call(bc, token, "host_view", {"address": HOST})["result"]["structuredContent"] == {"reason": "not_triggered"}

    def seen():
        admin.app.state.mcp_flush()
        rows = [dict(r) for r in conn.execute("SELECT id, at AS time, actor, action, detail FROM audit ORDER BY id")]
        round_ = signals.Poll(time.time(), "management", {"events": {"events": rows, "last_id": rows[-1]["id"]}}, frozenset())
        return {r["action"] for r in rows}, {s.code for s in signals.evaluate(None, round_, signals.SignalState())}
    actions, codes = seen()
    assert "mcp.call.host_view" in actions and "brain.refused" not in codes
    assert not [a for a in actions if a == "brain.refused" or a.startswith("mcp.refused.")]
    for _ in range(4):                                                      # a tool outside the mode still counts
        call(bc, token, "counters", {})
    assert "brain.refused" in seen()[1]


def test_the_owner_finds_the_row_in_the_audit_page(brain_env):  # noqa: F811
    admin, bc, conn, _ = brain_env
    token = paired_token(brain_env)
    running(admin)
    fail(conn, int(time.time()) - 5, times=10)
    for _ in range(3):
        assert call(bc, token, "host_view", {"address": HOST})["result"]["isError"] is False
    [(actor, detail)] = shared(conn)
    assert actor == "brain:test" and detail.startswith(HOST + ": device") and detail.endswith("failed sign-ins to this box")
    page = admin.get("/audit").text
    assert "brain.incident_read" in page and detail in page
