"""`swirlagent status` sums up incidents.jsonl: how many incidents ended with an action, and how long that took."""
import json

import pytest
from agent_fakes import FakeSystemctl, FakeTerminal

from swirlagent import cli, paths, timing

NOW = 1_795_000_000
DAY = 86400


@pytest.fixture(autouse=True)
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.setattr(cli.time, "time", lambda: float(NOW))
    paths.state_file().write_text(json.dumps({"last_ok": NOW - 20, "mode": "management"}))
    return tmp_path


def line(ago, by=None, action=None):
    return json.dumps({"at": NOW - ago, "incident": "20300101-001", "codes": ["ids.severe"], "score": 5, "verdict": None,
                       "acted_by": by, "action": "isolate_device" if by else None,
                       "seconds": {"seen": 1, "triage": None, "verdict": None, "action": action}})


def block():
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    out = term.said().splitlines()
    first = next(n for n, x in enumerate(out) if x.startswith("Time to action:"))
    return [x[17:] for x in out[first:]]


def test_with_no_line_it_says_so_in_one_line(box):
    assert block() == ["no closed incident recorded yet"]
    timing.incidents_log().write_text("")
    assert block() == ["no closed incident recorded yet"]


def test_the_two_windows_with_the_rule_and_the_model_apart():
    timing.incidents_log().write_text("\n".join([
        line(8 * DAY, "rule", 9000), line(3 * DAY, "rule", 300), line(2 * DAY, "model", 60), line(DAY, "rule", 10),
        line(500, "rule", 14), line(400, "rule", 31), line(300, "model", 41), line(200)]) + "\n")
    assert block() == ["last 24 hours: 4 of 5 incidents ended with an action",
                       "  by the rule: 3, median 14 s, longest 31 s",
                       "  by the model: 1, median 41 s, longest 41 s",
                       "last 7 days: 6 of 7 incidents ended with an action",
                       "  by the rule: 4, median 22 s, longest 5 min",
                       "  by the model: 2, median 50 s, longest 60 s"]


def test_an_action_with_no_known_time_is_counted_and_not_measured():
    timing.incidents_log().write_text(line(5, "rule", 20) + "\n" + line(4, "rule") + "\n" + line(3, "model") + "\n")
    assert block()[:3] == ["last 24 hours: 3 of 3 incidents ended with an action",
                           "  by the rule: 2, median 20 s, longest 20 s (1 with no time known)",
                           "  by the model: 1 (1 with no time known)"]


def test_no_incident_in_a_window_is_a_zero():
    timing.incidents_log().write_text(line(2 * DAY) + "\n")
    assert block() == ["last 24 hours: 0 of 0 incidents ended with an action",
                       "last 7 days: 0 of 1 incidents ended with an action"]


def test_the_rotated_file_counts_and_a_damaged_line_is_skipped():
    log = timing.incidents_log()
    log.with_name(log.name + ".1").write_text(line(60, "rule", 10) + "\n")
    log.write_text('{"at": 17\n[]\n{"at": "x"}\n{"at": NaN}\n\x00\n' + line(50, "rule", 20) + "\n"
                   + json.dumps({"at": NOW - 5, "acted_by": "rule", "seconds": [1]}) + "\n")
    assert block()[:2] == ["last 24 hours: 3 of 3 incidents ended with an action",
                           "  by the rule: 3, median 15 s, longest 20 s (1 with no time known)"]


def test_a_file_that_cannot_be_read_is_unknown_not_empty():
    timing.incidents_log().mkdir()
    [said] = block()
    assert said.startswith("unknown (IsADirectoryError reading ")
