"""A closed incident is one line in incidents.jsonl: how long after its first evidence it was seen, judged, acted on."""
import json

import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import incidents, loop, reports, timing
from swirlagent import pipeline as pl
from swirlagent.incidents import Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

NOW = 1_795_000_000.0
HOST, MAC = "192.0.2.10", "02:00:5e:00:53:10"
CLOSED = NOW + incidents.WINDOW_S + 1
SECRET = "SECRET words of the model"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: cur.results.get("found", []))
    reports.reset()
    yield tmp_path
    reports.reset()


def sig(code="ids.severe", at=NOW - 12, host=HOST, weight=5):
    return Signal(code, host, weight, {"sids": [1], "count": 1}, at=at)


def lines(state):
    path = state / "incidents.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def round_(p, at, *found):
    p.on_poll(Chan(), None, Poll(at, "management", {"found": list(found)}))


def acted(book, moments=(("triage_at", 1), ("verdict_at", 26))):
    inc = next(iter(book.incidents.values()))
    for moment, after in moments:
        timing.mark(inc, moment, NOW + after)
    timing.acted(inc, "model", "isolate_device", NOW + 29)
    inc.did({"id": 8, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW, "by": "model", "released": False})
    inc.verdict, inc.triaged_score = {"verdict": "real", "severity": "urgent"}, inc.score
    return inc


def test_the_line_comes_when_the_incident_closes_and_only_once(state):
    book = Book()
    book.add([sig(), sig("zeek.scan")], NOW)
    inc = acted(book)
    p = Pipeline(None, book=book)
    round_(p, NOW + incidents.WINDOW_S)                 # still open to the second
    assert lines(state) == []
    round_(p, CLOSED)
    round_(p, CLOSED + 30)
    [line] = lines(state)
    assert line.pop("at") > 0
    assert line == {"incident": inc.id, "codes": ["ids.severe", "zeek.scan"], "score": 10, "verdict": "real",
                    "acted_by": "model", "action": "isolate_device",
                    "seconds": {"seen": 12, "triage": 13, "verdict": 38, "action": 41}}


def test_a_restart_writes_no_second_line_and_one_that_closed_meanwhile_gets_its_own(state):
    book = Book()
    book.add([sig()], NOW)
    book.save()
    round_(Pipeline(None), CLOSED)                       # closed while the agent did not run
    round_(Pipeline(None), CLOSED + 30)                  # a second start
    assert len(lines(state)) == 1


def test_an_incident_with_no_action_and_no_model_writes_its_line(state):
    p = Pipeline(None)
    round_(p, NOW, sig())
    round_(p, CLOSED)
    [line] = lines(state)
    assert line["verdict"] is line["acted_by"] is line["action"] is None
    assert line["seconds"] == {"seen": 12, "triage": None, "verdict": None, "action": None}


def test_the_line_names_no_host_and_nothing_the_model_said(state):
    answer = {"verdict": "real", "severity": "warn", "summary": SECRET, "reasons": [SECRET], "mode": "stay", "actions": []}
    p = Pipeline(MS(Scripted(answer)))
    round_(p, NOW, sig())
    round_(p, CLOSED)
    raw = (state / "incidents.jsonl").read_text()
    assert json.loads(raw)["verdict"] == "real" and json.loads(raw)["seconds"]["triage"] is not None
    assert HOST not in raw and MAC not in raw and "SECRET" not in raw


def test_below_the_triage_score_there_is_no_line(state):
    p = Pipeline(None)
    round_(p, NOW, sig(weight=2))
    round_(p, CLOSED)
    assert lines(state) == [] and p.book.incidents == {}


def test_an_incident_of_an_older_agents_book_writes_none(state):
    book = Book()
    book.add([sig()], NOW)
    next(iter(book.incidents.values())).times = None
    round_(Pipeline(None, book=book), CLOSED)
    assert lines(state) == []


def test_an_incident_merged_into_the_noise_ends_with_its_own_times(state):
    book = Book()
    book.add([sig()], NOW)
    inc = acted(book)
    for n in range(incidents.MAX_OPEN - 1):
        book.add([sig(host=f"192.0.2.{n + 100}")], NOW + n + 1)
    p = Pipeline(None, book=book)
    round_(p, NOW + 60, sig(host="192.0.2.250", at=NOW + 60))
    assert inc.id not in book.incidents
    mine = [x for x in lines(state) if x["incident"] == inc.id]
    assert len(mine) == 1 and mine[0]["seconds"]["action"] == 41
    round_(p, NOW + 60 + incidents.WINDOW_S + 1)
    assert len([x for x in lines(state) if x["acted_by"]]) == 1             # the noise incident counts no action again


@pytest.mark.parametrize("after,want", [(-1, 0), (-3, 0), (-4, None), (0, 0), (90, 90)])
def test_a_moment_a_little_before_the_evidence_is_at_it_and_a_clock_set_back_is_unknown(after, want):
    assert timing.seconds({"evidence_at": 1000, "seen_at": 1000, "acted_at": 1000 + after})["action"] == want


def test_the_file_is_rotated_like_the_runs(state):
    (state / "incidents.jsonl").write_text("x" * loop.RUNS_MAX)
    round_(p := Pipeline(None), NOW, sig())
    round_(p, CLOSED)
    assert (state / "incidents.jsonl.1").stat().st_size == loop.RUNS_MAX and len(lines(state)) == 1


def test_it_is_not_written_through_a_link_and_a_failure_stops_nothing(state, capsys):
    victim = state / "victim"
    victim.write_text("keep")
    (state / "incidents.jsonl").symlink_to(victim)
    round_(p := Pipeline(None), NOW, sig())
    round_(p, CLOSED)
    assert victim.read_text() == "keep" and "incident_line_not_written" in capsys.readouterr().err
