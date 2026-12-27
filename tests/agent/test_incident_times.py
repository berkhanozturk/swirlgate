"""An incident keeps when its evidence began, was seen, judged and acted on: each once, on the firewall's clock."""
import json

import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import defense, incidents, loop, reports, timing
from swirlagent import pipeline as pl
from swirlagent.incidents import Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST, OTHER, MAC = "192.0.2.10", "192.0.2.20", "02:00:5e:00:53:10"
LEASES = {"leases": [{"mac": MAC, "ip": HOST, "hostname": "x"}], "untrusted": ["leases[].hostname"]}
VERDICT = {"verdict": "real", "severity": "warn", "summary": "It scans.", "reasons": ["r"], "mode": "stay", "actions": []}
ISOLATE = {**VERDICT, "severity": "urgent", "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it scans"}]}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield tmp_path
    reports.reset()


def sig(code="ids.severe", at=None, host=HOST, weight=5, **kw):
    return Signal(code, host, weight, {"sids": [1], "count": 1}, at=at, **kw)


def opened(*sigs, fw=NOW):
    book = Book()
    book.add(list(sigs), NOW, fw)
    return book, next(iter(book.incidents.values()))


def test_the_evidence_is_the_earliest_time_of_the_opening_signals_and_seen_is_the_poll():
    _, i = opened(sig(at=NOW - 12.0), sig("zeek.scan", at=NOW - 30.5), sig("ids.many"), fw=NOW + 0.9)
    assert i.times == {"evidence_at": int(NOW - 30.5), "seen_at": int(NOW)}
    assert all(type(v) is int for v in i.times.values())


def test_without_any_time_from_the_firewall_the_evidence_is_the_poll_on_the_firewalls_clock():
    _, i = opened(sig(), fw=NOW + 100)
    assert i.times == {"evidence_at": NOW + 100, "seen_at": NOW + 100}


@pytest.mark.parametrize("at", [NOW + 2, NOW + 100_000, 0, float("nan"), True])
def test_evidence_is_never_later_than_the_round_that_saw_it_and_a_bad_time_is_none(at):
    _, i = opened(sig(at=at))
    assert i.times == {"evidence_at": NOW, "seen_at": NOW}


def test_another_hosts_signal_does_not_date_the_incident():
    book, _ = opened(sig(at=NOW - 5), sig(at=NOW - 60, host=OTHER))
    assert {i.host: i.times["evidence_at"] for i in book.incidents.values()} == {HOST: NOW - 5, OTHER: NOW - 60}


def test_a_later_signal_with_an_earlier_time_moves_nothing():
    book, i = opened(sig(at=NOW - 5))
    before = dict(i.times)
    book.add([sig("ids.spread", at=NOW - 300)], NOW + 30)
    book.add([sig("ids.severe", at=NOW + 40)], NOW + 60)
    assert i.times == before and i.evidence_at == NOW + 40          # the newest evidence is another field


def test_a_moment_and_the_action_are_written_once():
    _, i = opened(sig())
    timing.mark(i, "verdict_at", NOW + 9.7)
    timing.mark(i, "verdict_at", NOW + 50)
    timing.acted(i, "calibration", "isolate_device", NOW + 20)
    timing.acted(i, "model", "block_ip", NOW + 60)
    assert i.times["verdict_at"] == NOW + 9 and i.times["acted_at"] == NOW + 20
    assert (i.times["acted_by"], i.times["acted_kind"]) == ("rule", "isolate_device")


def test_a_first_action_without_a_known_start_is_not_replaced_by_a_later_one():
    _, i = opened(sig())
    timing.acted(i, "model", "isolate_device", timing.started_at({"id": 3}, 30))
    timing.acted(i, "rule", "block_ip", NOW + 60)
    assert i.times["acted_by"] == "model" and "acted_at" not in i.times


def test_a_restart_keeps_the_moments_and_they_still_do_not_move():
    book, i = opened(sig(at=NOW - 7))
    timing.mark(i, "triage_at", NOW + 1)
    timing.mark(i, "verdict_at", NOW + 9)
    timing.acted(i, "model", "isolate_device", NOW + 10)
    book.save()
    again = Book.load().incidents[i.id]
    assert again.times == i.times and len(again.times) == 7
    timing.mark(again, "triage_at", NOW + 500)
    assert again.times == i.times


def test_an_incident_of_an_older_agents_book_has_none_and_gets_none(state):
    book, i = opened(sig(at=NOW - 7))
    data = book.as_dict()
    del data["incidents"][0]["times"]
    (state / "incidents.json").write_text(json.dumps(data))
    book = Book.load()
    old = book.incidents[i.id]
    book.add([sig("ids.spread", at=NOW)], NOW + 30)
    timing.mark(old, "verdict_at", NOW + 40)
    timing.acted(old, "rule", "isolate_device", NOW + 41)
    assert old.times is None


@pytest.mark.parametrize("raw", [None, [], {"evidence_at": 1}, {"evidence_at": "x", "seen_at": 2},
                                 {"evidence_at": float("inf"), "seen_at": 2}])
def test_damaged_times_are_none(raw):
    assert timing.clean(raw) is None


def test_stored_evidence_later_than_the_round_that_saw_it_is_that_rounds():
    assert timing.clean({"evidence_at": 9, "seen_at": 2}) == {"evidence_at": 2, "seen_at": 2}


def test_a_stored_action_of_an_unknown_kind_is_dropped_with_its_time():
    raw = {"evidence_at": 1, "seen_at": 2, "acted_at": 3, "acted_by": "rule", "acted_kind": "reboot", "x": 1}
    assert timing.clean(raw) == {"evidence_at": 1, "seen_at": 2}


def test_the_noise_incident_begins_with_the_first_of_what_it_holds_and_takes_no_action_over():
    book = Book()
    for n in range(incidents.MAX_OPEN):
        book.add([sig(at=NOW - 100 + n, host=f"192.0.2.{n + 1}")], NOW + n)
    first = next(i for i in book.incidents.values() if i.host == "192.0.2.1")
    timing.acted(first, "rule", "isolate_device", NOW + 1)
    book.add([sig(at=NOW, host="192.0.2.200")], NOW + 30)
    noise = next(i for i in book.incidents.values() if i.host == incidents.NOISE_HOST)
    assert first.id not in book.incidents
    assert noise.times == {"evidence_at": NOW - 100, "seen_at": NOW}


# --- where the pipeline writes them --------------------------------------------------------------------------

def pipe(book, model, clock, offset=0):
    p = Pipeline(MS(model), book=book, save=False, clock=lambda: clock[0])
    p.fwclock.set_offset(offset)
    p._round = (NOW, clock[0])
    return p


@pytest.fixture
def slow(monkeypatch):
    """A triage that waits 14 s for the model slot and answers 24 s later; `answer` may be changed."""
    clock, ans = [500.0], {"answer": VERDICT, "slot": True}

    def run(*a, on_slot=None, **k):
        clock[0] += 14
        if ans["slot"]:
            on_slot()
        clock[0] += 24
        return loop.Outcome(ans["answer"] is not None, "" if ans["answer"] else "busy", ans["answer"])
    monkeypatch.setattr(pl.triage, "run", run)
    return clock, ans


@pytest.mark.parametrize("watched", [False, True])
def test_triage_and_verdict_are_dated_when_they_happen_on_the_firewalls_clock(slow, watched):
    clock, _ = slow
    book, i = opened(sig(at=NOW + 95), fw=NOW + 100)
    p = pipe(book, Scripted(), clock, offset=100)
    if watched:
        p.watch = lambda ch: (None, None)
    p._one(Chan({"leases": LEASES}), i, "monitoring", NOW)
    assert i.times == {"evidence_at": NOW + 95, "seen_at": NOW + 100, "triage_at": NOW + 114, "verdict_at": NOW + 138}


def test_a_triage_that_never_got_the_slot_leaves_both_absent_and_the_next_one_dates_them(slow):
    clock, ans = slow
    ans.update(answer=None, slot=False)
    book, i = opened(sig())
    p = pipe(book, Scripted(), clock)
    p._one(Chan({"leases": LEASES}), i, "monitoring", NOW)
    assert "triage_at" not in i.times and "verdict_at" not in i.times and i.verdict == {"no_model": True}
    ans.update(answer=VERDICT, slot=True)
    p._one(Chan({"leases": LEASES}), i, "monitoring", NOW)
    assert i.times["triage_at"] == NOW + 38 + 14 and i.times["verdict_at"] == NOW + 38 + 38


def test_the_verdicts_action_starts_at_the_firewalls_end_minus_its_length(slow):
    clock, ans = slow
    ans["answer"] = ISOLATE
    book, i = opened(sig(at=NOW - 3))
    ends = int(NOW) + 41 + 30 * 60
    ch = Chan({"leases": LEASES, "actions": {"live": []},
               "isolate_device": {"id": 8, "minutes": 30, "expires_at": ends}})
    pipe(book, Scripted(), clock)._one(ch, i, "defense", NOW)
    assert ch.told("isolate_device")
    assert (i.times["acted_at"], i.times["acted_by"], i.times["acted_kind"]) == (NOW + 41, "model", "isolate_device")


def test_an_action_of_a_firewall_that_gives_no_end_is_never_dated_by_the_agent(slow):
    clock, ans = slow
    ans["answer"] = ISOLATE
    book, i = opened(sig())
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 8}})
    pipe(book, Scripted(), clock)._one(ch, i, "defense", NOW)
    assert i.times["acted_by"] == "model" and "acted_at" not in i.times


def test_the_rules_action_is_a_rules():
    book, i = opened(sig(), sig("ids.spread"))
    ch = Chan({"leases": LEASES, "actions": {"live": []},
               "isolate_device": {"id": 8, "minutes": 30, "expires_at": int(NOW) + 1805}})
    d = defense.Defense()
    d.fallback(ch, i, "defense", "act", NOW, None, cause="no model")
    assert (i.times["acted_at"], i.times["acted_by"]) == (NOW + 5, "rule")


def test_an_action_found_in_the_ledger_after_a_lost_answer_has_the_ledgers_start(slow):
    clock, _ = slow
    book, i = opened(sig())
    row = {"id": 9, "kind": "isolate_device", "target": MAC, "reason": f"{i.id}: rule", "created_at": int(NOW) + 6,
           "expires_at": int(NOW) + 1806}
    p = pipe(book, None, clock)
    p._adopt_lost(Chan({"actions": {"live": [row]}}), i, {"answer": None, "n": 0}, NOW)
    assert i.acted and i.times["acted_at"] == NOW + 6 and i.times["acted_by"] == "rule"
