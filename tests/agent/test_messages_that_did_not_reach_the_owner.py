"""A verdict whose message the firewall did not take is not "already told" in the digest."""
import pytest
from pipeline_fakes import Chan, Scripted
from test_decision_table import DST, NOW
from test_digest import ANSWER, at, box, packets  # noqa: F401
from test_digest import Chan as DigestChan
from test_digest import state as digest_state

from swirlagent import digest, incidents, reports, verdicts
from swirlagent.channel import ToolRefused
from swirlagent.signals import Signal

FULL = ToolRefused("20 notifications an hour: the budget is full")
DEDUPE = ToolRefused("about.isolate: 192.0.2.9 has had such a message in the last hour")
HELD = ToolRefused("about.isolate: 192.0.2.9 has had its action: the firewall's action 7 holds it now (until 14:00) "
                   "(12 min left)")
WARN = {"verdict": "real", "severity": "warn", "summary": "It scans.", "reasons": ["a scan"], "mode": "stay", "actions": []}


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def incident(host="192.0.2.9", now=NOW):
    book = incidents.Book()
    [inc] = book.add([Signal("ids.severe", host, 5, {"count": 2, "targets": [DST]})], now)
    return book, inc


@pytest.mark.parametrize("answer, untold", [(FULL, True), (DEDUPE, False), (HELD, False), ({"queued": True}, False)])
def test_a_verdict_is_untold_only_when_the_firewall_lost_its_message(answer, untold):
    _, inc = incident()
    verdicts.with_verdict(Chan({"notify": answer}), inc, WARN, "monitoring")
    assert inc.untold is untold


def test_a_later_message_that_goes_out_clears_it_and_the_book_keeps_it(tmp_path):
    book, inc = incident()
    verdicts.with_verdict(Chan({"notify": FULL}), inc, WARN, "monitoring")
    book.save(tmp_path / "book.json")
    again = incidents.Book.load(tmp_path / "book.json").incidents[inc.id]
    assert again.untold is True
    verdicts.with_verdict(Chan({"notify": {"queued": True}}), again, WARN, "monitoring")
    assert again.untold is False


def digest_book(**flags):
    book = incidents.Book.load()
    [inc] = book.add([Signal("ids.severe", "192.0.2.9", 5, {"count": 2})], at(7) - 500)
    inc.verdict = {"verdict": "real", "severity": "warn", "summary": "x", "mode": "stay", "actions": []}
    for k, v in flags.items():
        setattr(inc, k, v)
    book.save()
    return inc


def test_the_digest_does_not_say_already_told_of_a_verdict_nobody_heard(box, packets):  # noqa: F811
    inc = digest_book(untold=True)
    assert digest.run(DigestChan({}), digest_state(Scripted(ANSWER)), now=lambda: at(7))
    assert "already_told" not in packets[0]
    assert packets[0]["not_told"] == [{"incident": inc.id, "host": "192.0.2.9"}]


def test_an_incident_with_another_message_stays_already_told(box, packets):  # noqa: F811
    inc = digest_book(untold=True, urgent_told=True)
    packet = {}
    assert digest.with_told(packet, at(7)) and "not_told" not in packet
    assert [r["incident"] for r in packet["already_told"]] == [inc.id]


def test_the_catch_ups_news_check_does_not_take_its_host_for_told(box):  # noqa: F811
    digest_book(untold=True)
    assert digest.with_told({}, at(7)) == []
