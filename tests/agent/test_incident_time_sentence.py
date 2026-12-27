"""The incident report begins its timeline with the agent's own sentence on how long the incident took."""
import json

import pytest
from pipeline_fakes import Chan, Scripted

from swirlagent import incident_report, incidents, loop, reports, timing
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST, MAC = "192.0.2.10", "02:00:5e:00:53:10"
REPORT = {"title": "It scanned", "timeline": ["10:00 the scan began", "10:01 isolated"], "done": [], "open": [],
          "for_a_person": []}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def incident(verdict=None, acted=None, by="rule", kind="isolate_device"):
    [inc] = incidents.Book().add([Signal("ids.spread", HOST, 5, {"inside_targets": 10}, at=NOW - 12)], NOW)
    if verdict is not None:
        timing.mark(inc, "verdict_at", NOW - 12 + verdict)
    if acted is not None:
        timing.acted(inc, by, kind, NOW - 12 + acted)
        inc.did({"id": 8, "kind": kind, "target": MAC, "minutes": 30, "at": NOW, "by": by, "released": False})
    return inc


@pytest.mark.parametrize("inc,said", [
    (dict(verdict=38, acted=13), "From the first evidence to the isolation by the rule: 13 s. Seen after 12 s, verdict after 38 s."),
    (dict(verdict=38, acted=41, by="model"),
     "From the first evidence to the isolation by the model's verdict: 41 s. Seen after 12 s, verdict after 38 s."),
    (dict(acted=185, kind="block_ip"), "From the first evidence to the block by the rule: 3 min 5 s. Seen after 12 s, no verdict."),
    (dict(verdict=38), "From the first evidence to the verdict: 38 s. Seen after 12 s. No action was started."),
    (dict(), "Seen after 12 s, no verdict. No action was started."),
    (dict(verdict=-900, acted=-900), "From the first evidence to the isolation by the rule: not known. Seen after 12 s, "
                                     "verdict at a time not known."),
    (dict(verdict=-900), "Seen after 12 s, verdict at a time not known. No action was started.")])
def test_the_sentence(inc, said):
    assert timing.sentence(incident(**inc)) == said


def test_actions_taken_over_by_the_noise_incident_are_not_denied():
    inc = incident(verdict=38)
    inc.did({"id": 8, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW, "by": "rule", "released": False})
    assert timing.sentence(inc) == "From the first evidence to the first action: not known. Seen after 12 s, verdict after 38 s."


@pytest.mark.parametrize("s,said", [(0, "0 s"), (119, "119 s"), (120, "2 min"), (7199, "119 min 59 s"), (7200, "2 h"),
                                    (7860, "2 h 11 min")])
def test_a_span(s, said):
    assert timing.span(s) == said


def test_the_longest_sentence_fits_a_line_of_the_timeline():
    inc = incident(verdict=9_999_999, acted=9_999_999, by="model")
    assert len(timing.sentence(inc)) < loop.SCHEMAS["incident_report"]["properties"]["timeline"]["items"]["maxLength"]


def first_line(ch):
    [r] = ch.told("report")
    return r["body"].split("Timeline:\n", 1)[1].splitlines()


@pytest.mark.parametrize("copied", [True, False])
def test_the_models_report_has_it_first_and_once_whether_it_copied_it_or_not(copied):
    inc, ch = incident(38, 13), Chan()
    said = timing.sentence(inc)
    m = Scripted(answers={"incident_report": {**REPORT, "timeline": ([said] if copied else []) + REPORT["timeline"]}})
    incident_report.run(ch, m, inc, NOW + 600)
    assert first_line(ch)[:3] == [f"- {said}", "- 10:00 the scan began", "- 10:01 isolated"]
    assert ch.told("report")[0]["body"].count(said) == 1
    packet = json.loads(m.last[0][1]["text"].split("(JSON):\n", 1)[1])
    assert packet["time_to_action"] == said
    assert "`time_to_action`" in m.last[0][0]["text"] and "Compute nothing from times" in m.last[0][0]["text"]


def test_the_report_from_the_record_has_it_first():
    inc, ch = incident(38), Chan()
    incident_report.run(ch, None, inc, NOW + 600)
    assert first_line(ch)[0] == f"- {timing.sentence(inc)}" and "first signal" in first_line(ch)[1]


@pytest.mark.parametrize("model", [None, Scripted(answers={"incident_report": REPORT})])
def test_an_incident_without_times_has_a_report_as_before(model):
    inc, ch = incident(38, 13), Chan()
    inc.times = None
    incident_report.run(ch, model, inc, NOW + 600)
    assert "time_to_action" not in incident_report.packet(inc, NOW) and "first evidence" not in ch.told("report")[0]["body"]
