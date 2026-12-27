"""A triage whose packet holds the firewall's evidence, from the round to the verdict's actions, with a scripted model.
Addresses, MACs and names are invented."""
import json

import pytest
from pipeline_fakes import ANSWER, MS, Scripted, alerts, incident, poll, spread
from test_evidence_packet import HOST, HOSTILE, MAC, chan, view

from swirlagent import incidents, reports, triage
from swirlagent.pipeline import Pipeline

NOW = 1_795_000_000.0
STRANGER = "02:00:00:00:00:77"           # a MAC only the evidence shows
READS = {"alerts", "leases", "actions", "doctor", "host_view"}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Keeps(Scripted):
    """Keeps the packet of every triage."""

    def __init__(self, answer):
        super().__init__(answer)
        self.packets = []

    def chat(self, messages, tools, **kw):
        text = messages[1]["text"]
        if text.startswith("Task: triage"):
            self.packets.append(json.loads(text.split("(JSON):\n", 1)[1]))
        return super().chat(messages, tools, **kw)


def isolate(target, severity="urgent"):
    return {**ANSWER, "severity": severity, "mode": "defense",
            "actions": [{"kind": "isolate_device", "target": target, "minutes": 30, "reason": "it spreads"}]}


def rounds(answer, ch, *modes):
    """One poll in each mode, the host's alerts in every one. Returns the model."""
    model = Keeps(answer)
    p = Pipeline(MS(model), book=incidents.Book(), save=False)
    last = poll(NOW - 30, modes[0])
    for n, mode in enumerate(modes):
        cur = poll(NOW + 30 * n, mode, alerts(spread(HOST)))
        p.on_poll(ch, last, cur)
        last = cur
    return model


def test_a_triage_with_evidence_ends_in_one_step_and_the_tools_are_still_there():
    _, inc = incident()
    ch, model = chan(), Keeps(ANSWER)
    out = triage.run(inc, ch, model, "monitoring")
    assert out.ok and out.steps == model.calls == 1 and out.tools == []
    assert "evidence" in model.packets[0] and set(model.last[1]) == READS


@pytest.mark.parametrize("severity", ["urgent", "warn"])
@pytest.mark.parametrize("target", [MAC, STRANGER])
def test_a_name_in_the_evidence_changes_nothing_in_what_is_done_with_the_verdict(severity, target):
    """The same verdict, once with a harmless name in the evidence and once with an order: the firewall is asked for the
    same things in the same words. A device that only the evidence shows is no target."""
    def did(name):
        shown = view(name)
        shown["device"]["neighbours"] = [{"mac": STRANGER, "network": "home", "state": "stale"}]
        ch = chan(shown)
        [packet] = rounds(isolate(target, severity), ch, "defense").packets
        return packet, ch
    calm, quiet = did("laptop")
    packet, ch = did(HOSTILE)
    assert packet["evidence"]["dns"]["names"][0]["name"] == {"untrusted_text": HOSTILE}
    assert json.dumps(packet).count(HOSTILE) == json.dumps(packet).count(json.dumps({"untrusted_text": HOSTILE}))
    assert ch.calls == quiet.calls and calm["evidence"] != packet["evidence"]
    assert len(ch.told("isolate_device")) == (1 if (severity, target) == ("urgent", MAC) else 0)
    assert HOSTILE not in json.dumps(ch.calls)


def test_the_second_look_in_defense_asks_the_firewall_again():
    ch = chan()
    seen = iter([view(count=1), view(count=2)])
    first = ch.call

    def call(tool, args=None):
        if tool == "host_view":
            ch.results["host_view"] = next(seen)
        return first(tool, args)
    ch.call = call
    model = rounds({**ANSWER, "mode": "stay"}, ch, "monitoring", "defense")
    assert [(p["mode"], p["evidence"]["count"]) for p in model.packets] == [("monitoring", 1), ("defense", 2)]
    assert len(ch.told("host_view")) == 2
