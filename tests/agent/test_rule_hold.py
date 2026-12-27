"""A rule holds first, for five minutes and before the model is asked, and the verdict decides how that ends
(swirlagent/ruleshold.py). The firewall here keeps a ledger, so an action lengthened is one action whose end moved.
Addresses and MACs are invented."""
import threading

import pytest
from pipeline_fakes import MS, TOOLS, Chan, Scripted

from swirlagent import incident_report, incidents, reports, ruleshold, triage
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST, MAC = "192.0.2.10", "02:00:5e:00:53:10"
DST = "192.0.2.31"                       # a protected host
LEASES = {"leases": [{"mac": MAC, "ip": HOST, "hostname": "laptop"}], "untrusted": ["leases[].hostname"]}
EVERY_TOOL = TOOLS + [{"name": "action_extend", "description": "", "schema": {"type": "object"}}]
ISOLATE = {"kind": "isolate_device", "target": MAC, "minutes": 60, "reason": "it spreads"}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Box(Chan):
    """The firewall: its mode, its ledger, its clock (`now`), and what it lists."""

    def __init__(self, mode="defense", extends=True, **results):
        super().__init__({"leases": LEASES, **results})
        self.mode, self.now, self.rows, self.ended = mode, NOW, [], []
        self.listed = EVERY_TOOL if extends else TOOLS
        self.ceiling = 240

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        out = self.results.get(tool)
        if isinstance(out, Exception):
            raise out
        self.ended += [r for r in self.rows if r["expires_at"] <= self.now]
        self.rows = [r for r in self.rows if r["expires_at"] > self.now]
        if tool == "mode_get":
            return {"mode": self.mode, "by": "brain:test"}
        if tool == "mode_set":
            self.mode = args["mode"]
            return {"mode": self.mode}
        if tool == "actions":
            return {"live": [{**r, "seconds_left": int(r["expires_at"] - self.now)} for r in self.rows], "recent": self.ended}
        if tool == "isolate_device":
            row = {"id": 11 + len(self.rows) + len(self.ended), "kind": tool, "target": args["mac"], "created_at": int(self.now),
                   "expires_at": int(self.now) + args["minutes"] * 60, "actor": "brain:test", "reason": args["reason"]}
            self.rows.append(row)
            return {"id": row["id"], "expires_at": row["expires_at"], "minutes": args["minutes"]}
        if tool == "action_extend":
            [row] = [r for r in self.rows if r["id"] == args["id"]] or [None]
            if row is None:
                raise ToolRefused(f"action {args['id']} already ended by itself")
            end = int(self.now) + args["minutes"] * 60
            if end - row["created_at"] > self.ceiling * 60:
                raise ToolRefused(f"its whole length would be above the ceiling of {self.ceiling} min")
            assert args["minutes"] >= 5 and end > row["expires_at"]
            row["expires_at"] = end
            return {"extended": True, "id": row["id"], "expires_at": end}
        if tool == "action_release":
            [row] = [r for r in self.rows if r["id"] == args["id"]] or [None]
            if row is None:
                raise ToolRefused(f"action {args['id']} already ended by itself")
            self.rows.remove(row)
            self.ended.append({**row, "released_at": int(self.now), "released_by": "brain:test"})
            return {"released": True, "id": row["id"]}
        return out if out is not None else {"ok": True}

    def held(self):
        return [(r["target"], r["expires_at"] - int(self.now)) for r in self.rows if r["expires_at"] > self.now]


class Watched(Scripted):
    """The scripted model; `asked(self)` runs when the triage reaches it."""

    def __init__(self, answer, asked=lambda: None):
        super().__init__(answer)
        self.asked = asked

    def chat(self, messages, tools, **kw):
        if "Task: triage" in messages[1]["text"]:
            self.asked()
            self.packet = messages[1]["text"]
        return super().chat(messages, tools, **kw)


def verdict(v="real", severity="urgent", actions=(), mode="stay"):
    return {"verdict": v, "severity": severity, "summary": "An inside host spreads.", "reasons": ["many targets"],
            "mode": mode, "actions": list(actions)}


def spreading(at=NOW - 3, host=HOST):
    return [Signal("ids.severe", host, 5, {"sids": [2000001], "count": 1, "targets": ["192.0.2.40"]}, at=at),
            Signal("ids.spread", host, 5, {"inside_targets": 10, "targets": ["192.0.2.40"]}, at=at)]


def attacking(at=NOW - 3, host=HOST):
    return [Signal("ids.severe", host, 5, {"sids": [2100498], "count": 4, "targets": [DST]}, at=at)]


class Run:
    """A pipeline driven round by round, the signals of each round given."""

    def __init__(self, model=None, box=None, fallback="act", protected=(), testers=(), ok=True, ceiling=None,
                 extends=False):
        self.box = box or Box()
        ms = MS(model, ok, fallback)
        ms.owner = Owner.from_config({"protected": list(protected), "testers": list(testers)})
        ms.ceiling, ms.extends = ceiling, extends
        self.p = Pipeline(ms, book=incidents.Book(), save=False)
        self.p._evaluate = lambda prev, cur, now: self.found
        if self.box.mode == "defense":          # defense goes on: this is no entering, with its second looks
            d = self.p.defense
            d.last_mode, d.entered_at, d.renewed_at, self.p._restored = "defense", NOW - 60, NOW - 60, True

    def round(self, at=0, signals=()):
        self.box.now, self.found = NOW + at, list(signals)
        self.p.on_poll(self.box, None, type("P", (), {"at": NOW + at, "mode": self.box.mode})())
        return self

    @property
    def inc(self):
        [i] = self.p.book.incidents.values()
        return i

    def notes(self, severity=None):
        return [n for n in self.box.told("notify") if severity in (None, n["severity"])]

    def body(self):
        return self.box.told("report")[-1]["body"]


# --- the hold ----------------------------------------------------------------------------------------------------

def test_the_host_is_isolated_for_five_minutes_before_the_model_is_asked_and_the_agent_says_nothing_of_it():
    box = Box()
    model = Watched(verdict("unclear", "info"), lambda: seen.append((box.held(), len(box.told("notify")))))
    seen = []
    r = Run(model, box).round(0, spreading())
    assert seen == [([(MAC, 300)], 0)]
    [asked] = box.told("isolate_device")
    assert asked == {"mac": MAC, "minutes": 5, "reason": (
        f"{r.inc.id}: a five-minute hold by the rule (ids.severe+ids.spread) while the model looks; its verdict decides "
        "how the hold ends")}
    assert r.inc.acted[0]["by"] == "rule" and r.inc.fallback
    assert (r.inc.times["acted_at"], r.inc.times["acted_by"]) == (int(NOW), "rule")


def test_the_packet_marks_the_hold_as_the_rules_own():
    model = Watched(verdict("unclear", "info"))
    Run(model).round(0, spreading())
    assert triage.HOLD_NOTE in model.packet
    other = Box()
    other.rows.append({"id": 3, "kind": "block_ip", "target": "203.0.113.5", "created_at": NOW, "expires_at": NOW + 60})
    _, inc = incidents.Book(), incidents.Incident("20251203-001", HOST, NOW, NOW)
    assert "hold" not in triage.packet(inc, other, "defense")["running_actions"][0]


def test_an_attack_on_a_protected_host_is_held_by_its_own_rule_as_the_rule():
    r = Run(Watched(verdict("unclear", "info")), protected=[DST]).round(0, attacking())
    assert r.box.told("isolate_device")[0]["reason"] == (
        f"{r.inc.id}: a five-minute hold by the rule (severe IDS alerts at a protected host) while the model looks; its "
        "verdict decides how the hold ends")
    assert r.inc.acted[0]["by"] == "rule" and r.inc.protected_rule and not r.inc.fallback


def test_the_reason_does_not_promise_a_verdict_when_no_model_can_look():
    r = Run().round(0, spreading())
    assert "no model can look at it now, and without a verdict the hold is lengthened" in r.box.told("isolate_device")[0]["reason"]


def test_below_defense_the_mode_is_raised_first_where_the_grants_show_the_tool():
    box = Box("monitoring")
    Run(Watched(verdict("unclear", "info")), box).round(0, spreading())
    names = box.names()
    assert box.mode == "defense" and names.index("mode_set") < names.index("isolate_device")
    assert box.told("isolate_device")[0]["minutes"] == 5


def test_every_incident_of_a_round_is_held_before_the_first_model_call():
    second, mac2 = "192.0.2.11", "02:00:5e:00:53:11"
    box = Box(leases={"leases": [*LEASES["leases"], {"mac": mac2, "ip": second, "hostname": "b"}], "untrusted": []})
    seen = []
    Run(Watched(verdict("unclear", "info"), lambda: seen.append(len(box.held()))), box).round(
        0, spreading() + spreading(host=second))
    assert seen == [2, 2]


@pytest.mark.parametrize("kw", [{"testers": [HOST]}, {"testers": [MAC]}, {"protected": [HOST]}, {"protected": [MAC]}])
def test_a_tester_and_a_protected_host_are_never_held(kw):
    r = Run(Watched(verdict("unclear", "info")), **kw).round(0, spreading())
    assert r.box.told("isolate_device") == [] and r.box.told("mode_set") == []


def test_two_devices_that_claim_the_address_are_not_held():
    box = Box(neighbours={"neighbours": [{"address": HOST, "mac": "02:00:5e:00:53:99"}]})
    box.listed = EVERY_TOOL + [{"name": "neighbours"}]
    r = Run(Watched(verdict("unclear", "info")), box).round(0, spreading())
    assert box.told("isolate_device") == [] and r.inc.rule_pending["cause"] == "no_mac"
    [n] = r.notes("urgent")
    assert "two devices claim this address" in n["text"] and "The rule wanted to hold it before the model looks." in n["text"]


def test_a_device_a_person_isolated_is_not_held_again():
    box = Box()
    box.rows.append({"id": 3, "kind": "isolate_device", "target": MAC, "created_at": NOW - 60, "expires_at": NOW + 600,
                     "actor": "alice", "reason": ""})
    box.listed = EVERY_TOOL + [{"name": "neighbours"}]
    box.results["neighbours"] = {"neighbours": [{"address": HOST, "mac": MAC}]}
    Run(Watched(verdict("unclear", "info")), box).round(0, spreading())
    assert box.told("isolate_device") == []


def test_a_hold_refused_for_a_passing_reason_is_tried_again_as_the_rules_own_action():
    box = Box(isolate_device=ToolRefused("the brain may start 20 actions an hour ([brain] actions_per_hour) and has started "
                                         "20: the next is possible in 2 min"))
    r = Run(Watched(verdict("unclear", "info")), box).round(0, spreading())
    [n] = r.notes("urgent")
    assert "NOT isolated" in n["title"]
    del box.results["isolate_device"]
    r.round(130)
    assert box.told("isolate_device")[-1] == {
        "mac": MAC, "minutes": 30, "reason": f"{r.inc.id}: no model verdict; rule ids.severe+ids.spread"}
    assert ruleshold.running(r.inc, NOW + 130) is None


# --- how it ends -------------------------------------------------------------------------------------------------

def test_real_lengthens_it_to_the_rules_minutes_and_the_agent_adds_no_message():
    r = Run(Watched(verdict("real", "warn"))).round(0, spreading())
    assert r.box.told("action_extend") == [{"id": 11, "minutes": 30, "reason": f"{r.inc.id}: the model's verdict (real, warn)"}]
    assert len(r.box.told("isolate_device")) == 1 and r.box.held() == [(MAC, 1800)] and r.notes() == []
    assert f"Done: isolated {MAC} (action 11) by the rule's hold, lengthened to 30 min from now." in r.body()
    assert r.inc.acted[0]["hold"] == "lengthened" and r.inc.times["acted_at"] == int(NOW)
    assert not r.inc.not_done


@pytest.mark.parametrize("target", [MAC, HOST])
def test_the_models_own_isolation_of_the_device_is_the_lengthening_with_its_minutes(target):
    r = Run(Watched(verdict("real", "urgent", [{**ISOLATE, "target": target}]))).round(0, spreading())
    assert [e["minutes"] for e in r.box.told("action_extend")] == [60] and len(r.box.told("isolate_device")) == 1
    assert "not done" not in r.body().lower() and not r.inc.not_done and r.notes() == []


@pytest.mark.parametrize("answer", [verdict("real", "warn", [ISOLATE]), verdict("real", "urgent", [{**ISOLATE, "minutes": 1}])],
                         ids=["the_gate_does_not_let_it_act", "its_minutes_are_out_of_bounds"])
def test_minutes_the_gate_does_not_allow_are_the_rules(answer):
    r = Run(Watched(answer)).round(0, spreading())
    assert [e["minutes"] for e in r.box.told("action_extend")] == [30]


def test_an_action_against_another_target_is_still_carried_out_and_told():
    act = {"kind": "block_ip", "target": "192.0.2.40", "minutes": 30, "reason": "x"}
    box = Box(block_ip={"id": 50})
    r = Run(Watched(verdict("real", "urgent", [ISOLATE, act])), box).round(0, spreading())
    assert box.told("block_ip")[0]["address"] == "192.0.2.40" and len(box.told("action_extend")) == 1
    assert [n["severity"] for n in r.notes()] == ["urgent"]


def test_the_whole_length_stays_within_a_low_ceiling():
    box = Box()
    box.ceiling = 30
    asked = lambda: setattr(box, "now", box.now + 90)       # noqa: E731 - the model takes a minute and a half
    r = Run(Watched(verdict("real", "warn"), asked), box, ceiling=30).round(0, spreading())
    assert [e["minutes"] for e in box.told("action_extend")] == [28] and r.notes() == []


def test_unclear_with_a_protected_target_lengthens_it():
    r = Run(Watched(verdict("unclear", "warn")), protected=[DST]).round(0, attacking())
    assert r.box.told("action_extend") == [
        {"id": 11, "minutes": 30, "reason": f"{r.inc.id}: the model could not tell, and a protected host was the target"}]
    assert r.notes() == []


def test_unclear_without_one_lets_it_run_out_and_one_warn_asks_a_person_to_look():
    r = Run(Watched(verdict("unclear", "warn"))).round(0, spreading())
    for at in range(10, 330, 10):
        r.round(at)
    assert r.box.told("action_extend") == [] and r.box.told("action_release") == [] and r.box.held() == []
    [n] = r.notes()
    assert (n["severity"], n["device"]) == ("warn", MAC)
    assert n["title"] == f"Incident {r.inc.id}: the model could not tell, the hold of {MAC} ends in 5 min"
    assert "ends by itself in about 5 min" in n["text"] and "A person should look at it." in n["text"]


def test_a_second_unclear_look_says_nothing_new_about_the_hold():
    model = Watched(verdict("unclear", "warn"))
    r = Run(model).round(0, spreading())
    r.round(60, [Signal("zeek.scan", HOST, 5, {"responders": 40, "targets": []}, at=NOW + 60)])
    assert model.calls == 2 and len(r.notes()) == 1


def test_a_false_alarm_releases_it_at_once_and_one_info_says_why():
    r = Run(Watched(verdict("false_alarm", "info"))).round(0, spreading())
    assert r.box.told("action_release") == [{"id": 11, "reason": f"{r.inc.id}: the model called it a false alarm"}]
    assert r.box.held() == [] and r.inc.acted[0]["released"] and ruleshold.running(r.inc, NOW) is None
    assert f"Released: {MAC} (action 11), isolated by the rule's hold" in r.body() and "ends by itself" not in r.body()
    for at in range(10, 320, 10):
        r.round(at)
    assert r.box.told("action_extend") == [] and len(r.box.told("action_release")) == 1
    [n] = r.notes()
    assert (n["severity"], n["device"], n["title"]) == (
        "info", MAC, f"Incident {r.inc.id}: the model called it a false alarm")
    assert "so the rule's five-minute hold" in n["text"] and "was ended early" in n["text"]
    assert not r.inc.not_done and "untold" not in r.inc.acted[0]


@pytest.mark.parametrize("signals", [attacking, lambda: spreading() + attacking()], ids=["its_own_rule", "the_fallback_rule"])
def test_a_false_alarm_does_not_release_the_hold_of_a_device_that_attacked_a_protected_host(signals):
    r = Run(Watched(verdict("false_alarm", "info")), protected=[DST]).round(0, signals())
    for at in range(10, 300, 10):
        r.round(at)
    assert r.box.held() == [(MAC, 10)]
    r.round(300)
    assert r.box.held() == [] and r.box.told("action_extend") == [] and r.box.told("action_release") == []
    [n] = r.notes()
    assert n["severity"] == "info" and "The model called this a false alarm." in n["text"]
    assert "is not released (a protected host was the target): it ends by itself in about 5 min" in n["text"]
    assert "release it earlier on the Actions page" in n["text"]


def _not_listed(box):
    box.listed = [t for t in box.listed if t["name"] != "action_release"]


def _refused(box):
    box.results["action_release"] = ToolRefused("nft refused it: busy")


@pytest.mark.parametrize("why_not, tries, why", [
    (_not_listed, 0, "action_release is not granted to the brain right now"),
    (_refused, 1, "the firewall refused it: nft refused it: busy")])
def test_a_release_the_firewall_does_not_do_is_tried_once_and_the_hold_runs_out(why_not, tries, why):
    box, model = Box(), Watched(verdict("false_alarm", "info"))
    why_not(box)
    r = Run(model, box).round(0, spreading())
    assert f"It is not released ({why}): it ends by itself in 5 min." in r.body()
    r.round(60, [Signal("dns.burst", HOST, 3, {"count": 900}, at=NOW + 60)])
    for at in range(70, 310, 10):
        r.round(at)
    assert model.calls == 2 and len(box.told("action_release")) == tries and box.told("action_extend") == []
    assert box.held() == [] and not r.inc.acted[0]["released"]
    [n] = r.notes()
    assert n["severity"] == "info" and f"is not released ({why})" in n["text"]
    assert any(f"not released ({why})" in x["what"] for x in r.inc.log)


def test_a_false_alarm_that_did_not_see_the_newest_evidence_releases_nothing():
    """The incident grows while the model answers: it is asked again, and only that verdict decides the hold."""
    model = Watched(verdict("false_alarm", "info"))
    r = Run(model)

    def grows():
        if model.calls == 0:
            r.p.book.add([Signal("zeek.scan", HOST, 5, {"responders": 40, "targets": []}, at=NOW + 1)], NOW + 1)
    model.asked = grows
    r.p.watch = lambda ch: (None, type("P", (), {"at": NOW + 1, "mode": "defense"})())
    r.round(0, spreading())
    assert r.box.told("action_release") == [] and r.box.held() == [(MAC, 300)] and r.inc.acted[0]["hold"] == "open"
    r.round(20)
    assert model.calls == 2 and len(r.box.told("action_release")) == 1 and r.box.held() == []


def test_a_stale_false_alarm_releases_nothing():
    r = Run(Watched(verdict("unclear", "warn"))).round(0, spreading())
    before = len(r.box.calls)
    _, lines = ruleshold.settle(r.p.defense, r.box, r.inc, verdict("false_alarm", "info"), "defense", NOW + 5, None, stale=True)
    assert lines == [] and len(r.box.calls) == before and r.box.held() == [(MAC, 300)]


def test_a_hold_a_person_lengthened_is_not_released():
    box = Box()
    model = Watched(verdict("false_alarm", "info"), lambda: box.rows[0].update(extended_by="alice", expires_at=NOW + 3600))
    r = Run(model, box).round(0, spreading())
    assert box.told("action_release") == [] and box.held() == [(MAC, 3600)] and r.notes() == []
    assert "It is not released: a person lengthened it." in r.body()


@pytest.mark.parametrize("arrived", [True, False], ids=["it_reached_the_firewall", "it_did_not"])
def test_a_link_that_drops_at_the_release_releases_once_and_tells_once(arrived):
    box = Box()
    real, lost = box.call, []

    def call(tool, args=None):
        if tool != "action_release" or lost:
            return real(tool, args)
        lost.append(1)
        if arrived:
            real(tool, args)
        raise ChannelDown("down")
    box.call = call
    model = Watched(verdict("false_alarm", "info"))
    r = Run(model, box)
    with pytest.raises(ChannelDown):
        r.round(0, spreading())
    r.round(30).round(40)
    assert box.held() == [] and len(box.told("action_release")) == 1 and model.calls == 1
    [n] = r.notes()
    assert "was ended early" in n["text"] and r.inc.acted[0]["hold"] == "false_alarm" and r.inc.acted[0]["released"]


def test_after_a_false_alarm_the_incident_is_held_again_only_when_its_score_grew():
    r = Run(Watched(verdict("false_alarm", "info"))).round(0, spreading())
    for at in range(30, 420, 30):
        r.round(at, spreading(NOW + at))                    # the same evidence goes on
    assert len(r.box.told("isolate_device")) == 1
    r.round(430, spreading(NOW + 430) + [Signal("zeek.scan", HOST, 5, {"responders": 40, "targets": []}, at=NOW + 430)])
    assert [a["minutes"] for a in r.box.told("isolate_device")] == [5, 5]
    assert len(r.box.told("action_release")) == 2           # the second hold ends by its own verdict


def test_a_later_verdict_may_still_lengthen_a_hold_an_earlier_one_let_run():
    """The incident grows while its own hold runs: the model is asked again (the hold is no reason not to), and the device
    is not isolated a second time. The firewall ties the address to its MAC, as it does where the neighbours are read."""
    box = Box(neighbours={"neighbours": [{"address": HOST, "mac": MAC}]})
    box.listed = EVERY_TOOL + [{"name": "neighbours"}]
    model = Watched(verdict("unclear", "info"))
    r = Run(model, box).round(0, spreading())
    model.answer = verdict("real", "warn")
    r.round(60, [Signal("zeek.scan", HOST, 5, {"responders": 40, "targets": []}, at=NOW + 60)])
    assert model.calls == 2 and [e["minutes"] for e in r.box.told("action_extend")] == [30]
    assert len(r.box.told("isolate_device")) == 1


@pytest.mark.parametrize("model, ok", [(None, True), (Scripted(verdict()), False), (Scripted({"verdict": "maybe"}), True)],
                         ids=["no_model", "its_probe_failed", "a_failed_triage"])
def test_with_no_verdict_it_is_lengthened_when_a_minute_is_left(model, ok):
    r = Run(model, ok=ok).round(0, spreading())
    for at in range(10, 240, 10):
        r.round(at)
    assert r.box.told("action_extend") == [] and r.box.held() == [(MAC, 70)]
    r.round(240)
    assert r.box.told("action_extend") == [
        {"id": 11, "minutes": 30, "reason": f"{r.inc.id}: no model verdict; rule ids.severe+ids.spread"}]
    assert len(r.box.told("isolate_device")) == 1 and r.notes() == []


def test_over_the_hourly_triage_limit_it_is_lengthened_too_and_the_report_is_the_incidents_own():
    r = Run(Watched(verdict()), protected=[DST])
    r.p.guard.allow = lambda now: False
    r.round(0, attacking())
    assert "a rule acted" in r.box.told("report")[-1]["title"]
    r.round(245)
    assert r.box.told("action_extend") == [
        {"id": 11, "minutes": 30, "reason": f"{r.inc.id}: rule: severe IDS alerts at a protected host; no model verdict"}]


def test_a_slow_poll_does_not_miss_the_last_minute():
    r = Run()
    r.p.model_state.poll_cfg = {"poll_defense": 120}
    r.round(0, spreading()).round(120)
    assert r.box.told("action_extend") == []
    r.round(239)
    assert len(r.box.told("action_extend")) == 1


def test_a_lengthening_refused_is_told_once_and_the_hold_ends_by_itself():
    box = Box(action_extend=ToolRefused("nft refused it: busy"))
    r = Run(Watched(verdict("real", "warn")), box).round(0, spreading())
    for at in range(10, 320, 10):
        r.round(at)
    assert len(box.told("action_extend")) == 1 and box.held() == []
    [n] = r.notes()
    assert (n["severity"], n["device"]) == ("urgent", MAC)
    assert n["title"] == f"Incident {r.inc.id}: {MAC} NOT isolated for longer — a person should isolate it"
    assert "Lengthening the rule's hold: the firewall refused it (engine): nft refused it: busy." in n["text"]
    assert "ends by itself in about 5 min" in n["text"]
    assert r.inc.not_done[0]["why"] == "refused by the firewall (engine)"


def test_a_hold_a_person_released_is_not_lengthened_and_nobody_is_asked_to_isolate_it():
    box = Box(action_extend=ToolRefused("action 11 was already released"))
    r = Run(Watched(verdict("real", "warn")), box).round(0, spreading())
    assert r.notes() == [] and not r.inc.not_done and "was released before this" in r.body()


def test_a_hold_that_ran_out_after_unclear_begins_again_on_newer_evidence():
    r = Run(Watched(verdict("unclear", "info"))).round(0, spreading())
    for at in range(30, 331, 30):
        r.round(at, spreading(NOW + at))
    assert [a["minutes"] for a in r.box.told("isolate_device")] == [5, 5]


# --- while a model call runs, a dropped link, a restart ---------------------------------------------------------

def test_a_model_that_hangs_does_not_let_the_hold_run_out(monkeypatch):
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    box, go = Box(), threading.Event()
    r = Run(Watched(verdict("real", "warn"), lambda: go.wait(10)), box)

    def watch(ch):
        box.now, r.found = NOW + 245, []
        if box.told("action_extend"):
            go.set()
        return None, type("P", (), {"at": NOW + 245, "mode": "defense"})()
    r.p.watch = watch
    r.round(0, spreading())
    assert [e["reason"] for e in box.told("action_extend")] == [f"{r.inc.id}: no model verdict; rule ids.severe+ids.spread"]
    assert "lengthened before this verdict" in r.body() and len(box.told("isolate_device")) == 1


def test_an_attack_that_begins_while_the_model_answers_another_is_held_at_once(monkeypatch):
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    other, mac2 = "192.0.2.11", "02:00:5e:00:53:11"
    box, go = Box(leases={"leases": [*LEASES["leases"], {"mac": mac2, "ip": other, "hostname": "b"}], "untrusted": []}), \
        threading.Event()
    r = Run(Watched(verdict("unclear", "info"), lambda: go.wait(10)), box)

    def watch(ch):
        r.found = spreading(host=other) if not go.is_set() else []
        if len(box.held()) == 2:
            go.set()
        return None, type("P", (), {"at": NOW + 20, "mode": "defense"})()
    r.p.watch = watch
    r.round(0, spreading())
    assert [(a["mac"], a["minutes"]) for a in box.told("isolate_device")] == [(MAC, 5), (mac2, 5)]


def test_a_link_that_drops_at_the_lengthening_lengthens_it_when_it_is_back():
    box = Box(action_extend=ChannelDown("down"))
    model = Watched(verdict("real", "warn"))
    r = Run(model, box)
    with pytest.raises(ChannelDown):
        r.round(0, spreading())
    del box.results["action_extend"]
    r.round(30)
    assert box.held() == [(MAC, 1800)] and model.calls == 1 and len(box.told("isolate_device")) == 1


@pytest.mark.parametrize("answer, extend, words", [
    (verdict("false_alarm", "info"), None, "called it a false alarm"),
    (verdict("real", "warn"), ToolRefused("nft refused it: busy"), "NOT isolated for longer")])
def test_a_link_that_drops_at_the_message_about_the_hold_tells_it_when_it_is_back(answer, extend, words):
    box = Box(notify=ChannelDown("down"), **({"action_extend": extend} if extend else {}))
    r = Run(Watched(answer), box)
    with pytest.raises(ChannelDown):
        r.round(0, spreading())
    del box.results["notify"]
    box.calls.clear()
    r.round(30).round(40)
    [n] = r.notes()
    assert words in n["title"]


def test_the_reason_fits_what_the_firewall_keeps():
    r = Run(Watched(verdict("unclear", "info")))
    r.round(0, spreading() + [Signal("zeek.scan", HOST, 5, {"responders": 40, "targets": []}, at=NOW - 3)])
    reason = r.box.told("isolate_device")[0]["reason"]
    assert "ids.severe+ids.spread+zeek.scan" in reason and len(reason) < 200 and not reason.endswith("…")


def test_a_hold_whose_answer_was_lost_is_found_in_the_ledger_as_a_hold():
    box = Box()
    real, lost = box.call, []

    def call(tool, args=None):
        out = real(tool, args)
        if tool == "isolate_device" and not lost:
            lost.append(1)
            raise ChannelDown("the answer was lost")
        return out
    box.call = call
    r = Run(Watched(verdict("real", "warn")), box)
    with pytest.raises(ChannelDown):
        r.round(0, spreading())
    r.round(30)
    assert len(box.told("isolate_device")) == 1 and [e["minutes"] for e in box.told("action_extend")] == [30]
    assert r.inc.acted[0]["by"] == "rule" and r.notes() == []


@pytest.mark.parametrize("signals, reason", [
    (spreading, "no model verdict; rule ids.severe+ids.spread"),
    (attacking, "rule: severe IDS alerts at a protected host; no model verdict")])
def test_the_hold_outlives_a_restart(tmp_path, signals, reason):
    r = Run(protected=[DST]).round(0, signals())
    r.p.book.save(tmp_path / "i.json")
    r.p.book = incidents.Book.load(tmp_path / "i.json")
    assert ruleshold.running(r.inc, NOW + 10)["hold"] == "open"
    r.round(240)
    assert r.box.told("action_extend") == [{"id": 11, "minutes": 30, "reason": f"{r.inc.id}: {reason}"}]
    assert not incidents._acted_ok({**r.inc.acted[0], "hold": "x"})


def test_the_end_report_says_how_the_hold_ended():
    for answer, words in ((verdict("real", "warn"), "a hold, then lengthened)"),
                          (verdict("false_alarm", "info"), "a hold; the model called it a false alarm), released early")):
        r = Run(Watched(answer)).round(0, spreading())
        [done] = incident_report.plain(r.inc, NOW + 10)["done"]
        assert done.endswith(f"by the rule before the model looked ({words}")


# --- where nothing changes ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("kw", [{"box": Box(extends=False)}, {"fallback": "notify"}, {"ceiling": 5}],
                         ids=["a_firewall_without_action_extend", "fallback_notify", "a_ceiling_with_no_room"])
def test_nothing_is_held(kw):
    kw = {**kw, "box": kw["box"] if "box" in kw else Box()}
    seen = []
    r = Run(Watched(verdict("false_alarm", "info"), lambda: seen.append(kw["box"].held())), **kw).round(0, spreading())
    assert seen == [[]] and kw["box"].told("isolate_device") == [] and r.inc.acted == []


def test_an_incident_no_rule_covers_is_not_held():
    r = Run(Watched(verdict("unclear", "info"))).round(0, spreading()[1:])
    assert r.box.told("isolate_device") == []


# --- from a mode whose grants do not show the act tools ----------------------------------------------------------

ACT_TOOLS = ("isolate_device", "block_ip", "action_extend", "action_release")


def granted(mode, **kw):
    """A firewall with the default grants: the act tools are listed in defense only."""
    box = Box(mode, **kw)
    every = box.listed
    box.tools = lambda: [t for t in every if box.mode == "defense" or t["name"] not in ACT_TOOLS]
    return box


@pytest.mark.parametrize("signals", [spreading, attacking])
@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_with_the_default_grants_the_rule_raises_defense_and_holds_before_the_model_is_asked(mode, signals):
    box, seen = granted(mode), []
    model = Watched(verdict("real", "warn"), lambda: seen.append((box.mode, box.held())))
    r = Run(model, box, protected=[DST], extends=True).round(0, signals())
    assert seen == [("defense", [(MAC, 300)])] and model.calls == 1
    names = box.names()
    assert names.index("mode_set") < names.index("isolate_device") < names.index("action_extend")
    assert len(box.told("mode_set")) == 1 and "a five-minute hold by the rule" in box.told("mode_set")[0]["reason"]
    assert box.held() == [(MAC, 1800)] and len(box.told("isolate_device")) == 1 and r.notes() == []


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_an_older_firewall_is_not_raised_before_the_verdict_and_the_rules_act_as_before(mode):
    box, seen = granted(mode, extends=False), []
    model = Watched(verdict("real", "warn"), lambda: seen.append((box.mode, box.told("mode_set"), box.held())))
    Run(model, box).round(0, spreading())
    assert seen == [(mode, [], [])]                           # nothing was raised or done when the model was asked
    assert [a["minutes"] for a in box.told("isolate_device")] == [30] and box.told("action_extend") == []
    assert box.told("mode_set")[0]["reason"] == "rule ids.severe+ids.spread; the verdict took no action"


def test_an_older_firewall_and_a_false_alarm_leave_the_mode_alone():
    box = granted("monitoring", extends=False)
    Run(Watched(verdict("false_alarm", "info")), box).round(0, spreading())
    assert box.mode == "monitoring" and box.told("mode_set") == [] and box.told("isolate_device") == []


def test_a_raise_the_firewall_refuses_ends_as_the_rules_refused_raise_does():
    box = granted("monitoring", mode_set=ToolRefused("the brain may not enter defense: on its own it may go up to monitoring"))
    r = Run(Watched(verdict("unclear", "info")), box, extends=True).round(0, spreading())
    assert box.told("isolate_device") == [] and r.inc.acted == [] and r.inc.rule_pending["cause"] == "ceiling"
    [n] = r.notes("urgent")
    assert "NOT isolated" in n["title"] and "the firewall did not allow it" in n["text"]


@pytest.mark.parametrize("signals", [spreading, attacking])
@pytest.mark.parametrize("missing", ["isolate_device", "action_extend"])
def test_a_tool_that_is_not_there_after_the_raise_leaves_no_half_made_hold(missing, signals):
    box = granted("monitoring")
    tools = box.tools
    box.tools = lambda: [t for t in tools() if t["name"] != missing]
    r = Run(Watched(verdict("unclear", "info")), box, protected=[DST], extends=True).round(0, signals())
    assert box.mode == "defense" and box.told("isolate_device") == [] and r.inc.acted == []
    assert r.inc.rule_pending["cause"] == "not_granted"
    assert r.inc.not_done[0]["why"] == f"{missing} is not granted to the brain right now"
    assert len(r.notes("urgent")) == 1


def test_a_failed_triage_after_the_raise_is_not_asked_again_at_once():
    """Entering defense looks at its incidents once more; the look that just failed was already one in defense."""
    model = Scripted({"verdict": "maybe"})
    r = Run(model, granted("monitoring"), extends=True).round(0, spreading())
    calls = model.calls
    Run(once := Scripted({"verdict": "maybe"})).round(0, spreading())
    assert calls == once.calls
    for at in range(10, 250, 10):
        r.round(at)
    assert model.calls == calls and [e["minutes"] for e in r.box.told("action_extend")] == [30]
