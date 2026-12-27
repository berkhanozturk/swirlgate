"""The rule's hold through the firewall's own tools: the real Pipeline, the real isolate_device, action_extend and actions
ledger on one clock. What the agent asks for is what the firewall takes, and the firewall's refusals are the ones the
agent knows."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, SRC  # noqa: E402
from test_decision_and_clock_cases import rnd, severe  # noqa: E402

from swirlagent.modelcfg import ModelState  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlgate import actions, config  # noqa: E402
from tests.test_brain_act import conn, refusals, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_hold_end_to_end import attack, rig  # noqa: E402
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)

WARN = {**ISOLATE, "severity": "warn", "actions": [], "mode": "stay"}


@pytest.fixture
def held(conn, tmp_path, monkeypatch):  # noqa: F811
    """(answer, ceiling, mode) -> the rig, with `action_extend` and `action_release` answered by the firewall's own tools and
    listed in defense,
    and what the agent knows of the limits read from the firewall's own `brain_config`."""
    def make(answer, ceiling=240, mode="defense"):
        cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", answer)
        cfg.brain.max_action_minutes = ceiling
        text = config.dumps(cfg)
        ctx.running_text = lambda: text
        known = ModelState()
        known.fetch(type("Config", (), {"call": lambda self, tool: run_tool(tool, ctx)})())
        p.model_state.ceiling, p.model_state.extends = known.ceiling, known.extends
        call, tools = ch.call, ch.tools

        def through(tool, args=None):
            if tool not in ("action_extend", "action_release"):
                return call(tool, args)
            ch.calls.append((tool, args))
            from swirlagent.channel import ToolRefused
            from swirlgate import mcp
            try:
                return run_tool(tool, ctx, **args)
            except mcp.ToolError as e:
                raise ToolRefused(str(e)) from None
        ch.call, ch.tools = through, lambda: tools() + [{"name": "action_extend"}] * (ch.mode == "defense")
        return clock, engine, ch, p
    return make


def rows(conn):  # noqa: F811
    return [dict(r) for r in conn.execute(f"SELECT * FROM {actions.ROWS} ORDER BY id")]


def spread(p, ch, clock):
    """An attack on no protected host that the fallback rule holds."""
    at = D - 5
    p.book.add([severe(SRC, at, targets=("192.168.10.77",), count=8),
                Signal("ids.spread", SRC, 5, {"inside_targets": 10, "targets": ["192.168.10.77"]}, at=at)], D - 3)
    clock.now = max(clock.now, D)
    rnd(p, ch, D)


def rounds(p, ch, clock, since, until, every=10):
    for t in range(since, until, every):
        clock.now = D + t
        rnd(p, ch, D + t)


@pytest.mark.parametrize("answer, minutes", [(WARN, 30), ({**ISOLATE, "actions": [{**ISOLATE["actions"][0], "minutes": 60}]}, 60)],
                         ids=["the_rules_minutes", "the_models"])
def test_a_real_verdict_moves_the_end_of_the_one_action(conn, sent, held, answer, minutes):  # noqa: F811
    clock, engine, ch, p = held(answer)
    attack(p, ch, clock, 0)
    [row] = rows(conn)
    assert row["target"] == MAC and "a five-minute hold by the rule" in row["reason"]
    assert (row["expires_at"] - row["created_at"], row["extended_by"]) == (minutes * 60, "brain:test")
    assert engine.nft.scripts == [
        f"add element inet swirlgate act_isolate {{ {MAC} timeout 300s }}\n",
        f"delete element inet swirlgate act_isolate {{ {MAC} }}\n"
        f"add element inet swirlgate act_isolate {{ {MAC} timeout {minutes * 60}s }}\n"]
    assert refusals(conn) == [] and [m for m in sent.msgs if "[brain]" in m[2]] == []


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_from_a_lower_mode_the_rule_raises_defense_holds_and_the_verdict_lengthens(conn, sent, held, mode):  # noqa: F811
    clock, engine, ch, p = held(WARN, mode=mode)
    assert not {"isolate_device", "action_extend"} & {t["name"] for t in ch.tools()}
    attack(p, ch, clock, 0)
    acts = [t for t, _ in ch.calls if t in ("mode_set", "isolate_device", "action_extend")]
    assert ch.mode == "defense" and acts == ["mode_set", "isolate_device", "action_extend"]
    [row] = rows(conn)
    assert "a five-minute hold by the rule" in row["reason"] and row["extended_by"] == "brain:test"
    assert row["expires_at"] - row["created_at"] == 1800 and refusals(conn) == []


def test_a_false_alarm_releases_the_hold_and_the_firewall_and_the_brain_say_one_thing_each(conn, sent, held):  # noqa: F811
    clock, engine, ch, p = held({**WARN, "verdict": "false_alarm", "severity": "info"})
    spread(p, ch, clock)
    [row] = rows(conn)
    assert actions.live(conn, clock.now) == [] and row["released_by"] == "brain:test" and refusals(conn) == []
    assert engine.nft.scripts[-1] == f"delete element inet swirlgate act_isolate {{ {MAC} }}\n"
    [m] = [m for m in sent.msgs if "[brain]" in m[2]]
    assert m[1] == "info" and "called it a false alarm" in m[2]


def test_a_false_alarm_about_an_attack_on_a_protected_host_ends_by_itself_after_five_minutes(conn, sent, held):  # noqa: F811
    clock, engine, ch, p = held({**WARN, "verdict": "false_alarm", "severity": "info"})
    attack(p, ch, clock, 0)
    rounds(p, ch, clock, 10, 295)
    assert [a.left for a in actions.live(conn, clock.now)] == [10]
    rounds(p, ch, clock, 300, 330)
    assert actions.live(conn, clock.now) == []
    [row] = rows(conn)
    assert row["extended_at"] is None and row["released_at"] is None
    [m] = [m for m in sent.msgs if "[brain]" in m[2]]
    assert m[1] == "info" and "called it a false alarm" in m[2]


@pytest.mark.parametrize("ceiling", [240, 30, 12, 10])
def test_without_a_verdict_the_firewall_takes_the_lengthening_under_any_ceiling(conn, sent, held, ceiling):  # noqa: F811
    """The agent asks for no more than what the ceiling leaves of the action's whole length."""
    clock, engine, ch, p = held(None, ceiling)
    attack(p, ch, clock, 0)
    rounds(p, ch, clock, 10, 250)
    [row] = rows(conn)
    assert row["extended_by"] == "brain:test" and refusals(conn) == []
    whole = row["expires_at"] - row["created_at"]
    assert whole == min(240 + 1800, ceiling * 60 - 60) and whole <= ceiling * 60
    [asked] = [a for t, a in ch.calls if t == "action_extend"]
    assert asked["reason"].endswith("rule: severe IDS alerts at a protected host; no model verdict")


def test_a_ceiling_the_agent_has_not_read_yet_is_learnt_from_the_refusal(conn, sent, held):  # noqa: F811
    clock, engine, ch, p = held(WARN, 12)
    p.model_state.ceiling = None
    attack(p, ch, clock, 0)
    assert [a["minutes"] for t, a in ch.calls if t == "action_extend"] == [30, 11]
    assert rows(conn)[0]["extended_by"] == "brain:test" and [m for m in sent.msgs if "[brain]" in m[2]] == []


def test_a_hold_a_person_released_during_the_call_is_left_alone(conn, sent, held):  # noqa: F811
    clock, engine, ch, p = held(WARN)

    class Releases(Scripted):
        def chat(self, *a, **k):
            for r in rows(conn):
                if r["released_at"] is None:
                    actions.release(conn, r["id"], actor="admin", run=engine.nft, now=clock.now)
            return super().chat(*a, **k)
    p.model_state.model = Releases(WARN)
    attack(p, ch, clock, 0)
    assert [r["released_by"] for r in rows(conn)] == ["admin"] and actions.live(conn, clock.now) == []
    assert [m for m in sent.msgs if "[brain]" in m[2]] == []
    assert json.dumps(p.book.as_dict()).count("was released before it could be lengthened") == 1
