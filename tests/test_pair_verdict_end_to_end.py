"""A verdict's `block_pair` through the firewall's own tool: what the agent asks for is what the firewall takes, and the
firewall's refusals are ones the agent knows."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import incident  # noqa: E402

from swirlagent import defense, powers  # noqa: E402
from swirlagent.channel import ToolRefused  # noqa: E402
from swirlgate import actions, mcp  # noqa: E402
from tests.test_brain_act import T0, conn, ledger, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_brain_pair import IN, MAC, OUT, rig, the_ruleset_has_the_sets  # noqa: E402,F401  (fixture)

LEASES = f"{int(T0) + 86400} {MAC} {IN} pc *\n"
ANSWER = {"verdict": "real", "severity": "urgent", "summary": "s", "reasons": [], "mode": "stay",
          "actions": [{"kind": "block_pair", "target": IN, "outside": OUT, "minutes": 30, "reason": "uploads"}]}


class Firewall:
    """The firewall's tools as the agent calls them, listed by the firewall itself."""

    def __init__(self, ctx, hide=()):
        self.ctx, self.hide = ctx, hide

    def tools(self):
        return [{"name": t.name} for t in mcp.tools_for(self.ctx.client) if t.name not in self.hide]

    def call(self, tool, args=None):
        if tool == "neighbours":                       # the helper of this rig has no neighbour table
            return {"neighbours": [], "probed": False}
        try:
            return run_tool(tool, self.ctx, **(args or {}))
        except mcp.ToolError as e:
            raise ToolRefused(str(e)) from None


def verdict(ctx, hide=()):
    _, inc = incident(host=IN)
    inc.peers = [OUT]
    dfn = defense.Defense()
    dfn.level = lambda: powers.LEVELS[-1]              # the one level that closes a path
    return dfn, inc, dfn.act_on_verdict(Firewall(ctx, hide), inc, ANSWER, "defense", T0)


def test_the_firewall_takes_what_the_agent_asks_for_and_a_false_alarm_ends_it(conn, tmp_path):  # noqa: F811
    _, engine, ctx = rig(conn, tmp_path, leases=LEASES)
    dfn, inc, lines = verdict(ctx)
    assert ledger(conn) == [("block_pair", f"{IN},{OUT}", "brain:test", f"{inc.id}: the model's verdict")]
    assert lines == [f"Done: block traffic between {IN} and {OUT} for 30 min (action {inc.acted[0]['id']})"]
    assert inc.times["acted_kind"] == "block_pair" and "acted_at" in inc.times
    dfn.act_on_verdict(Firewall(ctx), inc, {**ANSWER, "verdict": "false_alarm", "actions": []}, "defense", T0)
    assert conn.execute("SELECT released_by FROM actions").fetchone()[0] == "brain:test"


@pytest.mark.parametrize("hide", [(), ("actions",)], ids=["the_agent_sees_it", "only_the_firewall_knows"])
def test_a_person_blocking_the_outside_address_covers_the_path(conn, tmp_path, hide):  # noqa: F811
    _, engine, ctx = rig(conn, tmp_path, leases=LEASES)
    row = actions.add(conn, ctx.running(), actions.BLOCK, OUT, 30, actor="admin", reason="x", run=engine.nft, now=T0)
    engine.answers["actions-status"] = (0, {"live": [row.as_dict(T0)], "recent": []})
    dfn, inc, lines = verdict(ctx, hide)
    [entry] = inc.not_done
    assert inc.acted == [] and entry["why"].startswith("already covered by a running action")
    assert defense.covered_or_spared(entry) and bool(dfn.covered_now) is bool(hide)


def test_an_address_the_box_needs_is_refused_and_the_host_is_not_taken_for_protected(conn, tmp_path):  # noqa: F811
    _, _, ctx = rig(conn, tmp_path, f'\n[actions]\nprotected = ["{OUT}"]\n', leases=LEASES)
    _, inc, _ = verdict(ctx)
    assert [e["why"] for e in inc.not_done] == ["refused by the firewall (protected)"] and inc.fw_spared is None
